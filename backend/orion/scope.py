"""Scope rules: what may be registered as a target and what a scan request is allowed to touch.
Pure Python (no database) so it is easy to test. Nothing in Orion may scan an address without
passing through these checks AND matching an approved target (see gate.py)."""
import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlsplit

PRIVATE_RANGES = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
# Never scannable: this machine, cloud metadata/link-local, multicast, reserved/broadcast, "this network"
BLOCKED_RANGES = [ipaddress.ip_network(n) for n in
                  ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal"}
PRIVATE_SUFFIXES = (".local", ".lan", ".internal", ".corp", ".home", ".intranet", ".private", ".home.arpa")

MAX_PRIVATE_PREFIX = 16   # internal networks: up to a /16 (65,536 addresses)
MAX_PUBLIC_PREFIX = 24    # public ranges: up to a /24 (256 addresses)

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(ValueError):
    """Message is safe to show to the user."""


@dataclass(frozen=True)
class Scope:
    kind: str                       # "network" | "web"
    value: str                      # canonical form (stored / compared)
    scope_class: str                # "private" | "public"
    network: Optional[ipaddress.IPv4Network] = None   # set for IP targets
    host: Optional[str] = None                        # set for hostname targets
    include_subdomains: bool = False


def is_private_net(net: ipaddress.IPv4Network) -> bool:
    return any(net.subnet_of(p) for p in PRIVATE_RANGES)


def _blocked_net(net: ipaddress.IPv4Network) -> bool:
    return any(net.overlaps(b) for b in BLOCKED_RANGES)


def _from_network(net: ipaddress.IPv4Network, kind: str) -> Scope:
    if _blocked_net(net):
        raise ScopeError("This address range can never be scanned (loopback, link-local/cloud metadata, "
                         "multicast or reserved).")
    private = is_private_net(net)
    limit = MAX_PRIVATE_PREFIX if private else MAX_PUBLIC_PREFIX
    if net.prefixlen < limit:
        raise ScopeError(f"Range too large: use /{limit} or smaller "
                         f"({'internal' if private else 'public'} networks).")
    return Scope(kind=kind, value=str(net), scope_class="private" if private else "public", network=net)


def parse_network(raw: str, kind: str = "network") -> Scope:
    text = (raw or "").strip()
    if not text or any(c.isspace() or c == "," for c in text):
        raise ScopeError("Enter one IP address or CIDR, e.g. 192.168.1.15 or 192.168.1.0/24.")
    if ":" in text:
        raise ScopeError("IPv6 is not supported yet.")
    try:
        net = ipaddress.ip_network(text, strict=False)   # 192.168.1.15 -> /32
    except ValueError:
        raise ScopeError("Enter a valid IPv4 address or CIDR, e.g. 192.168.1.15 or 192.168.1.0/24.")
    return _from_network(net, kind)


def parse_web(raw: str, include_subdomains: bool = False) -> Scope:
    """A web target authorizes a HOST (hostname or IP) — URL path, scheme and port are ignored."""
    text = (raw or "").strip()
    if not text:
        raise ScopeError("Enter a URL or hostname, e.g. https://app.example.com")
    if "*" in text:
        raise ScopeError("Wildcards are not allowed. Use 'include subdomains' instead.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        _ = parts.port   # raises ValueError on a bad port
    except ValueError:
        raise ScopeError("That is not a valid URL.")
    if parts.scheme not in ("http", "https"):
        raise ScopeError("Only http and https targets are supported.")
    if parts.username or parts.password:
        raise ScopeError("URLs with embedded credentials are not allowed.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ScopeError("That URL has no hostname.")
    if "[" in (parts.netloc or "") or ":" in host:
        raise ScopeError("IPv6 is not supported yet.")

    try:                                    # an IP address written as a host
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if include_subdomains:
            raise ScopeError("Subdomains do not apply to an IP address.")
        return _from_network(ipaddress.ip_network(f"{ip}/32"), "web")

    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost"):
        raise ScopeError("This host can never be scanned.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScopeError("That hostname is not valid.")
    if len(host) > 253 or not all(_LABEL.match(label) for label in host.split(".")):
        raise ScopeError("That hostname is not valid.")
    private = "." not in host or host.endswith(PRIVATE_SUFFIXES)
    return Scope(kind="web", value=host, scope_class="private" if private else "public",
                 host=host, include_subdomains=include_subdomains)


def web_url_parts(raw: str) -> tuple:
    """(scheme, host, port) of a validated web target; port is None when not written."""
    scoped = parse_web(raw)    # validates everything first
    text = raw.strip()
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    host = str(scoped.network.network_address) if scoped.network is not None else scoped.host
    return parts.scheme, host, parts.port


def web_base_url(raw: str) -> str:
    scheme, host, port = web_url_parts(raw)
    default = {"http": 80, "https": 443}[scheme]
    return f"{scheme}://{host}" + (f":{port}" if port and port != default else "")


def parse_target(kind: str, raw: str, include_subdomains: bool = False) -> Scope:
    if kind == "network":
        if include_subdomains:
            raise ScopeError("Subdomains only apply to web targets.")
        return parse_network(raw)
    if kind == "web":
        return parse_web(raw, include_subdomains)
    raise ScopeError("Target type must be 'network' or 'web'.")


def from_stored(kind: str, value: str, include_subdomains: bool) -> Scope:
    """Rebuilds a Scope from what is saved in the database (re-validated every time)."""
    return parse_target(kind, value, include_subdomains)


def covers(target: Scope, request: Scope) -> bool:
    """True if `request` lies entirely inside what `target` authorizes."""
    if target.network is not None and request.network is not None:
        return request.network.subnet_of(target.network)
    if target.host is not None and request.host is not None:
        if request.host == target.host:
            return True
        return target.include_subdomains and request.host.endswith("." + target.host)
    return False   # a hostname is never assumed to be inside an IP range (no guessing)


# ---------- run-time check (used by the scan engine right before it touches the network) ----------
def resolve_host(host: str, resolver: Callable = socket.getaddrinfo) -> list[str]:
    try:
        infos = resolver(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ScopeError("The hostname does not resolve.")
    return sorted({i[4][0] for i in infos})


def check_resolved(scope_class: str, addresses: list[str]) -> Optional[str]:
    """Returns a reason to refuse, or None if every resolved address is acceptable.
    Re-checked at scan time so a DNS change (rebinding) cannot redirect a scan somewhere forbidden."""
    if not addresses:
        return "The hostname does not resolve."
    for text in addresses:
        addr = ipaddress.ip_address(text)
        if addr.version == 6:
            mapped = addr.ipv4_mapped
            if mapped is None:
                if not addr.is_global:
                    return f"{text} is not a public address."
                continue
            addr = mapped
        if any(addr in b for b in BLOCKED_RANGES):
            return f"{text} is a blocked address (loopback, link-local/cloud metadata, multicast or reserved)."
        if scope_class == "public" and any(addr in p for p in PRIVATE_RANGES):
            return (f"{text} is an internal address but this target was registered as public. "
                    "Register it as an internal target instead.")
    return None
