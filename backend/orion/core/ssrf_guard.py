"""Unified SSRF & redirect protection for outbound HTTP requests and Playwright navigation."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
from typing import Iterable, Optional
from urllib.parse import urlsplit

import httpx

from orion import scope
from orion.core.input_sanitizer import ALWAYS_BLOCKED_IPS, is_private_ip

logger = logging.getLogger(__name__)

DNS_TIMEOUT_SECONDS = 3.0

INTERNAL_SERVICE_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "host.docker.internal",
    "gateway.docker.internal",
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "kubernetes.default",
    "kubernetes.default.svc",
    "postgres",
    "redis",
    "api",
    "nginx",
    "scanner",
    "orion-api",
    "orion-scanner",
}


def resolve_ips(host: str) -> list[str]:
    """Resolves a hostname to deduplicated IP strings via system resolver."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if addr and addr not in seen:
            seen.add(addr)
            ips.append(addr)
    return ips


async def async_resolve_ips(host: str) -> list[str]:
    return await asyncio.wait_for(asyncio.to_thread(resolve_ips, host), timeout=DNS_TIMEOUT_SECONDS)


def _is_never_allowed_ip(ip_str: str) -> bool:
    """Checks ranges forbidden even when allow_private=True (loopback, metadata, CGNAT, multicast)."""
    if ip_str in ALWAYS_BLOCKED_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    # Also block CGNAT 100.64.0.0/10 (used by cloud metadata/control planes)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            return True
    return False


def _check_host_and_ips(host: str, resolved: Iterable[str], *, allow_private: bool = False) -> None:
    low = host.rstrip(".").lower()
    if not low or low in INTERNAL_SERVICE_HOSTS or low in scope.BLOCKED_HOSTNAMES:
        raise ValueError(f"Blocked internal or metadata hostname: {low or 'empty'}")
    if not allow_private and low.endswith(scope.PRIVATE_SUFFIXES):
        raise ValueError(f"Private domain suffix is not allowed: {low}")

    for ip_str in resolved:
        if _is_never_allowed_ip(ip_str):
            raise ValueError(f"Blocked loopback or metadata IP address: {ip_str}")
        if not allow_private and is_private_ip(ip_str):
            raise ValueError(f"Private network IP address is not allowed: {ip_str}")


def _parse_and_check_literal(url: str, *, allow_private: bool = False) -> tuple[str, Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    clean = (url or "").strip()
    if not clean:
        raise ValueError("URL cannot be empty.")
    parts = urlsplit(clean)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https URLs are allowed.")
    if parts.username or parts.password:
        raise ValueError("Embedded credentials in URLs are not allowed.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("URL must include a hostname.")

    # Verify port is valid
    _ = parts.port

    ip_literal = None
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        _check_host_and_ips(host, [str(ip_literal)], allow_private=allow_private)
    else:
        _check_host_and_ips(host, (), allow_private=allow_private)
    return host, ip_literal


def validate_outbound_url(
    url: str,
    *,
    allow_private: bool = False,
    allowed_hosts: Optional[set[str]] = None,
    resolve_dns: bool = True,
) -> str:
    """Validates an external URL synchronously against SSRF/loopback/metadata/private IP rules."""
    host, ip_literal = _parse_and_check_literal(url, allow_private=allow_private)
    if allowed_hosts and host in allowed_hosts:
        return url.strip()
    if ip_literal is None and resolve_dns:
        try:
            ips = resolve_ips(host)
        except Exception as exc:
            raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
        if not ips:
            raise ValueError(f"Hostname '{host}' resolved to no addresses.")
        _check_host_and_ips(host, ips, allow_private=allow_private)
    return url.strip()


async def async_validate_outbound_url(
    url: str,
    *,
    allow_private: bool = False,
    allowed_hosts: Optional[set[str]] = None,
    resolve_dns: bool = True,
) -> str:
    """Async variant validating external URLs & redirect targets without blocking the event loop."""
    host, ip_literal = _parse_and_check_literal(url, allow_private=allow_private)
    if allowed_hosts and host in allowed_hosts:
        return url.strip()
    if ip_literal is None and resolve_dns:
        try:
            ips = await async_resolve_ips(host)
        except Exception as exc:
            raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
        if not ips:
            raise ValueError(f"Hostname '{host}' resolved to no addresses.")
        _check_host_and_ips(host, ips, allow_private=allow_private)
    return url.strip()


def sync_ssrf_event_hooks(
    *, allow_private: bool = False, allowed_hosts: Optional[set[str]] = None
) -> dict:
    """Returns httpx.Client event_hooks rejecting SSRF redirects & blocked hosts."""

    def _on_request(request: httpx.Request) -> None:
        try:
            validate_outbound_url(
                str(request.url), allow_private=allow_private, allowed_hosts=allowed_hosts
            )
        except ValueError as exc:
            raise httpx.UnsupportedProtocol(f"SSRF Guard blocked request: {exc}") from exc

    return {"request": [_on_request]}


def async_ssrf_event_hooks(
    *, allow_private: bool = False, allowed_hosts: Optional[set[str]] = None
) -> dict:
    """Returns httpx.AsyncClient event_hooks rejecting SSRF redirects & blocked hosts."""

    async def _on_request(request: httpx.Request) -> None:
        try:
            await async_validate_outbound_url(
                str(request.url), allow_private=allow_private, allowed_hosts=allowed_hosts
            )
        except ValueError as exc:
            raise httpx.UnsupportedProtocol(f"SSRF Guard blocked request: {exc}") from exc

    return {"request": [_on_request]}


def allow_private_for_target(target) -> bool:
    """True only when target already resolved cleanly to an authorized non-blocked private LAN IP."""
    from orion import config
    ip_str = getattr(target, "resolved_ip", "") or ""
    if not ip_str or not config.allow_private_scans():
        return False
    return is_private_ip(ip_str) and not _is_never_allowed_ip(ip_str)


def install_playwright_ssrf_route(page, *, allow_private: bool = False):
    """Attaches a Playwright route blocker to stop browser redirects/iframes to internal IPs."""

    async def _route_handler(route) -> None:
        url = route.request.url
        if url.startswith(("data:", "blob:", "about:")):
            await route.continue_()
            return
        try:
            await async_validate_outbound_url(url, allow_private=allow_private, resolve_dns=True)
            await route.continue_()
        except ValueError:
            logger.warning("Playwright SSRF Guard aborted navigation/subrequest to: %s", url)
            await route.abort()

    return page.route("**/*", _route_handler)
