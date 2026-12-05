"""Network I/O for web scans: read-only requests to the authorized host. All analysis lives in webcheck.py."""
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Optional

import httpx
from cryptography import x509

from orion import scope, webcheck
from orion.errors import ToolError

UA = {"User-Agent": "Orion-Scanner/1.0 (authorized security assessment)"}
MAX_REDIRECTS = 3


def guard_host(host: str, scope_class: str) -> None:
    """Resolve the host now and refuse blocked / mismatched addresses (DNS rebinding protection)."""
    try:
        ipaddress.ip_address(host)
        return                                  # IP literals were validated when the scan was created
    except ValueError:
        pass
    reason = scope.check_resolved(scope_class, scope.resolve_host(host))
    if reason:
        raise ToolError(reason)


def _check_peer(response, scope_class: str) -> None:
    """After connecting, verify the address we actually reached (best effort)."""
    addr = response.extensions.get("_cached_server_addr")
    if not addr:
        try:
            stream = response.extensions.get("network_stream")
            if stream:
                addr = stream.get_extra_info("server_addr")
        except (KeyError, AttributeError, OSError):
            return
    if addr:
        try:
            reason = scope.check_resolved(scope_class, [str(addr[0])])
            if reason:
                raise ToolError("Connected address rejected: " + reason)
        except ToolError:
            raise
        except Exception:
            return


def _get(url: str, verify: bool) -> httpx.Response:
    with httpx.Client(timeout=10, verify=verify, follow_redirects=False, headers=UA) as client:
        res = client.get(url)
        try:
            stream = res.extensions.get("network_stream")
            if stream:
                res.extensions["_cached_server_addr"] = stream.get_extra_info("server_addr")
        except Exception:
            pass
        return res


def _fetch(url: str, state: dict) -> httpx.Response:
    """GET with one retry that skips certificate verification (the TLS step reports the certificate problem)."""
    try:
        return _get(url, state["verify"])
    except httpx.ConnectError as exc:
        if state["verify"] and "CERTIFICATE_VERIFY_FAILED" in str(exc):
            state["verify"] = False
            return _fetch(url, state)
        raise ToolError(f"Could not connect to {url}: {str(exc)[:150]}")
    except httpx.HTTPError as exc:
        raise ToolError(f"Request to {url} failed: {type(exc).__name__}")


def http_checks(base_url: str, scope_class: str) -> list:
    scheme, host, port = scope.web_url_parts(base_url)
    guard_host(host, scope_class)
    state = {"verify": True}
    url = base_url + "/"
    for _ in range(MAX_REDIRECTS + 1):
        response = _fetch(url, state)
        _check_peer(response, scope_class)
        if response.status_code in (301, 302, 303, 307, 308) and "location" in response.headers:
            nxt = str(httpx.URL(url).join(response.headers["location"]))
            if httpx.URL(nxt).host != host:     # never follow a redirect to another host
                break
            url = nxt
            continue
        break
    headers = {k.lower(): v for k, v in response.headers.items()}
    findings = webcheck.analyze_http(url, response.status_code, headers,
                                     response.headers.get_list("set-cookie"), scope_class, host, port)
    if scheme == "https" and (port in (None, 443)):
        try:
            plain = _get(f"http://{host}/", True)
            _check_peer(plain, scope_class)
            if plain.status_code == 200:
                findings += webcheck.analyze_no_redirect(host, 80, f"http://{host}/", plain.status_code, scope_class)
        except httpx.HTTPError:
            pass                                # no plain-HTTP listener: nothing to report
    return findings


def tls_checks(host: str, port: Optional[int], scheme: str, scope_class: str) -> tuple:
    """Returns (findings, note). Skips quietly when the site has no HTTPS."""
    guard_host(host, scope_class)
    tls_port = port or 443
    if scheme == "http" and port not in (None, 443):
        tls_port = 443
    verify_error, der, proto = None, None, ""
    try:
        with socket.create_connection((host, tls_port), timeout=10) as sock:
            reason = scope.check_resolved(scope_class, [sock.getpeername()[0]])
            if reason:
                raise ToolError("Connected address rejected: " + reason)
            try:
                with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                    der, proto = tls.getpeercert(binary_form=True), tls.version() or ""
            except ssl.SSLCertVerificationError as exc:
                verify_error = exc.verify_message or str(exc)
        if der is None:                         # verification failed: read the certificate without trusting it
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection((host, tls_port), timeout=10) as sock2:
                with ctx.wrap_socket(sock2, server_hostname=host) as tls:
                    der, proto = tls.getpeercert(binary_form=True), tls.version() or ""
    except ToolError:
        raise
    except (OSError, ssl.SSLError) as exc:
        return [], f"No HTTPS service answered on port {tls_port} ({type(exc).__name__})."
    not_after = x509.load_der_x509_certificate(der).not_valid_after_utc if der else None
    return webcheck.analyze_tls(host, tls_port, proto, not_after, verify_error,
                                datetime.now(timezone.utc), scope_class), ""
