"""Turns captured HTTP/TLS observations into findings. Pure functions: every finding quotes what was observed."""
import re
from datetime import datetime, timedelta
from typing import Optional

from orion.scoring import bump

LEGACY_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
_VERSION = re.compile(r"\d+\.\d+")


def _f(host, port, key, sev, public, title, desc, fix, evidence, tool="orion-web", bump_public=True):
    return {"asset": host, "port": port, "rule_key": key,
            "severity": bump(sev) if (public and bump_public) else sev,
            "title": title, "description": desc, "remediation": fix, "evidence": evidence, "tool": tool}


def cookie_name(set_cookie: str) -> str:
    return set_cookie.split("=", 1)[0].strip()


def analyze_http(url: str, status: int, headers: dict, set_cookies: list, scope_class: str,
                 host: str, port: Optional[int]) -> list:
    """`headers` must have lower-case names. Cookie VALUES are never stored, only names and flags."""
    public = scope_class == "public"
    https = url.lower().startswith("https://")
    where = f"GET {url} returned HTTP {status}"
    out = []

    if not https:
        out.append(_f(host, port, "plain-http", "medium", public, "Site served over unencrypted HTTP",
                      "The page is delivered without encryption, so traffic can be read or altered on the network.",
                      "Serve the site over HTTPS and redirect all HTTP traffic to it.",
                      f"{where} over http:// and the final URL stayed on http://."))
    else:
        if "strict-transport-security" not in headers:
            out.append(_f(host, port, "no-hsts", "low", public, "HSTS header missing",
                          "Without Strict-Transport-Security browsers may be downgraded to HTTP.",
                          "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                          f"{where} without a Strict-Transport-Security header."))
    csp = headers.get("content-security-policy", "")
    if not csp:
        out.append(_f(host, port, "no-csp", "low", public, "Content-Security-Policy header missing",
                      "CSP limits what a page can load and run and reduces the impact of XSS.",
                      "Define a Content-Security-Policy suited to the application.",
                      f"{where} without a Content-Security-Policy header."))
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        out.append(_f(host, port, "no-nosniff", "low", public, "X-Content-Type-Options header missing",
                      "Browsers may MIME-sniff responses and execute content as a different type.",
                      "Send X-Content-Type-Options: nosniff.", f"{where} without 'X-Content-Type-Options: nosniff'.",
                      bump_public=False))
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        out.append(_f(host, port, "no-clickjack", "low", public, "Clickjacking protection missing",
                      "The page can be embedded in another site's frame and used for clickjacking.",
                      "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                      f"{where} without X-Frame-Options or a CSP frame-ancestors directive.", bump_public=False))
    if "referrer-policy" not in headers:
        out.append(_f(host, port, "no-referrer-policy", "info", public, "Referrer-Policy header missing",
                      "Full URLs may be sent to other sites in the Referer header.",
                      "Send Referrer-Policy: strict-origin-when-cross-origin or stricter.",
                      f"{where} without a Referrer-Policy header.", bump_public=False))
    server = headers.get("server", "")
    if _VERSION.search(server):
        out.append(_f(host, port, "server-version", "low", public, "Server software version disclosed",
                      "Version banners help attackers pick known exploits.",
                      "Remove version details from the Server header.",
                      f"Response header 'Server: {server[:120]}'.", bump_public=False))
    powered = headers.get("x-powered-by", "")
    if powered:
        out.append(_f(host, port, "x-powered-by", "low", public, "X-Powered-By header discloses technology",
                      "Technology banners help attackers target known weaknesses.",
                      "Remove the X-Powered-By header.", f"Response header 'X-Powered-By: {powered[:120]}'.",
                      bump_public=False))
    for raw in set_cookies:
        name, attrs = cookie_name(raw), raw.lower()
        if https and "secure" not in attrs:
            out.append(_f(host, port, f"cookie-secure:{name}", "low", public, "Cookie without the Secure flag",
                          "The cookie can be sent over unencrypted connections.", "Set the Secure attribute.",
                          f"Cookie '{name}' was set without the Secure attribute."))
        if "httponly" not in attrs:
            out.append(_f(host, port, f"cookie-httponly:{name}", "low", public, "Cookie without the HttpOnly flag",
                          "Scripts can read the cookie, which makes session theft easier after an XSS flaw.",
                          "Set the HttpOnly attribute.", f"Cookie '{name}' was set without the HttpOnly attribute."))
        if "samesite" not in attrs:
            out.append(_f(host, port, f"cookie-samesite:{name}", "low", public, "Cookie without a SameSite attribute",
                          "The cookie may be sent on cross-site requests.", "Set SameSite=Lax or Strict.",
                          f"Cookie '{name}' was set without a SameSite attribute.", bump_public=False))
    return out


def analyze_no_redirect(host: str, port: Optional[int], http_url: str, status: int, scope_class: str) -> list:
    return [_f(host, port, "no-https-redirect", "low", scope_class == "public",
               "HTTP does not redirect to HTTPS",
               "Visitors who type the address without https:// stay on an unencrypted connection.",
               "Redirect all HTTP requests to the HTTPS site (HTTP 301).",
               f"GET {http_url} returned HTTP {status} instead of redirecting to https://.")]


def analyze_tls(host: str, port: int, protocol: str, not_after: Optional[datetime],
                verify_error: Optional[str], now: datetime, scope_class: str) -> list:
    public = scope_class == "public"
    out = []
    if verify_error:
        out.append(_f(host, port, "tls-untrusted", "medium", public, "TLS certificate is not trusted",
                      "Browsers show warnings and users cannot be sure they reach the real server.",
                      "Install a certificate from a trusted CA that matches the host name.",
                      f"Certificate verification for {host}:{port} failed: {verify_error[:200]}."))
    if not_after is not None:
        if not_after <= now:
            out.append(_f(host, port, "tls-expired", "high", public, "TLS certificate has expired",
                          "Expired certificates break trust and cause browser errors.", "Renew the certificate.",
                          f"Certificate for {host}:{port} expired on {not_after:%Y-%m-%d}.", bump_public=False))
        elif not_after <= now + timedelta(days=30):
            out.append(_f(host, port, "tls-expiring", "medium", public, "TLS certificate expires soon",
                          "The certificate will expire within 30 days.", "Renew the certificate before it expires.",
                          f"Certificate for {host}:{port} expires on {not_after:%Y-%m-%d}.", bump_public=False))
    if protocol in LEGACY_TLS:
        out.append(_f(host, port, "tls-legacy", "high", public, "Legacy TLS version negotiated",
                      "TLS 1.1 and older have known weaknesses.", "Disable TLS 1.1 and older; require TLS 1.2+.",
                      f"{host}:{port} negotiated {protocol}.", bump_public=False))
    return out
