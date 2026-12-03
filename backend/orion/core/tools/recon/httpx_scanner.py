"""
Orion Security Platform — HTTPX Tech Fingerprinting Scanner.

Wraps ProjectDiscovery's `httpx` Go binary to detect:
- HTTP status code and title
- Web server banners
- Technology stack (-tech-detect)
- CDN providers
- TLS configuration

Provides graceful Python fallback via `httpx` library if the binary is absent.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
from typing import Any, Optional

import httpx as python_httpx
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks
from orion.core.schemas import SanitizedTarget, TechFingerprint, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)


_HEADER_SERVER_HINTS: tuple[tuple[str, str], ...] = (
    ("nginx", "Nginx"),
    ("apache", "Apache HTTP Server"),
    ("litespeed", "LiteSpeed"),
    ("caddy", "Caddy"),
    ("microsoft-iis", "Microsoft IIS"),
    ("openresty", "OpenResty"),
    ("envoy", "Envoy Proxy"),
    ("gunicorn", "Gunicorn"),
    ("uvicorn", "Uvicorn"),
    ("werkzeug", "Werkzeug / Flask"),
    ("express", "Express.js"),
    ("kestrel", "ASP.NET Kestrel"),
)

_COOKIE_HINTS: tuple[tuple[str, str], ...] = (
    ("phpsessid", "PHP"),
    ("jsessionid", "Java / Servlet"),
    ("asp.net_sessionid", "ASP.NET"),
    (".aspxauth", "ASP.NET"),
    ("laravel_session", "Laravel"),
    ("csrftoken", "Django"),
    ("_rails_session", "Ruby on Rails"),
    ("connect.sid", "Express.js"),
    ("__cf_bm", "Cloudflare"),
    ("cf_clearance", "Cloudflare"),
)

_BODY_TECH_HINTS: tuple[tuple[str, str], ...] = (
    ("/_next/static/", "Next.js"),
    ("__next_data__", "Next.js"),
    ("/_nuxt/", "Nuxt.js"),
    ("__nuxt__", "Nuxt.js"),
    ("ng-version", "Angular"),
    ("@angular/core", "Angular"),
    ("data-reactroot", "React"),
    ('id="root"', "React"),
    ("_reactlistening", "React"),
    ("vue.min.js", "Vue.js"),
    ("vue.global", "Vue.js"),
    ("__vue__", "Vue.js"),
    ("sveltekit", "SvelteKit"),
    ("astro-island", "Astro"),
    ("/@vite/client", "Vite"),
    ("wp-content", "WordPress"),
    ("wp-includes", "WordPress"),
    ("woocommerce", "WooCommerce"),
    ("cdn.shopify.com", "Shopify"),
    ("shopify.theme", "Shopify"),
    ("drupal.js", "Drupal"),
    ("/media/jui/", "Joomla"),
    ("mage/cookies", "Magento"),
    ("bootstrap.min.css", "Bootstrap"),
    ("bootstrap.bundle", "Bootstrap"),
    ("jquery.min.js", "jQuery"),
    ("tailwindcss", "Tailwind CSS"),
    ("swagger-ui", "Swagger / OpenAPI"),
    ("googletagmanager.com", "Google Tag Manager"),
    ("google-analytics.com", "Google Analytics"),
    ("js.stripe.com", "Stripe"),
    ("sentry.io", "Sentry"),
)


def _detect_stack(headers_dict: dict[str, str], body: str, server: Optional[str]) -> tuple[list[str], Optional[str]]:
    """Extract deduplicated technologies and CDN/edge provider from headers, cookies, and HTML."""
    techs: list[str] = []
    cdn: Optional[str] = None
    low_body = body.lower()
    server_low = (server or "").lower()
    cookies_low = headers_dict.get("set-cookie", "").lower()

    if "cf-ray" in headers_dict or "cloudflare" in server_low or "__cf_bm" in cookies_low:
        cdn = "Cloudflare"
    elif "x-amz-cf-id" in headers_dict or "cloudfront" in server_low:
        cdn = "Amazon CloudFront"
    elif "x-akamai-transformed" in headers_dict:
        cdn = "Akamai"
    elif "x-vercel-id" in headers_dict or "vercel" in server_low:
        cdn = "Vercel"
    elif "x-nf-request-id" in headers_dict or "netlify" in server_low:
        cdn = "Netlify"
    elif "fastly-restarts" in headers_dict or "fastly" in headers_dict.get("via", "").lower():
        cdn = "Fastly"

    if server:
        techs.append(server.split("/")[0].strip())
        for needle, label in _HEADER_SERVER_HINTS:
            if needle in server_low and label not in techs:
                techs.append(label)

    for hdr_name in ("x-powered-by", "x-generator"):
        val = headers_dict.get(hdr_name, "").strip()
        if val:
            techs.append(val)

    if "x-aspnet-version" in headers_dict or "x-aspnetmvc-version" in headers_dict:
        techs.append("ASP.NET")

    for needle, label in _COOKIE_HINTS:
        if needle in cookies_low:
            techs.append(label)

    for needle, label in _BODY_TECH_HINTS:
        if needle in low_body:
            techs.append(label)

    gen_meta = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.I)
    if gen_meta:
        techs.append(gen_meta.group(1).strip())

    if cdn:
        techs.append(cdn)

    # Preserve order and remove empty/duplicate items (case-insensitive)
    seen: set[str] = set()
    unique_techs: list[str] = []
    for item in techs:
        clean = item.strip()
        if clean and clean.lower() not in seen:
            seen.add(clean.lower())
            unique_techs.append(clean)
    return unique_techs, cdn


class HttpxScanner(ToolInterface):
    name = "httpx"

    def __init__(self, timeout: float = 30.0) -> None:
        super().__init__(timeout=timeout)
        self.last_fingerprint: Optional[TechFingerprint] = None

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        fingerprint, vulns = await self.fingerprint(target, options)
        self.last_fingerprint = fingerprint
        return vulns

    async def fingerprint(
        self,
        target: SanitizedTarget,
        options: Optional[dict[str, Any]] = None,
    ) -> tuple[TechFingerprint, list[VulnerabilityItem]]:
        """
        Execute httpx and return both the structured TechFingerprint and any
        immediate informational / misconfiguration findings.
        """
        options = options or {}
        httpx_bin = shutil.which("httpx")

        if httpx_bin:
            try:
                cmd = [
                    httpx_bin,
                    "-u", target.url,
                    "-silent",
                    "-json",
                    "-tech-detect",
                    "-status-code",
                    "-title",
                    "-server",
                    "-tls-grab",
                ]
                returncode, stdout, stderr = await self.run_subprocess(cmd)
                if returncode == 0 and stdout.strip():
                    return self._parse_httpx_json(stdout, target)
            except Exception as e:
                logger.warning(f"Binary httpx failed, falling back to python httpx: {e}")

        # Fallback using Python httpx
        return await self._python_fallback(target)

    def _parse_httpx_json(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> tuple[TechFingerprint, list[VulnerabilityItem]]:
        """Parse JSON output from projectdiscovery/httpx."""
        fingerprint = TechFingerprint()
        vulns: list[VulnerabilityItem] = []

        try:
            for line in raw_output.splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                data = json.loads(line)

                server = data.get("webserver") or data.get("server")
                technologies = data.get("tech", []) or []
                status_code = data.get("status_code", 0)
                title = data.get("title", "")
                cdn = data.get("cdn_name") or data.get("cdn")
                ip = data.get("host") or target.resolved_ip
                tls = data.get("tls", {})
                tls_version = tls.get("version") if isinstance(tls, dict) else None

                fingerprint = TechFingerprint(
                    server=server,
                    technologies=technologies,
                    cdn=cdn,
                    status_code=status_code,
                    title=title,
                    ip=ip,
                    tls_version=tls_version,
                    headers=data.get("header", {}) if isinstance(data.get("header"), dict) else {},
                )

                # Check for informational vulnerability: Server banner exposure
                if server and re.search(r"/\d+(\.\d+)*", server):
                    vulns.append(
                        self.make_vuln(
                            title=f"Web Server Version Disclosure: {server}",
                            severity="info",
                            service="http",
                            port=target.effective_port,
                            description=(
                                f"The server exposed detailed version information: '{server}'. "
                                "Attackers can use known vulnerabilities targeting this specific build."
                            ),
                            remediation_steps=[
                                "Disable version disclosure in web server configuration (e.g. server_tokens off in Nginx, ServerTokens Prod in Apache)."
                            ],
                        )
                    )
                break
        except Exception as e:
            logger.warning(f"Error parsing httpx JSON: {e}")

        return fingerprint, vulns

    async def _python_fallback(
        self,
        target: SanitizedTarget,
    ) -> tuple[TechFingerprint, list[VulnerabilityItem]]:
        """Pure-Python fingerprinting fallback."""
        vulns: list[VulnerabilityItem] = []
        techs: list[str] = []
        server: Optional[str] = None
        status_code: int = 0
        title: Optional[str] = None
        cdn: Optional[str] = None
        headers_dict: dict[str, str] = {}

        try:
            async with python_httpx.AsyncClient(
                verify=False,
                timeout=10.0,
                follow_redirects=True,
                event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
            ) as client:
                resp = await client.get(target.url)
                status_code = resp.status_code
                headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                server = headers_dict.get("server")
                body = resp.text
                match = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if match:
                    title = match.group(1).strip()

                techs, cdn = _detect_stack(headers_dict, body, server)

                if server and re.search(r"/\d+(\.\d+)*", server):
                    vulns.append(
                        self.make_vuln(
                            title=f"Web Server Version Disclosure: {server}",
                            severity="info",
                            service="http",
                            port=target.effective_port,
                            description=(
                                f"Web server version banner exposed: '{server}'."
                            ),
                            remediation_steps=[
                                "Configure web server to suppress banner tokens."
                            ],
                        )
                    )
        except Exception as e:
            logger.warning(f"Python httpx fallback error: {e}")

        fingerprint = TechFingerprint(
            server=server,
            technologies=techs,
            cdn=cdn,
            status_code=status_code,
            title=title,
            ip=target.resolved_ip,
            tls_version="TLS 1.2/1.3" if target.scheme == "https" else None,
            headers=headers_dict,
        )
        return fingerprint, vulns

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        _, vulns = self._parse_httpx_json(raw_output, target)
        return vulns

