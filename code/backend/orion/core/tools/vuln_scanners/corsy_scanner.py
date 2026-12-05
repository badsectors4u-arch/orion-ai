"""
Orion Security Platform — Corsy CORS Misconfiguration Scanner.

Audits Cross-Origin Resource Sharing (CORS) policies on target endpoints.
Detects critical CORS misconfigurations that allow malicious third-party origins
to exfiltrate user session cookies and private API responses.
"""
from __future__ import annotations

import logging
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from orion.core.schemas import SanitizedTarget, VulnerabilityItem
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

_STATIC_ASSET_EXTS = (".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")


class CorsyScanner(ToolInterface):
    name = "corsy"

    def __init__(self, timeout: float = 30.0) -> None:
        super().__init__(timeout=timeout)

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        urls = options.get("urls", [target.url])
        return await self.check_cors(urls, target)

    async def check_cors(self, urls: list[str], target: SanitizedTarget) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        domain = (target.hostname or "").lower()
        base_dom = domain[4:] if domain.startswith("www.") else domain
        allowed_hosts = {domain, base_dom, f"www.{base_dom}"}

        test_origins = [
            ("https://attacker-domain.com", "Arbitrary Origin Reflection"),
            ("null", "Null Origin Trusted"),
            (f"https://{domain}.attacker.com", "Subdomain Suffix Trust Bypass"),
            (f"https://attacker{domain}", "Domain Prefix Trust Bypass"),
        ]

        filtered_urls: list[str] = []
        for raw_u in list(dict.fromkeys(urls)):
            pu = urlparse(raw_u)
            if (pu.hostname or "").lower() not in allowed_hosts:
                continue
            if pu.path.lower().endswith(_STATIC_ASSET_EXTS):
                continue
            filtered_urls.append(raw_u)

        if not filtered_urls:
            filtered_urls = [target.url]

        wildcard_endpoints: list[str] = []
        async with httpx.AsyncClient(
            verify=False,
            timeout=6.0,
            follow_redirects=False,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            for u in filtered_urls[:10]:
                for origin, attack_type in test_origins:
                    try:
                        headers = {"Origin": origin}
                        resp = await client.get(u, headers=headers)
                        # Error / redirect responses (404, 401, 403, 301, 5xx) cannot leak authenticated API payloads
                        if resp.status_code != 200 or len(resp.text.strip()) < 20:
                            continue

                        acao = resp.headers.get("Access-Control-Allow-Origin", "").strip()
                        acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower().strip()
                        ctype = resp.headers.get("Content-Type", "").lower()

                        if acao == "*" and acac == "true":
                            vulns.append(
                                self.make_vuln(
                                    title="High-Risk CORS Wildcard Paired with Credentials",
                                    severity="high",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-942",
                                    cvss_score=7.4,
                                    description=f"Endpoint {u} returned 'Access-Control-Allow-Origin: *' with 'Access-Control-Allow-Credentials: true'.",
                                    remediation_steps=[
                                        "Replace wildcard '*' with an explicit trusted origin allowlist whenever credentials are enabled."
                                    ],
                                )
                            )
                            break

                        # Critical: Confirm dynamic reflection using second unrelated canary origin on 200 JSON/API/private responses
                        if acao == origin and acac == "true":
                            confirm_r = await client.get(u, headers={"Origin": "https://orion-cors-verify.invalid"})
                            if confirm_r.headers.get("Access-Control-Allow-Origin", "").strip() != "https://orion-cors-verify.invalid":
                                continue
                            is_api = ("json" in ctype or "xml" in ctype or resp.text.lstrip().startswith(("{", "[")))
                            sev = "critical" if is_api else "high"
                            score = 8.6 if is_api else 7.4
                            vulns.append(
                                self.make_vuln(
                                    title=f"Critical CORS Misconfiguration: {attack_type} with Credentials" if is_api else f"High-Risk CORS Misconfiguration: {attack_type} with Credentials",
                                    severity=sev,
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-942",
                                    cvss_score=score,
                                    description=(
                                        f"Endpoint {u} dynamically reflects arbitrary untrusted Origins ('{origin}' and canary domain) in Access-Control-Allow-Origin "
                                        f"while setting Access-Control-Allow-Credentials to true (HTTP 200). Malicious sites can "
                                        f"read authenticated private responses via JavaScript."
                                    ),
                                    remediation_steps=[
                                        "Do not dynamically reflect the incoming Origin header into Access-Control-Allow-Origin.",
                                        "Maintain a strict server-side whitelist of authorized frontend origins.",
                                        "Never combine 'Access-Control-Allow-Credentials: true' with wildcards or unvalidated origins."
                                    ],
                                )
                            )
                            break  # Found confirmed issue on this URL, move to next

                        # Medium: Reflects arbitrary origin without credentials on API endpoints
                        elif acao == origin and attack_type == "Arbitrary Origin Reflection" and ("json" in ctype or "/api/" in u.lower() or "/rest/" in u.lower()):
                            vulns.append(
                                self.make_vuln(
                                    title="Overly Permissive CORS Origin Reflection",
                                    severity="medium",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-942",
                                    cvss_score=5.3,
                                    description=f"API endpoint {u} reflects arbitrary Origin headers without credential sharing.",
                                    remediation_steps=[
                                        "Implement an explicit origin whitelist instead of reflecting all origins."
                                    ],
                                )
                            )
                            break

                        if acao == "*" and any(k in u.lower() for k in ("/api/", "/rest/", "/auth", "/user", "/admin", "/basket", "/order")):
                            if u not in wildcard_endpoints:
                                wildcard_endpoints.append(u)
                            break
                    except Exception:
                        pass

        if wildcard_endpoints and not any("CORS" in v.title for v in vulns):
            sample = ", ".join(wildcard_endpoints[:4])
            vulns.append(
                self.make_vuln(
                    title="Overly Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                    severity="medium",
                    service="http",
                    port=target.effective_port,
                    cve_id="CWE-942",
                    cvss_score=5.3,
                    description=(
                        f"Sensitive API/application endpoints ({sample}) expose 'Access-Control-Allow-Origin: *', "
                        "permitting any external origin to issue cross-site reads of API responses."
                    ),
                    remediation_steps=[
                        "Restrict Access-Control-Allow-Origin on authenticated or internal APIs to trusted frontend origins."
                    ],
                )
            )

        return vulns

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []

