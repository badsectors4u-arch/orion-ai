"""
Orion Security Platform — Corsy CORS Misconfiguration Scanner.

Audits Cross-Origin Resource Sharing (CORS) policies on target endpoints.
Detects critical CORS misconfigurations that allow malicious third-party origins
to exfiltrate user session cookies and private API responses.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

import httpx
from orion.core.schemas import SanitizedTarget, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)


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
        domain = target.hostname

        test_origins = [
            ("https://attacker-domain.com", "Arbitrary Origin Reflection"),
            ("null", "Null Origin Trusted"),
            (f"https://{domain}.attacker.com", "Subdomain Suffix Trust Bypass"),
            (f"https://attacker{domain}", "Domain Prefix Trust Bypass"),
        ]

        wildcard_endpoints: list[str] = []
        async with httpx.AsyncClient(verify=False, timeout=6.0) as client:
            for u in list(dict.fromkeys(urls))[:10]:
                for origin, attack_type in test_origins:
                    try:
                        headers = {"Origin": origin}
                        resp = await client.get(u, headers=headers)
                        acao = resp.headers.get("Access-Control-Allow-Origin", "").strip()
                        acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower().strip()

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

                        # Critical: Reflects attacker origin and allows credentials
                        if acao == origin and acac == "true":
                            vulns.append(
                                self.make_vuln(
                                    title=f"Critical CORS Misconfiguration: {attack_type} with Credentials",
                                    severity="critical",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-942",
                                    cvss_score=8.6,
                                    description=(
                                        f"Endpoint {u} reflects untrusted Origin '{origin}' in Access-Control-Allow-Origin "
                                        f"while setting Access-Control-Allow-Credentials to true. Malicious sites can "
                                        f"read authenticated private responses via JavaScript."
                                    ),
                                    remediation_steps=[
                                        "Do not dynamically reflect the incoming Origin header into Access-Control-Allow-Origin.",
                                        "Maintain a strict server-side whitelist of authorized frontend origins.",
                                        "Never combine 'Access-Control-Allow-Credentials: true' with wildcards or unvalidated origins."
                                    ],
                                )
                            )
                            break  # Found critical on this URL, move to next

                        # Medium: Reflects arbitrary origin without credentials
                        elif acao == origin and attack_type == "Arbitrary Origin Reflection":
                            vulns.append(
                                self.make_vuln(
                                    title="Overly Permissive CORS Origin Reflection",
                                    severity="medium",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-942",
                                    cvss_score=5.3,
                                    description=f"Endpoint {u} reflects arbitrary Origin headers without credential sharing.",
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

