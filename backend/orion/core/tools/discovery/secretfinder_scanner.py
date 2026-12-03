"""
Orion Security Platform — SecretFinder Sensitive Secret & Credential Hunter.

Analyzes JavaScript source code and client bundles to detect leaked API keys,
cloud credentials (AWS, Google, Stripe, GitHub, Firebase, Twilio), and JWT tokens.
Produces both structured SecretLeak entries and critical/high VulnerabilityItem findings.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Optional

import httpx
from orion.core.schemas import SanitizedTarget, SecretLeak, Severity, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

# High-confidence credential regex patterns
SECRET_PATTERNS = [
    (
        "AWS Access Key ID",
        re.compile(r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"),
        "critical",
    ),
    (
        "Google Cloud / Firebase API Key",
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        "high",
    ),
    (
        "Stripe Live API Key",
        re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        "critical",
    ),
    (
        "GitHub Personal Access Token",
        re.compile(r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}"),
        "critical",
    ),
    (
        "Slack Webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+"),
        "high",
    ),
    (
        "Generic JWT Token",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "medium",
    ),
    (
        "Private RSA / SSH Key",
        re.compile(r"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----"),
        "critical",
    ),
    (
        "Hardcoded OAuth / API Client Secret",
        re.compile(r"(?:client_secret|api_?key|secret_?key|auth_?token)\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{12,}['\"]", re.I),
        "high",
    ),
    (
        "Hardcoded Basic / Bearer Authorization Header",
        re.compile(r"Authorization[\"']?\s*[:=]\s*['\"](?:Basic|Bearer)\s+[A-Za-z0-9+/=._-]{12,}['\"]", re.I),
        "high",
    ),
]

VULN_JS_COMPONENTS = [
    ("jQuery (< 3.5.0 XSS CVE-2020-11022)", re.compile(r"jQuery\s+v?(?:1\.|2\.|3\.[0-4]\.)\d+", re.I), "CVE-2020-11022", 6.1),
    ("AngularJS 1.x (End-of-Life Template Injection)", re.compile(r"AngularJS\s+v?1\.\d+\.\d+", re.I), "CWE-1104", 6.5),
    ("Lodash (< 4.17.21 Prototype Pollution CVE-2021-23337)", re.compile(r"lodash(?:\.min)?\.js[^0-9]{0,20}(?:1\.|2\.|3\.|4\.(?:[0-9]|1[0-6])\.|4\.17\.(?:[0-9]|1\d|20)\b)", re.I), "CVE-2021-23337", 7.2),
]


class SecretFinderScanner(ToolInterface):
    name = "secretfinder"

    def __init__(self, timeout: float = 30.0) -> None:
        super().__init__(timeout=timeout)
        self.leaked_secrets: list[SecretLeak] = []

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        js_urls = options.get("js_urls", [])
        secrets, vulns = await self.find_secrets(js_urls, target)
        self.leaked_secrets = secrets
        return vulns

    async def find_secrets(
        self,
        js_urls: list[str],
        target: SanitizedTarget,
    ) -> tuple[list[SecretLeak], list[VulnerabilityItem]]:
        """Scans JS resources for leaked secrets."""
        secrets: list[SecretLeak] = []
        vulns: list[VulnerabilityItem] = []
        seen_titles: set[str] = set()

        async with httpx.AsyncClient(verify=False, timeout=8.0) as client:
            for js_url in js_urls[:18]:
                try:
                    resp = await client.get(js_url)
                    if resp.status_code != 200:
                        continue

                    body = resp.text[:3_000_000]
                    for comp_name, comp_re, comp_cve, comp_cvss in VULN_JS_COMPONENTS:
                        if comp_re.search(body):
                            ctitle = f"Outdated / Vulnerable Client-Side Component: {comp_name}"
                            if ctitle not in seen_titles:
                                seen_titles.add(ctitle)
                                vulns.append(
                                    self.make_vuln(
                                        title=ctitle,
                                        severity="medium",
                                        service="http",
                                        port=target.effective_port,
                                        cve_id=comp_cve,
                                        cvss_score=comp_cvss,
                                        description=(
                                            f"Frontend bundle `{js_url}` ships signatures of `{comp_name}`, "
                                            "exposing known client-side XSS or prototype-pollution security risks."
                                        ),
                                        remediation_steps=[
                                            f"Upgrade {comp_name.split('(')[0].strip()} to the latest vendor-supported release.",
                                            "Enforce automated SCA dependency auditing (npm audit / Snyk) in CI/CD."
                                        ],
                                    )
                                )

                    lines = body.splitlines()
                    for line_num, line in enumerate(lines, 1):
                        if len(line) > 2000:
                            # Inspect bounded slices only on heavily minified single-line bundles
                            line_slices = [m.group(0) for _, rx, _ in SECRET_PATTERNS for m in [rx.search(line)] if m]
                            if not line_slices:
                                continue
                        for secret_type, regex, severity in SECRET_PATTERNS:
                            matches = regex.findall(line)
                            for match in matches[:3]:
                                match_str = str(match)
                                redacted = match_str[:4] + "..." + match_str[-4:] if len(match_str) > 8 else "***"
                                vtitle = f"Leaked Credential in Frontend Code: {secret_type}"
                                if vtitle in seen_titles:
                                    continue
                                seen_titles.add(vtitle)

                                leak = SecretLeak(
                                    type=secret_type,
                                    value=redacted,
                                    file=js_url,
                                    line=line_num,
                                    severity=severity,  # type: ignore[arg-type]
                                )
                                secrets.append(leak)

                                vulns.append(
                                    self.make_vuln(
                                        title=vtitle,
                                        severity=severity,
                                        service="http",
                                        port=target.effective_port,
                                        cve_id="CWE-798",
                                        cvss_score=8.6 if severity == "critical" else 7.5,
                                        description=(
                                            f"Found {secret_type} exposed publicly in JavaScript bundle: {js_url} "
                                            f"(Line {line_num}). Exposed token: {redacted}"
                                        ),
                                        remediation_steps=[
                                            f"Immediately revoke and rotate the exposed {secret_type}.",
                                            "Move API calls requiring secret credentials to backend proxy endpoints.",
                                            "Implement automated secret scanning (e.g. GitGuardian or TruffleHog) in CI/CD."
                                        ],
                                    )
                                )
                except Exception as e:
                    logger.debug(f"SecretFinder error on {js_url}: {e}")

        return secrets, vulns

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []
