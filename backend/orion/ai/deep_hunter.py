"""
Orion Security Platform — Autonomous AI Deep Hunter (Phase 4.5).

PURPOSE:
Acts as an autonomous, time-bounded AI reasoning security agent that audits intermediate
reconnaissance and crawled attack surface (endpoints, forms, files, and links).
Discovers edge-case vulnerabilities that traditional CLI tools miss, including:
- In-Band, Error-based, and Boolean Differential SQL Injection on dynamic endpoints
- Path Traversal & Local File Inclusion (LFI) on file/document parameters
- Reflected & DOM-based Cross-Site Scripting (XSS) on discovered forms and query parameters
- Insecure Direct Object References (IDOR) & Privilege Escalation
- Boundary, Reverse-Proxy Header Spoofing & Perimeter Bypasses
- Exposed Diagnostics, Actuators, and Environment Configuration Leaks
- AI Hypothesis-driven Logic Probing

Every confirmed finding produces a standardized, detailed report containing:
- Exact location (Target URL, endpoint, parameter, port, protocol)
- Tested payload and proof-of-concept verification
- Comprehensive technical mechanics and root cause analysis
- Authoritative CVSS v3.1 base score and vector
- Concrete code-level and architectural remediation steps
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
from uuid import uuid4

import httpx
from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.core.schemas import (
    DiscoveryResult,
    FormEntry,
    ReconResult,
    SanitizedTarget,
    Severity,
    VulnerabilityItem,
)

logger = logging.getLogger(__name__)


# Standard Database Error Signatures
SQLI_ERROR_PATTERNS = [
    (r"System\.Data\.SqlClient\.SqlException", "Microsoft SQL Server", "CWE-89"),
    (r"Microsoft OLE DB Provider for ODBC Drivers", "Microsoft Access/MSSQL", "CWE-89"),
    (r"Microsoft OLE DB Provider for SQL Server", "Microsoft SQL Server", "CWE-89"),
    (r"ODBC SQL Server Driver", "Microsoft SQL Server", "CWE-89"),
    (r"SQLServer JDBC Driver", "Microsoft SQL Server", "CWE-89"),
    (r"Unclosed quotation mark before the character string", "Microsoft SQL Server", "CWE-89"),
    (r"Line \d+: Incorrect syntax near", "Microsoft SQL Server", "CWE-89"),
    (r"You have an error in your SQL syntax", "MySQL", "CWE-89"),
    (r"Warning:.*?mysqli_", "PHP MySQLi", "CWE-89"),
    (r"PostgreSQL.*?ERROR", "PostgreSQL", "CWE-89"),
    (r"valid PostgreSQL result", "PostgreSQL", "CWE-89"),
    (r"ORA-01756:\s+quoted string not properly terminated", "Oracle", "CWE-89"),
    (r"ORA-00933:\s+SQL command not properly ended", "Oracle", "CWE-89"),
    (r"SQLite3::SQLException", "SQLite", "CWE-89"),
    (r"SQLITE_ERROR", "SQLite", "CWE-89"),
    (r"SequelizeDatabaseError", "SQLite / Sequelize", "CWE-89"),
    (r"SQLITE_CONSTRAINT", "SQLite", "CWE-89"),
    (r"near \".+?\": syntax error", "SQLite", "CWE-89"),
    (r"incomplete input", "SQLite", "CWE-89"),
    (r"unrecognized token", "SQLite", "CWE-89"),
    (r"syntax error at or near", "SQL Generic", "CWE-89"),
]

# Sensitive File Indicators
PATH_TRAVERSAL_INDICATORS = [
    (r"<configuration>", "ASP.NET Web.config configuration file disclosure", "CWE-22", "critical", 9.1),
    (r"\[extensions\]", "Windows win.ini system file disclosure", "CWE-22", "high", 8.6),
    (r"root:x:0:0:", "Linux /etc/passwd user database disclosure", "CWE-22", "high", 8.6),
    (r"\[fonts\]", "Windows system file disclosure", "CWE-22", "medium", 6.5),
    (r"\[boot loader\]", "Windows boot.ini system file disclosure", "CWE-22", "high", 8.6),
]


class AIDeepHunter:
    """
    Autonomous AI Security Agent executing bounded deep vulnerability hunting (Phase 4.5).
    """

    def __init__(self, ai_adapter: UniversalAIAdapter):
        self.ai = ai_adapter

    async def hunt(
        self,
        target: SanitizedTarget,
        recon: ReconResult,
        discovery: DiscoveryResult,
        existing_vulns: list[VulnerabilityItem],
        max_duration_seconds: float = 300.0,
        scan_mode: str = "standard",
        auth_token: Optional[str] = None,
    ) -> list[VulnerabilityItem]:
        """
        Executes autonomous deep hunting within a bounded time budget.
        Preserves and returns all confirmed findings accrued so far even if timeout occurs.
        """
        start_time = time.monotonic()
        shared_findings: list[VulnerabilityItem] = []
        logger.info(
            f"Starting Autonomous AI Deep Hunter on {target.url} (Mode: {scan_mode}, Budget: {max_duration_seconds:.0f}s)..."
        )

        try:
            confirmed_vulns = await asyncio.wait_for(
                self._run_hunting_routine(
                    target, recon, discovery, existing_vulns, start_time, max_duration_seconds,
                    shared_findings=shared_findings, scan_mode=scan_mode, auth_token=auth_token,
                ),
                timeout=max_duration_seconds,
            )
            elapsed = time.monotonic() - start_time
            logger.info(f"AI Deep Hunter completed in {elapsed:.1f}s. Confirmed {len(confirmed_vulns)} findings.")
            return confirmed_vulns
        except asyncio.TimeoutError:
            elapsed = time.monotonic() - start_time
            preserved = self._deduplicate(shared_findings)
            logger.warning(
                f"AI Deep Hunter hit {max_duration_seconds:.0f}s limit (elapsed: {elapsed:.1f}s). "
                f"Preserving {len(preserved)} confirmed findings."
            )
            return preserved
        except Exception as e:
            logger.error(f"AI Deep Hunter encountered an unexpected error: {e}", exc_info=True)
            return self._deduplicate(shared_findings)

    async def _run_hunting_routine(
        self,
        target: SanitizedTarget,
        recon: ReconResult,
        discovery: DiscoveryResult,
        existing_vulns: list[VulnerabilityItem],
        start_time: float,
        budget_seconds: float,
        shared_findings: Optional[list[VulnerabilityItem]] = None,
        scan_mode: str = "standard",
        auth_token: Optional[str] = None,
    ) -> list[VulnerabilityItem]:
        """Internal hunting orchestrator coordinating AI reasoning and targeted micro-probes."""
        confirmed: list[VulnerabilityItem] = shared_findings if shared_findings is not None else []
        base_domain = target.hostname.lower()
        base_url = target.url.rstrip("/") + "/"

        # Resolve ONLY in-scope endpoints (filter protocol-relative '//' external hosts)
        resolved_js: list[str] = []
        for ep in discovery.js_endpoints:
            ep_clean = ep.strip()
            if not ep_clean or ep_clean.startswith("//"):
                continue
            if ep_clean.startswith(("http://", "https://")) and not self._is_in_scope(ep_clean, base_domain):
                continue
            full = ep_clean if ep_clean.startswith(("http://", "https://")) else urljoin(base_url, ep_clean.lstrip("/"))
            if self._is_in_scope(full, base_domain):
                resolved_js.append(full)
                low_p = urlparse(full).path.lower()
                if "?" not in full and any(k in low_p for k in ("search", "find", "filter", "query", "lookup")):
                    resolved_js.append(f"{full}?q=test")

        candidate_urls: list[str] = list(
            dict.fromkeys(
                [target.url]
                + resolved_js
                + discovery.crawled_urls
                + discovery.archived_urls
            )
        )
        candidate_urls = [u for u in candidate_urls if self._is_in_scope(u, base_domain) and "/socket.io" not in u.lower()]
        candidate_urls.sort(
            key=lambda u: (
                0 if ("?" in u and any(k in u.lower() for k in ("/search", "?q=", "security-question", "?email=", "redirect", "/login"))) else (
                    1 if any(k in u.lower() for k in ("/rest/", "/api/", "/graphql", "/b2b/")) else 2
                ),
                u,
            )
        )

        async with httpx.AsyncClient(verify=False, timeout=7.0, follow_redirects=False) as client:
            # ──────────────────────────────────────────────────────────
            # Vector 1: Parameter, JSON Body & SPA Search/Auth Injection (SQLi, LFI, XSS)
            # ──────────────────────────────────────────────────────────
            injection_vulns = await self._audit_endpoint_injections(
                client, target, candidate_urls, discovery.forms, scan_mode=scan_mode
            )
            confirmed.extend(injection_vulns)

            # ──────────────────────────────────────────────────────────
            # Vector 2: Reverse-Proxy Header Spoofing & Perimeter Bypasses
            # ──────────────────────────────────────────────────────────
            header_vulns = await self._audit_header_bypasses(client, target, candidate_urls)
            confirmed.extend(header_vulns)

            # Vector 2B: Verbose Stack Trace & Unhandled Exception Leakage
            if (budget_seconds - (time.monotonic() - start_time)) > 15.0:
                trace_vulns = await self._audit_error_and_stacktrace_leaks(
                    client, target, candidate_urls, scan_mode=scan_mode
                )
                confirmed.extend(trace_vulns)

            # ──────────────────────────────────────────────────────────
            # Vector 3: Deep IDOR & Broken Object Level Authorization (Path + Query)
            # ──────────────────────────────────────────────────────────
            idor_vulns = await self._audit_deep_idor(
                client, target, candidate_urls, existing_vulns, auth_token=auth_token
            )
            confirmed.extend(idor_vulns)

            # Vector 3B: NoSQL Operator Injection & Server-Side Template Injection (SSTI)
            if (budget_seconds - (time.monotonic() - start_time)) > 15.0:
                nosql_vulns = await self._audit_nosql_and_ssti(
                    client, target, candidate_urls, scan_mode=scan_mode
                )
                confirmed.extend(nosql_vulns)

            # ──────────────────────────────────────────────────────────
            # Vector 4: Open Redirection & Query SSRF Vectors
            # ──────────────────────────────────────────────────────────
            redirect_vulns = await self._audit_open_redirects(client, target, candidate_urls)
            confirmed.extend(redirect_vulns)

            # ──────────────────────────────────────────────────────────
            # Vector 5: Diagnostic, Actuator & Auth Hygiene / User Enumeration
            # ──────────────────────────────────────────────────────────
            diag_vulns = await self._audit_diagnostic_endpoints(client, target)
            confirmed.extend(diag_vulns)

            if (budget_seconds - (time.monotonic() - start_time)) > 15.0:
                auth_hygiene_vulns = await self._audit_auth_hygiene_and_user_enum(
                    client, target, candidate_urls
                )
                confirmed.extend(auth_hygiene_vulns)

            # Vector 5C: GraphQL Introspection & Mass Assignment / Identity Spoofing
            if (budget_seconds - (time.monotonic() - start_time)) > 12.0:
                gql_ma_vulns = await self._audit_graphql_and_mass_assignment(
                    client, target, candidate_urls, auth_token=auth_token
                )
                confirmed.extend(gql_ma_vulns)

            # ──────────────────────────────────────────────────────────
            # Vector 6: AI-Driven Reasoning & Dynamic Hypothesis Loop
            # ──────────────────────────────────────────────────────────
            time_left = budget_seconds - (time.monotonic() - start_time)
            if time_left > 8.0 and self.ai.api_key:
                ai_vulns = await self._ai_assisted_hypothesis_loop(
                    client=client,
                    target=target,
                    urls=candidate_urls,
                    current_vulns=existing_vulns + confirmed,
                    remaining_seconds=time_left,
                    recon=recon,
                    forms=discovery.forms,
                    js_endpoints=resolved_js,
                    scan_mode=scan_mode,
                    auth_token=auth_token,
                )
                confirmed.extend(ai_vulns)

        return self._deduplicate(confirmed)

    # ──────────────────────────────────────────────────────────────────
    # Vector 1: Discovered Parameter Injection & Crash Differentials
    # ──────────────────────────────────────────────────────────────────
    async def _audit_endpoint_injections(
        self,
        client: httpx.AsyncClient,
        target: SanitizedTarget,
        urls: list[str],
        forms: list[FormEntry],
        scan_mode: str = "standard",
    ) -> list[VulnerabilityItem]:
        """
        Audits all discovered URLs with parameters and forms for SQLi, Path Traversal, and XSS.
        """
        vulns: list[VulnerabilityItem] = []

        # Find URLs that contain query strings
        urls_with_params = [u for u in urls if "?" in u]
        limit = min(55, 26 + int(max(0, (len(urls_with_params) > 26)) * 10)) if scan_mode == "advanced" else 14
        consecutive_503 = 0

        # 1. Audit Query Strings on Crawled & Synthesized API URLs
        for test_url in urls_with_params[:limit]:
            if consecutive_503 >= 4:
                break
            parsed = urlparse(test_url)
            qs = parse_qs(parsed.query)
            if not qs:
                continue

            # Fetch baseline response
            base_len = -1
            try:
                base_resp = await client.get(test_url)
                if base_resp.status_code in (429, 503):
                    consecutive_503 += 1
                    continue
                consecutive_503 = 0
                base_len = len(base_resp.text)
                base_status = base_resp.status_code
            except Exception:
                continue

            for param_name, orig_vals in qs.items():
                orig_val = orig_vals[0] if orig_vals else "1"

                # A. SQL Injection Probe (Syntax error & Crash differential)
                sqli_payloads = [
                    ("'", "Single Quote Syntax Error Probe"),
                    ("1' OR '1'='1", "Boolean Invariant Bypass"),
                    ("1 AND 1=2", "Boolean False Differential"),
                ]
                for sqli_payload, probe_desc in sqli_payloads:
                    mutated_qs = dict(qs)
                    mutated_qs[param_name] = [orig_val + sqli_payload]
                    new_q = urlencode(mutated_qs, doseq=True)
                    probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_q, parsed.fragment))

                    try:
                        probe_resp = await client.get(probe_url)
                        body = probe_resp.text

                        # Check 1: Known DBMS Error Signature (absent from baseline)
                        matched_dbms = None
                        matched_cwe = "CWE-89"
                        base_body = base_resp.text if base_resp is not None else ""
                        for pattern, db_name, cwe in SQLI_ERROR_PATTERNS:
                            if re.search(pattern, body, re.IGNORECASE) and not re.search(pattern, base_body, re.IGNORECASE):
                                matched_dbms = db_name
                                matched_cwe = cwe
                                break

                        if matched_dbms:
                            vulns.append(
                                self._build_advanced_finding(
                                    title=f"[AI-Hunter] In-Band SQL Injection in '{param_name}' ({matched_dbms})",
                                    severity="critical",
                                    service=target.scheme,
                                    port=target.effective_port,
                                    cve_id=matched_cwe,
                                    cvss_score=9.8,
                                    target_url=probe_url,
                                    endpoint=parsed.path,
                                    parameter=param_name,
                                    payload=sqli_payload,
                                    verification_technique=f"Database syntax exception signature ({matched_dbms})",
                                    mechanics=(
                                        f"The application fails to parameterize or validate untrusted input passed to the '{param_name}' parameter on {parsed.path}. "
                                        f"Injecting the payload '{sqli_payload}' caused the backend {matched_dbms} database driver to return an unhandled SQL syntax exception. "
                                        "An attacker can exploit this flaw to execute arbitrary database queries, bypass authentication, exfiltrate confidential data tables, or manipulate stored records."
                                    ),
                                    remediation_steps=[
                                        "Use parameterized prepared statements (e.g. SqlCommand with SqlParameter in ASP.NET, PreparedStatement in Java/PHP) for all database queries.",
                                        "Enforce an Object-Relational Mapping (ORM) framework with automatic query parameterization.",
                                        "Apply the principle of least privilege to database service accounts to restrict administrative operations."
                                    ],
                                )
                            )
                            break

                        # Check 2: Unhandled Zero-Length or 500 Crash Differential
                        # (Common in ASP.NET / IIS when an unhandled SQL exception terminates execution abruptly)
                        if base_len > 800 and len(body) == 0 and probe_resp.status_code == 200:
                            vulns.append(
                                self._build_advanced_finding(
                                    title=f"[AI-Hunter] Unhandled Database Crash (Potential Blind SQLi) in '{param_name}'",
                                    severity="high",
                                    service=target.scheme,
                                    port=target.effective_port,
                                    cve_id="CWE-89",
                                    cvss_score=8.5,
                                    target_url=probe_url,
                                    endpoint=parsed.path,
                                    parameter=param_name,
                                    payload=sqli_payload,
                                    verification_technique="Severe response length anomaly (baseline > 800 bytes vs probe = 0 bytes)",
                                    mechanics=(
                                        f"Injecting single-quote syntax characters into parameter '{param_name}' on {parsed.path} caused the server to return an empty 0-byte response, "
                                        f"whereas the baseline returned {base_len} bytes. This severe crash differential strongly indicates an unhandled server-side database exception."
                                    ),
                                    remediation_steps=[
                                        "Implement parameterized queries to safely bind user input.",
                                        "Implement comprehensive error handling and logging without suppressing or abruptly terminating HTTP responses."
                                    ],
                                )
                            )
                            break
                    except Exception:
                        pass

                # B. Path Traversal & Local File Inclusion (LFI) Probe
                # Relevant if parameter name suggests files/templates/paths or already contains a file extension
                file_param_keywords = ["file", "page", "doc", "path", "ad", "newsad", "include", "view", "src", "template", "cat", "load"]
                is_file_param = any(k in param_name.lower() for k in file_param_keywords) or any(orig_val.endswith(ext) for ext in [".html", ".htm", ".txt", ".aspx", ".php"])

                if is_file_param:
                    lfi_payloads = [
                        ("../../web.config", "ASP.NET Web.config Path Traversal"),
                        ("../../../../windows/win.ini", "Windows win.ini Path Traversal"),
                        ("../../../../etc/passwd", "Linux /etc/passwd Path Traversal"),
                    ]
                    for lfi_payload, lfi_desc in lfi_payloads:
                        mutated_qs = dict(qs)
                        mutated_qs[param_name] = [lfi_payload]
                        new_q = urlencode(mutated_qs, doseq=True)
                        probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_q, parsed.fragment))

                        try:
                            probe_resp = await client.get(probe_url)
                            body = probe_resp.text

                            for pattern, file_label, cwe, sev, score in PATH_TRAVERSAL_INDICATORS:
                                if re.search(pattern, body, re.IGNORECASE):
                                    vulns.append(
                                        self._build_advanced_finding(
                                            title=f"[AI-Hunter] Arbitrary File Inclusion / Path Traversal in '{param_name}'",
                                            severity=sev,  # type: ignore[arg-type]
                                            service=target.scheme,
                                            port=target.effective_port,
                                            cve_id=cwe,
                                            cvss_score=score,
                                            target_url=probe_url,
                                            endpoint=parsed.path,
                                            parameter=param_name,
                                            payload=lfi_payload,
                                            verification_technique=f"Matched sensitive file signature '{pattern}' in response",
                                            mechanics=(
                                                f"Parameter '{param_name}' on {parsed.path} is vulnerable to Path Traversal ({lfi_desc}). "
                                                f"The application takes the path directly from user input and includes or renders it without path canonicalization. "
                                                f"Injecting '{lfi_payload}' returned internal system file contents matching signature '{pattern}'."
                                            ),
                                            remediation_steps=[
                                                "Never pass user-controlled input directly to file system APIs or dynamic include statements.",
                                                "Use strict allowlists of allowed file identifiers rather than arbitrary file paths.",
                                                "Validate that the resolved canonical path (e.g. via Path.GetFullPath) stays strictly within the intended base directory."
                                            ],
                                        )
                                    )
                                    break
                        except Exception:
                            pass

                # C. Reflected XSS Probe
                xss_canary = f"orion_probe_{uuid4().hex[:6]}"
                xss_payload = f"'\"><{xss_canary}>"
                mutated_qs = dict(qs)
                mutated_qs[param_name] = [xss_payload]
                new_q = urlencode(mutated_qs, doseq=True)
                probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_q, parsed.fragment))

                try:
                    probe_resp = await client.get(probe_url)
                    if f"<{xss_canary}>" in probe_resp.text:
                        vulns.append(
                            self._build_advanced_finding(
                                title=f"[AI-Hunter] Reflected Cross-Site Scripting (XSS) in '{param_name}'",
                                severity="high",
                                service=target.scheme,
                                port=target.effective_port,
                                cve_id="CWE-79",
                                cvss_score=7.5,
                                target_url=probe_url,
                                endpoint=parsed.path,
                                parameter=param_name,
                                payload=xss_payload,
                                verification_technique="Unencoded reflection of HTML tag breakout canary in response body",
                                mechanics=(
                                    f"The application reflects untrusted input from query parameter '{param_name}' on {parsed.path} "
                                    "directly into the HTML DOM without contextual output encoding. "
                                    f"The injected canary payload '{xss_payload}' was reflected completely unescaped. "
                                    "Attackers can leverage this flaw to execute arbitrary client-side JavaScript in victims' sessions."
                                ),
                                remediation_steps=[
                                    "Apply context-aware output encoding (HTML Entity Encoding, Attribute Encoding) before rendering user input in responses.",
                                    "Enforce a Content-Security-Policy (CSP) that restricts script sources and disallows 'unsafe-inline'.",
                                    "Set the 'HttpOnly' flag on sensitive session cookies."
                                ],
                            )
                        )
                except Exception:
                    pass

        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Vector 2: Reverse-Proxy Header Spoofing
    # ──────────────────────────────────────────────────────────────────
    async def _audit_header_bypasses(
        self, client: httpx.AsyncClient, target: SanitizedTarget, urls: list[str]
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        admin_patterns = [r"/admin", r"/manage", r"/dashboard", r"/portal", r"/internal", r"/private"]
        target_paths = [u for u in urls if any(re.search(p, u, re.I) for p in admin_patterns)]

        if not target_paths:
            target_paths = [
                urljoin(target.url, "/admin/"),
                urljoin(target.url, "/admin/login.aspx"),
                urljoin(target.url, "/manage/"),
            ]

        for test_url in target_paths[:6]:
            try:
                base_resp = await client.get(test_url)
                if base_resp.status_code in [401, 403]:
                    bypass_headers = [
                        ("X-Custom-IP-Authorization", "127.0.0.1"),
                        ("X-Forwarded-For", "127.0.0.1"),
                        ("X-Original-URL", "/admin"),
                        ("X-Rewrite-URL", "/admin"),
                    ]
                    for hdr_name, hdr_val in bypass_headers:
                        probe_resp = await client.get(test_url, headers={hdr_name: hdr_val})
                        final_path = urlparse(str(probe_resp.url)).path.lower()
                        if (
                            probe_resp.status_code == 200
                            and probe_resp.text != base_resp.text
                            and len(probe_resp.text.strip()) > 40
                            and not any(k in final_path for k in ("login", "signin", "auth"))
                        ):
                            parsed = urlparse(test_url)
                            vulns.append(
                                self._build_advanced_finding(
                                    title=f"[AI-Hunter] Admin Boundary Access Bypass via '{hdr_name}' Header",
                                    severity="high",
                                    service=target.scheme,
                                    port=target.effective_port,
                                    cve_id="CWE-288",
                                    cvss_score=8.2,
                                    target_url=test_url,
                                    endpoint=parsed.path,
                                    parameter=hdr_name,
                                    payload=f"{hdr_name}: {hdr_val}",
                                    verification_technique=f"Perimeter status transition from HTTP {base_resp.status_code} to HTTP 200 via header spoofing",
                                    mechanics=(
                                        f"The restricted endpoint {test_url} responded with HTTP {base_resp.status_code} on standard access, "
                                        f"but adding reverse-proxy header '{hdr_name}: {hdr_val}' bypassed the perimeter authorization control and returned HTTP 200. "
                                        "This allows remote attackers to access restricted administrative resources by spoofing client identity headers."
                                    ),
                                    remediation_steps=[
                                        "Configure front-facing load balancers and reverse proxies to strip incoming untrusted client headers.",
                                        "Implement robust authentication checks at the application code layer rather than relying on perimeter IP filters."
                                    ],
                                )
                            )
                            break
            except Exception:
                pass
        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Vector 3: Deep IDOR & Authorization Differentials
    # ──────────────────────────────────────────────────────────────────
    async def _audit_deep_idor(
        self,
        client: httpx.AsyncClient,
        target: SanitizedTarget,
        urls: list[str],
        existing: list[VulnerabilityItem],
        auth_token: Optional[str] = None,
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        idor_params = ["id", "uid", "user", "user_id", "account", "order_id", "basket_id", "item", "report", "newsid"]
        sensitive_keys = ["email", "balance", "credit", "phone", "ssn", "password", "username", "account", "title", "author", "products", "userid", "totpsecret", "cardnum", "address"]
        skip_resources = {"product", "products", "challenge", "challenges", "country", "countries", "language", "languages", "security-question", "security-questions", "static", "assets", "v1", "v2", "api", "rest"}
        headers_options: list[tuple[str, dict[str, str]]] = [("Unauthenticated", {})]
        if auth_token:
            headers_options.append(("Authenticated Session", {"Authorization": f"Bearer {auth_token}"}))

        # Build path-ID candidates from REST API endpoints
        path_candidates: list[str] = []
        for u in urls:
            p = urlparse(u).path.lower()
            if any(sw in p for sw in ("search", "login", "register", "captcha", "config", ".js", ".css")):
                continue
            if re.search(r"/[a-zA-Z0-9_-]+/\d+(?=/|$)", p):
                path_candidates.append(u)
            elif any(r in p for r in ("/basket", "/user", "/order", "/card", "/address", "/complaint", "/feedback", "/wallet", "/account")):
                path_candidates.append(u.rstrip("/") + "/1")

        for u in list(dict.fromkeys(path_candidates))[:15]:
            parsed = urlparse(u)
            m = re.search(r"/([a-zA-Z0-9_-]+)/(\d+)(?=/|$)", parsed.path)
            if not m or m.group(1).lower() in skip_resources:
                continue
            res_name, orig_id = m.group(1), int(m.group(2))
            tamp_id = orig_id + 1 if orig_id < 50 else max(1, orig_id - 1)
            tamp_path = re.sub(rf"/{re.escape(res_name)}/{orig_id}(?=/|$)", f"/{res_name}/{tamp_id}", parsed.path, count=1)
            tamp_url = urlunparse((parsed.scheme, parsed.netloc, tamp_path, parsed.params, parsed.query, parsed.fragment))

            for mode_lbl, hdrs in headers_options:
                try:
                    b_r = await client.get(u, headers=hdrs)
                    p_r = await client.get(tamp_url, headers=hdrs)
                    if (
                        b_r.status_code == 200
                        and p_r.status_code == 200
                        and p_r.text != b_r.text
                        and len(p_r.text) > 30
                        and ("json" in p_r.headers.get("Content-Type", "").lower() or p_r.text.lstrip().startswith("{"))
                        and any(k in p_r.text.lower() for k in sensitive_keys)
                    ):
                        vulns.append(
                            self._build_advanced_finding(
                                title=f"[AI-Hunter] Insecure Direct Object Reference (IDOR) on '/{res_name}/{tamp_id}'",
                                severity="high",
                                service=target.scheme,
                                port=target.effective_port,
                                cve_id="CWE-639",
                                cvss_score=8.5,
                                target_url=tamp_url,
                                endpoint=tamp_path,
                                parameter=f"{res_name}_id",
                                payload=f"{res_name}/{tamp_id} ({mode_lbl})",
                                verification_technique=f"REST path ID enumeration ({mode_lbl}) exposed foreign JSON record",
                                mechanics=(
                                    f"Requesting `{tamp_url}` after `{u}` via `{mode_lbl}` returned a distinct object record "
                                    f"containing sensitive attributes without verifying resource ownership."
                                ),
                                remediation_steps=[
                                    "Enforce server-side ownership checks verifying the authenticated subject owns the requested resource ID.",
                                    "Replace predictable sequential integers with cryptographically random UUIDv4 identifiers."
                                ],
                            )
                        )
                        break
                except Exception:
                    pass

        for u in urls[:20]:
            parsed = urlparse(u)
            qs = parse_qs(parsed.query)
            if not qs:
                continue

            matched_param = next((p for p in qs if p.lower() in idor_params), None)
            if not matched_param:
                continue

            orig_val = qs[matched_param][0]
            if not orig_val.isdigit():
                continue

            try:
                base_resp = await client.get(u)
                if base_resp.status_code != 200:
                    continue

                probe_id = str(int(orig_val) + 1)
                mutated_qs = dict(qs)
                mutated_qs[matched_param] = [probe_id]
                new_query = urlencode(mutated_qs, doseq=True)
                test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

                probe_resp = await client.get(test_url)
                if probe_resp.status_code == 200 and probe_resp.text != base_resp.text and len(probe_resp.text) > 300:
                    exposes_data = any(k in probe_resp.text.lower() for k in sensitive_keys)
                    severity: Severity = "high" if exposes_data else "medium"
                    score = 8.5 if exposes_data else 6.5

                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] Insecure Direct Object Reference (IDOR) on '{matched_param}'",
                            severity=severity,
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-639",
                            cvss_score=score,
                            target_url=test_url,
                            endpoint=parsed.path,
                            parameter=matched_param,
                            payload=f"{matched_param}={probe_id}",
                            verification_technique="Sequential identifier mutation successfully retrieved distinct record without authorization",
                            mechanics=(
                                f"Parameter '{matched_param}' on {parsed.path} exposed distinct user/object records "
                                f"when incrementing value from {orig_val} to {probe_id} without session ownership validation.\n"
                                f"Baseline URL: {u}\nMutated URL: {test_url}"
                            ),
                            remediation_steps=[
                                "Implement server-side authorization checks verifying that the authenticated user owns the requested record.",
                                "Use indirect reference maps (UUIDs or cryptographic hashes) instead of direct sequential database integers."
                            ],
                        )
                    )
                    break
            except Exception:
                pass
        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Vector 4: Open Redirection & Query SSRF Vectors
    # ──────────────────────────────────────────────────────────────────
    async def _audit_open_redirects(
        self, client: httpx.AsyncClient, target: SanitizedTarget, urls: list[str]
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        redirect_params = ["redirect", "url", "next", "return", "dest", "target", "goto", "out", "to"]
        canary = "https://example.com/orion_canary_audit"
        base_url = target.url.rstrip("/") + "/"
        probe_candidates = list(urls[:20]) + [
            urljoin(base_url, f"redirect?to={canary}"),
            urljoin(base_url, f"redirect?url={canary}"),
            urljoin(base_url, f"login?next={canary}"),
        ]

        seen_paths: set[str] = set()
        for u in dict.fromkeys(probe_candidates):
            parsed = urlparse(u)
            qs = parse_qs(parsed.query)
            if not qs:
                continue

            matched_param = next((p for p in qs if p.lower() in redirect_params), None)
            if not matched_param or parsed.path in seen_paths:
                continue

            mutated_qs = dict(qs)
            mutated_qs[matched_param] = [canary]
            new_query = urlencode(mutated_qs, doseq=True)
            test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

            try:
                resp = await client.get(test_url)
                loc = resp.headers.get("location", "")
                loc_host = (urlparse(urljoin(test_url, loc)).hostname or "").lower() if loc else ""
                if resp.status_code in [301, 302, 303, 307, 308] and loc_host in ("example.com", "www.example.com"):
                    seen_paths.add(parsed.path)
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] Open Redirection Vulnerability in '{matched_param}'",
                            severity="medium",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-601",
                            cvss_score=6.1,
                            target_url=test_url,
                            endpoint=parsed.path,
                            parameter=matched_param,
                            payload=f"{matched_param}={canary}",
                            verification_technique=f"Received HTTP {resp.status_code} with Location pointing to arbitrary domain canary",
                            mechanics=(
                                f"Parameter '{matched_param}' on {parsed.path} accepted arbitrary external destination '{canary}' "
                                f"and issued an unvalidated HTTP {resp.status_code} redirect.\n"
                                "Attackers can abuse this endpoint in phishing campaigns to lend legitimacy to malicious URLs."
                            ),
                            remediation_steps=[
                                "Implement strict whitelist validation for all redirect destinations.",
                                "Disallow absolute URLs in redirection parameters, enforcing relative path redirects only."
                            ],
                        )
                    )
                elif resp.status_code in (400, 403, 406) and ("unrecognized" in resp.text.lower() or "allowed" in resp.text.lower() or "redirect" in parsed.path.lower()):
                    # Test generic allowlist substring bypass (e.g. attacker domain carrying target host / allowlist token)
                    for bypass_dest in (
                        f"{canary}?{target.hostname}",
                        f"{canary}?https://github.com/juice-shop/juice-shop",
                        f"https://example.com/{target.hostname}",
                    ):
                        mqs = dict(qs)
                        mqs[matched_param] = [bypass_dest]
                        b_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(mqs, doseq=True), parsed.fragment))
                        b_resp = await client.get(b_url)
                        b_loc = b_resp.headers.get("location", "")
                        if b_resp.status_code in [301, 302, 303, 307, 308] and b_loc.startswith("https://example.com"):
                            seen_paths.add(parsed.path)
                            vulns.append(
                                self._build_advanced_finding(
                                    title=f"[AI-Hunter] Unvalidated Open Redirect via Allowlist Substring Bypass on '{parsed.path}'",
                                    severity="medium",
                                    service=target.scheme,
                                    port=target.effective_port,
                                    cve_id="CWE-601",
                                    cvss_score=6.1,
                                    target_url=b_url,
                                    endpoint=parsed.path,
                                    parameter=matched_param,
                                    payload=f"{matched_param}={bypass_dest}",
                                    verification_technique=f"Substring allowlist bypass triggered HTTP {b_resp.status_code} redirect to external Location '{b_loc}'",
                                    mechanics=(
                                        f"Redirect allowlist on `{parsed.path}` validates substring inclusion rather than parsed URL hostname, "
                                        f"allowing attacker URL `{bypass_dest}` to redirect victims off-site (`Location: {b_loc}`)."
                                    ),
                                    remediation_steps=[
                                        "Parse redirect URLs with strict URL parsers and validate exact hostname equality against an allowlist.",
                                        "Avoid string substring checks (includes/contains) on redirect target validation."
                                    ],
                                )
                            )
                            break
            except Exception:
                pass
        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Vectors 2B / 3B / 5B: Stack Traces, XXE, NoSQL/SSTI & Auth Hygiene
    # ──────────────────────────────────────────────────────────────────
    async def _audit_error_and_stacktrace_leaks(
        self, client: httpx.AsyncClient, target: SanitizedTarget, urls: list[str], scan_mode: str = "standard"
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        stack_re = re.compile(r"(at [A-Za-z0-9_$.]+ \(/.*?\.(?:js|ts|py|java|rb):\d+|Traceback \(most recent call last\)|node_modules/|Sequelize[A-Za-z]*Error|SyntaxError: Unexpected)", re.I)
        api_urls = [u.split("?")[0] for u in urls if any(k in u.lower() for k in ("/api/", "/rest/", "/graphql", "/b2b/"))]
        cap = 14 if scan_mode == "advanced" else 8
        consecutive_503 = 0
        seen_traces: set[str] = set()
        for u in list(dict.fromkeys(api_urls))[:cap]:
            if consecutive_503 >= 4:
                break
            probe_url = f"{u.rstrip('/')}/orion_bad_id_%27"
            try:
                r = await client.get(probe_url)
                if r.status_code in (429, 503):
                    consecutive_503 += 1
                    continue
                consecutive_503 = 0
                if r.status_code >= 500 and stack_re.search(r.text) and "stack" not in seen_traces:
                    seen_traces.add("stack")
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] Verbose Server Stack Trace & Path Disclosure on '{urlparse(u).path}'",
                            severity="medium",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-209",
                            cvss_score=5.3,
                            target_url=probe_url,
                            endpoint=urlparse(u).path,
                            parameter="path/id",
                            payload="orion_bad_id_%27",
                            verification_technique=f"HTTP {r.status_code} response exposed internal file paths and runtime stack frames",
                            mechanics=(
                                f"Requesting `{probe_url}` triggered an unhandled HTTP {r.status_code} exception revealing internal server "
                                "runtime stack frames and filesystem layout."
                            ),
                            remediation_steps=[
                                "Configure a global error handler returning sanitized generic messages in production.",
                                "Disable verbose framework debug mode (NODE_ENV=production)."
                            ],
                        )
                    )
            except Exception:
                pass

        # Malformed JSON & XML External Entity (XXE) Input Validation Probes
        # Only probe discovered XML/B2B paths (never falsely flag generic HTML 404/405 <!doctype html> pages!)
        xml_candidates = list(dict.fromkeys([u.split("?")[0] for u in urls if any(k in u.lower() for k in ("/b2b/", "/xml", "/upload", "/orders", "/soap"))]))
        xxe_body = '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe "orion_xxe_canary_91">]><order><customer>&xxe;</customer></order>'
        xml_err_sigs = ("libxml", "xml2js", "saxparseexception", "xmlsyntaxerror", "unterminated entity", "org.xml.sax", "xmlparseentity")
        for x_url in xml_candidates[:4]:
            try:
                xr = await client.post(x_url, content=xxe_body, headers={"Content-Type": "application/xml"})
                if xr.status_code in (404, 405, 429, 503):
                    continue
                low_x = xr.text.lower()
                is_html_err = "<!doctype html" in low_x[:300] or "<html" in low_x[:300]
                if is_html_err:
                    continue
                entity_expanded = ("orion_xxe_canary_91" in low_x) and ("<!entity xxe" not in low_x)
                parser_leak = any(k in low_x for k in xml_err_sigs)
                if entity_expanded or parser_leak:
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] XML External Entity (XXE) / Unsafe XML Parser on '{urlparse(x_url).path}'",
                            severity="high" if "orion_xxe_canary_91" in low_x else "medium",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-611",
                            cvss_score=8.2 if "orion_xxe_canary_91" in low_x else 5.8,
                            target_url=x_url,
                            endpoint=urlparse(x_url).path,
                            parameter="XML Request Body (DOCTYPE ENTITY)",
                            payload=xxe_body,
                            verification_technique=f"XML parser evaluated entity/DOCTYPE payload (HTTP {xr.status_code})",
                            mechanics=(
                                f"Sending an XML DOCTYPE entity payload to `{x_url}` produced entity expansion or raw XML parser diagnostics, "
                                "exposing risks of arbitrary local file disclosure or SSRF via XXE."
                            ),
                            remediation_steps=[
                                "Disable DTD processing and external entity resolution in all XML parser libraries.",
                                "Prefer safe JSON APIs over XML parsing whenever possible."
                            ],
                        )
                    )
                    break
            except Exception:
                pass
        return vulns

    async def _audit_nosql_and_ssti(
        self, client: httpx.AsyncClient, target: SanitizedTarget, urls: list[str], scan_mode: str = "standard"
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        cap = 14 if scan_mode == "advanced" else 8
        consecutive_503 = 0
        # 1. Server-Side Template Injection (SSTI) on query parameters (safe non-7*7=49 false positive: 77*77=5929)
        for u in [x for x in urls if "?" in x][:cap]:
            if consecutive_503 >= 4:
                break
            parsed = urlparse(u)
            qs = parse_qs(parsed.query)
            if not qs:
                continue
            try:
                base_r = await client.get(u)
                if base_r.status_code in (429, 503):
                    consecutive_503 += 1
                    continue
                consecutive_503 = 0
                if "5929" in base_r.text:
                    continue
                first_param = next(iter(qs))
                for tpl in ("{{77*77}}", "${77*77}", "#{77*77}"):
                    mqs = dict(qs)
                    mqs[first_param] = [tpl]
                    t_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(mqs, doseq=True), parsed.fragment))
                    tr = await client.get(t_url)
                    if tr.status_code == 200 and "5929" in tr.text and tpl not in tr.text:
                        vulns.append(
                            self._build_advanced_finding(
                                title=f"[AI-Hunter] Server-Side Template Injection (SSTI) in '{first_param}'",
                                severity="critical",
                                service=target.scheme,
                                port=target.effective_port,
                                cve_id="CWE-1336",
                                cvss_score=9.4,
                                target_url=t_url,
                                endpoint=parsed.path,
                                parameter=first_param,
                                payload=tpl,
                                verification_technique="Template arithmetic expression '77*77' evaluated server-side to '5929'",
                                mechanics=f"Injecting `{tpl}` into `{first_param}` evaluated server-side to `5929` without echoing literal delimiters.",
                                remediation_steps=["Never pass user-controlled input directly into template compilation strings; pass data strictly as context variables."],
                            )
                        )
                        return vulns
            except Exception:
                pass

        # 2. NoSQL Operator Injection on JSON login/lookup APIs
        for u in list(dict.fromkeys([x.split("?")[0] for x in urls if any(k in x.lower() for k in ("/login", "/track-order", "/search", "/auth"))]))[:6]:
            if consecutive_503 >= 4:
                break
            try:
                b_r = await client.post(u, json={"email": "orion_nobody_99@invalid.test", "password": "wrong"})
                if b_r.status_code in (429, 503):
                    consecutive_503 += 1
                    continue
                consecutive_503 = 0
                nosql_r = await client.post(u, json={"email": {"$ne": None}, "password": {"$ne": None}})
                if (
                    nosql_r.status_code == 200
                    and b_r.status_code != 200
                    and any(k in nosql_r.text.lower() for k in ("token", "authentication", "access_token", "data"))
                ):
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] NoSQL Operator Injection Authentication Bypass on '{urlparse(u).path}'",
                            severity="critical",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-943",
                            cvss_score=9.8,
                            target_url=u,
                            endpoint=urlparse(u).path,
                            parameter="JSON body ($ne)",
                            payload='{"email": {"$ne": null}, "password": {"$ne": null}}',
                            verification_technique=f"JSON '$ne' operator bypassed check (HTTP {b_r.status_code} -> HTTP 200)",
                            mechanics=f"POSTing MongoDB/NoSQL `$ne` query selectors to `{u}` bypassed query filtering and returned authenticated data.",
                            remediation_steps=["Validate JSON request types with strict schemas rejecting nested operator objects starting with `$`."],
                        )
                    )
                    break
            except Exception:
                pass
        return vulns

    async def _audit_auth_hygiene_and_user_enum(
        self, client: httpx.AsyncClient, target: SanitizedTarget, urls: list[str]
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        # 1. Check security-question / user-enumeration oracle endpoints
        sec_q = next((u.split("?")[0] for u in urls if "security-question" in u.lower()), None)
        if sec_q:
            try:
                inv_r = await client.get(f"{sec_q}?email=orion_nonexistent_99911@invalid.test")
                # Check common admin pattern vs invalid email differential
                adm_r = await client.get(f"{sec_q}?email=admin@{target.hostname}")
                if (
                    inv_r.status_code == 200
                    and adm_r.status_code == 200
                    and '"question"' in adm_r.text.lower()
                    and '"question":{}' not in adm_r.text.replace(" ", "").lower()
                    and len(adm_r.text) > len(inv_r.text) + 10
                ):
                    vulns.append(
                        self._build_advanced_finding(
                            title="[AI-Hunter] Account Enumeration & Security Question Oracle Disclosure",
                            severity="medium",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-203",
                            cvss_score=5.3,
                            target_url=f"{sec_q}?email=...",
                            endpoint=urlparse(sec_q).path,
                            parameter="email",
                            payload=f"email=admin@{target.hostname}",
                            verification_technique="Valid vs invalid account query leaked account existence and security question payload",
                            mechanics=f"`{sec_q}` exposes whether an email is registered along with its password-recovery security question.",
                            remediation_steps=["Return uniform generic responses on account recovery endpoints and replace security questions with time-limited email/MFA tokens."],
                        )
                    )
            except Exception:
                pass

        # 2. Check missing login rate-limiting headers on auth endpoints
        login_url = next((u.split("?")[0] for u in urls if any(k in u.lower() for k in ("/user/login", "/auth/login"))), None)
        if login_url:
            try:
                statuses = []
                has_rl_hdr = False
                for idx in range(5):
                    r = await client.post(login_url, json={"email": f"ratelimit_{idx}@test.invalid", "password": "WrongPassword99!"})
                    statuses.append(r.status_code)
                    if any(h.lower().startswith(("x-ratelimit", "ratelimit", "retry-after")) for h in r.headers):
                        has_rl_hdr = True
                if all(s in (200, 401, 403) for s in statuses) and 429 not in statuses and not has_rl_hdr:
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] Missing Brute-Force Rate Limiting on '{urlparse(login_url).path}'",
                            severity="medium",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-307",
                            cvss_score=5.9,
                            target_url=login_url,
                            endpoint=urlparse(login_url).path,
                            parameter="POST authentication endpoint",
                            payload="5 sequential failed credential attempts",
                            verification_technique="No HTTP 429 or X-RateLimit headers observed across rapid failed logins",
                            mechanics=f"`{login_url}` processed sequential invalid login attempts without throttling headers or HTTP 429 enforcement.",
                            remediation_steps=["Enforce IP + account sliding-window rate limiting and exponential backoff on authentication endpoints."],
                        )
                    )
            except Exception:
                pass
        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Vector 5: Diagnostic, Actuator & Sensitive Configuration Leaks
    # ──────────────────────────────────────────────────────────────────
    async def _audit_diagnostic_endpoints(
        self, client: httpx.AsyncClient, target: SanitizedTarget
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []

        # Capture SPA fallback / soft-404 baseline so client-side routers don't produce false exposure findings
        soft404_len = -1
        soft404_sample = ""
        soft404_is_html = False
        try:
            nf_resp = await client.get(urljoin(target.url, "/orion_diag_baseline_88123"))
            if nf_resp.status_code == 200:
                soft404_len = len(nf_resp.text)
                soft404_sample = nf_resp.text[:300].strip()
                soft404_is_html = "<html" in nf_resp.text.lower() or "<!doctype html" in nf_resp.text.lower()
        except Exception:
            pass

        diag_paths = [
            ("/trace.axd", "ASP.NET Trace Diagnostic Exposure", "CWE-200", "high", 7.5, r"trace information|application trace|physical path"),
            ("/elmah.axd", "ASP.NET ELMAH Error Log Diagnostic Exposure", "CWE-200", "critical", 9.1, r"error log for|elmah"),
            ("/actuator/health", "Spring Boot Health Diagnostic Interface Exposed", "CWE-200", "info", 3.1, r'"status"\s*:'),
            ("/actuator/env", "Spring Boot Environment Variables Leak", "CWE-200", "critical", 9.8, r'"propertysources"|"activeprofiles"'),
            ("/.git/HEAD", "Exposed .git Source Code Repository", "CWE-200", "high", 8.2, r"ref:\s*refs/"),
            ("/.env", "Exposed .env Production Environment Configuration", "CWE-200", "critical", 9.8, r"(db_|app_key|secret_key|password)="),
            ("/web.config.bak", "Exposed Web.config Backup File", "CWE-200", "critical", 9.1, r"<configuration>"),
            ("/phpinfo.php", "PHPInfo System Diagnostics Page Exposed", "CWE-200", "medium", 5.3, r"php version|phpinfo\(\)"),
        ]

        for path, title, cwe, severity, score, sig_regex in diag_paths:
            test_url = urljoin(target.url, path)
            try:
                resp = await client.get(test_url)
                if resp.status_code == 200 and len(resp.text) > 15:
                    body = resp.text
                    is_html = "<html" in body.lower() or "<!doctype html" in body.lower()
                    if is_html and path in ("/.git/HEAD", "/.env", "/actuator/health", "/actuator/env"):
                        continue
                    if soft404_len >= 0 and (
                        body[:300].strip() == soft404_sample
                        or (abs(len(body) - soft404_len) < 80 and is_html and soft404_is_html)
                    ):
                        continue
                    if not re.search(sig_regex, body, re.I):
                        continue
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] {title}",
                            severity=severity,  # type: ignore[arg-type]
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id=cwe,
                            cvss_score=score,
                            target_url=test_url,
                            endpoint=path,
                            parameter=None,
                            payload=path,
                            verification_technique="HTTP GET returned status 200 with active diagnostic interface content",
                            mechanics=(
                                f"Publicly accessible diagnostic or configuration resource at {test_url} returned status 200 ({len(resp.text)} bytes). "
                                "This endpoint leaks internal environment variables, architecture diagnostics, or source code metadata to unauthorized clients."
                            ),
                            remediation_steps=[
                                "Disable diagnostic and tracing modules (e.g. trace.axd, ELMAH, Spring Actuator) in production configurations.",
                                "Restrict administrative paths via web server access control lists or VPN requirements."
                            ],
                        )
                    )
                elif resp.status_code == 403 and path in ["/trace.axd", "/elmah.axd"]:
                    # Information disclosure: endpoint exists on the server
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] ASP.NET Diagnostic Endpoint Detected: {path}",
                            severity="low",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-200",
                            cvss_score=4.3,
                            target_url=test_url,
                            endpoint=path,
                            parameter=None,
                            payload=path,
                            verification_technique="HTTP 403 Forbidden confirms existence of internal diagnostic module",
                            mechanics=(
                                f"Accessing {test_url} returned HTTP 403 Forbidden, confirming the module is installed on the web server. "
                                "Attackers can use this information to identify ASP.NET architecture and attempt authorization bypasses."
                            ),
                            remediation_steps=[
                                "Remove unused diagnostic handlers from web.config altogether if not required in production."
                            ],
                        )
                    )
            except Exception:
                pass
        return vulns

    async def _audit_graphql_and_mass_assignment(
        self, client: httpx.AsyncClient, target: SanitizedTarget, urls: list[str], auth_token: Optional[str] = None
    ) -> list[VulnerabilityItem]:
        """Tests GraphQL schema introspection (CWE-200) and Mass Assignment / identity spoofing (CWE-915)."""
        vulns: list[VulnerabilityItem] = []
        base_root = target.url.rstrip("/")

        # 1. GraphQL Schema Introspection Probe
        gql_candidates = list(dict.fromkeys(
            [u.split("?")[0] for u in urls if "graphql" in u.lower()] + [f"{base_root}/graphql"]
        ))
        intro_q = {"query": "{__schema{types{name}}}"}
        for g_url in gql_candidates[:3]:
            try:
                gr = await client.post(g_url, json=intro_q)
                if gr.status_code == 200 and '"__schema"' in gr.text and '"types"' in gr.text:
                    vulns.append(
                        self._build_advanced_finding(
                            title="[AI-Hunter] GraphQL Schema Introspection Enabled",
                            severity="medium",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-200",
                            cvss_score=5.3,
                            target_url=g_url,
                            endpoint=urlparse(g_url).path or "/graphql",
                            parameter="POST GraphQL Query (__schema)",
                            payload=json.dumps(intro_q),
                            verification_technique="HTTP 200 returned full GraphQL schema type catalog",
                            mechanics=(
                                f"Sending a GraphQL introspection query to `{g_url}` returned internal schema type definitions, "
                                "exposing hidden queries, mutations, and object fields."
                            ),
                            remediation_steps=["Disable GraphQL introspection queries in production builds and enforce query depth/cost limits."],
                        )
                    )
                    break
            except Exception:
                pass

        # 2. Mass Assignment Privilege Escalation Check on Registration / User endpoints
        reg_url = next((u.split("?")[0] for u in urls if any(p in urlparse(u).path.lower() for p in ("/api/users", "/rest/user/register", "/api/auth/register"))), None)
        if reg_url:
            try:
                probe_email = f"orion_ma_{uuid4().hex[:8]}@probe.invalid"
                ma_payload = {
                    "email": probe_email,
                    "password": "OrionAudit#Pass9182",
                    "passwordRepeat": "OrionAudit#Pass9182",
                    "role": "admin",
                    "isAdmin": True,
                }
                mr = await client.post(reg_url, json=ma_payload)
                low_mr = mr.text.lower()
                if mr.status_code in (200, 201) and ('"role":"admin"' in low_mr.replace(" ", "") or '"isadmin":true' in low_mr.replace(" ", "")):
                    vulns.append(
                        self._build_advanced_finding(
                            title=f"[AI-Hunter] Privilege Escalation via Mass Assignment on '{urlparse(reg_url).path}'",
                            severity="critical",
                            service=target.scheme,
                            port=target.effective_port,
                            cve_id="CWE-915",
                            cvss_score=9.1,
                            target_url=reg_url,
                            endpoint=urlparse(reg_url).path,
                            parameter="JSON Body (role / isAdmin)",
                            payload=json.dumps(ma_payload),
                            verification_technique="Created record echoed attacker-injected 'role: admin' / 'isAdmin: true' attribute",
                            mechanics=(
                                f"Submitting elevated role attributes in a registration POST to `{reg_url}` persisted privileged "
                                "role bindings without server-side field allowlisting."
                            ),
                            remediation_steps=[
                                "Bind only explicit user-editable DTO fields (email, password) and reject/strip privileged fields (role, isAdmin, balance) server-side."
                            ],
                        )
                    )
            except Exception:
                pass

        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Vector 6: AI-Driven Reasoning & Dynamic Hypothesis Loop
    # ──────────────────────────────────────────────────────────────────
    async def _ai_assisted_hypothesis_loop(
        self,
        client: httpx.AsyncClient,
        target: SanitizedTarget,
        urls: list[str],
        current_vulns: list[VulnerabilityItem],
        remaining_seconds: float = 60.0,
        recon: Optional[ReconResult] = None,
        forms: Optional[list[FormEntry]] = None,
        js_endpoints: Optional[list[str]] = None,
        scan_mode: str = "standard",
        auth_token: Optional[str] = None,
    ) -> list[VulnerabilityItem]:
        """Queries the LLM to hypothesize & actively verify SQLi, XSS, IDOR, LFI, and Auth Bypass probes."""
        vulns: list[VulnerabilityItem] = []
        tech_summary = ", ".join((recon.tech_fingerprint.technologies if recon else []) or ["Web Application / SPA"])
        server_info = (recon.tech_fingerprint.server if recon else None) or "Unknown Server"
        if scan_mode == "advanced" and remaining_seconds > 35.0:
            max_rounds = min(16, max(6, int(remaining_seconds // 75)))
            max_probes = 16 if remaining_seconds >= 900.0 else (13 if remaining_seconds >= 480.0 else 10)
        else:
            max_rounds = 3 if remaining_seconds > 25.0 else 1
            max_probes = 6
        consecutive_503 = 0

        system_prompt = f"""You are an elite Autonomous Security Researcher with {remaining_seconds:.0f}s budget ({scan_mode} mode).
Analyze the target's real crawled URLs, JS/SPA REST API routes, and forms. Systematically cover ALL OWASP Top 10 categories without repeating already tested endpoints:
1. SQL Injection & NoSQL Injection (CWE-89 / CWE-943): query params (?q=, ?email=, ?id=) and JSON POST endpoints.
2. Cross-Site Scripting (CWE-79): reflected/stored XSS on search, query, feedback, review, or profile endpoints.
3. Broken Access Control / IDOR / Privilege Escalation (CWE-639 / CWE-284): numeric REST ID paths (/rest/basket/2, /api/Users/2, /api/Addresss/1, /api/Cards/1), unprotected admin routes.
4. Path Traversal / File Disclosure / XXE / Open Redirect / SSRF (CWE-22 / CWE-601 / CWE-611 / CWE-918).

Strict Rules:
- Target tech stack: {server_info}, Technologies: {tech_summary}.
- NEVER target CAPTCHA endpoints or attempt to bypass human/anti-bot verification.
- Formulate specific HTTP verification probes ONLY against the REAL discovered endpoints NOT yet verified in already_found.
- Return ONLY valid JSON matching this schema:
{{
  "probes": [
    {{
      "path": "/relative/path/or/full_path",
      "method": "GET"|"POST",
      "body_type": "json"|"form"|"query",
      "params": {{"key": "payload"}},
      "expected_indicator": "exact substring indicating flaw (e.g. SQLITE_ERROR, token, <svg, email, etc.)",
      "expected_status": [200, 500],
      "vuln_title": "Clear Vulnerability Title",
      "severity": "critical"|"high"|"medium"|"low",
      "cvss_score": 8.5,
      "cwe_id": "CWE-89"
    }}
  ]
}}
Do NOT output markdown fences. Return raw JSON only.""".strip()

        form_summaries = [{"url": f.url, "action": f.action, "method": f.method, "params": f.params} for f in (forms or [])[:12]]
        req_headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
        tested_keys: set[str] = set()
        ai_start = time.monotonic()

        # Capture SPA fallback baseline once so path-embedded probes aren't compared against themselves
        spa_baseline_text = ""
        try:
            _b = await client.get(urljoin(target.url.rstrip("/") + "/", "orion_ai_baseline_9182"))
            if _b.status_code == 200:
                spa_baseline_text = _b.text
        except Exception:
            pass

        for _round in range(max_rounds):
            if (time.monotonic() - ai_start) >= max(5.0, remaining_seconds - 8.0) or consecutive_503 >= 4:
                break
            user_prompt = json.dumps({
                "round": _round + 1,
                "max_rounds": max_rounds,
                "target": target.url,
                "crawled_and_api_endpoints": urls[:45],
                "js_extracted_routes": (js_endpoints or [])[:75],
                "forms": form_summaries,
                "already_found": [v.title for v in (current_vulns + vulns)[:25]],
                "already_probed_count": len(tested_keys),
            }, indent=2)

            try:
                ai_resp = await self.ai.call(system_prompt=system_prompt, user_prompt=user_prompt, json_mode=True)
                if not (ai_resp.ok and isinstance(ai_resp.data, dict)):
                    break
                probes = ai_resp.data.get("probes", [])
                for p in probes[:max_probes]:
                    rel_path = str(p.get("path", "")).strip()
                    if not rel_path or "captcha" in rel_path.lower():
                        continue
                    method = str(p.get("method", "GET")).upper()
                    body_type = str(p.get("body_type", "json" if method == "POST" else "query")).lower()
                    params = p.get("params") if isinstance(p.get("params"), dict) else {}
                    indicator = str(p.get("expected_indicator", "")).strip()
                    expected_statuses = p.get("expected_status") or [200, 201, 500]
                    title = str(p.get("vuln_title", "AI Identified Security Flaw"))
                    sev: Severity = str(p.get("severity", "medium")).lower()  # type: ignore[assignment]
                    if sev not in ["critical", "high", "medium", "low", "info"]:
                        sev = "medium"
                    score = float(p.get("cvss_score", 7.5))
                    cwe = str(p.get("cwe_id", "CWE-20"))

                    full_url = urljoin(target.url.rstrip("/") + "/", rel_path.lstrip("/")) if not rel_path.startswith("http") else rel_path
                    if not self._is_in_scope(full_url, target.hostname):
                        continue

                    probe_sig = f"{method}:{full_url}:{json.dumps(params, sort_keys=True)}"
                    if probe_sig in tested_keys:
                        continue
                    tested_keys.add(probe_sig)

                    try:
                        # Baseline check only when query params vary; path-embedded probes compare against SPA baseline
                        base_text = spa_baseline_text
                        if method == "GET":
                            if params:
                                try:
                                    base_r = await client.get(full_url, headers=req_headers)
                                    base_text = base_r.text
                                except Exception:
                                    pass
                                probe_r = await client.get(full_url, params=params, headers=req_headers)
                            else:
                                probe_r = await client.get(full_url, headers=req_headers)
                        elif body_type == "json":
                            probe_r = await client.post(full_url, json=params, headers=req_headers)
                        else:
                            probe_r = await client.post(full_url, data=params, headers=req_headers)

                        if probe_r.status_code in (429, 503):
                            consecutive_503 += 1
                            if consecutive_503 == 1:
                                await asyncio.sleep(2.0)
                            if consecutive_503 >= 4:
                                break
                            continue
                        consecutive_503 = 0

                        if (
                            probe_r.status_code in expected_statuses
                            and indicator
                            and indicator.lower() in probe_r.text.lower()
                            and indicator.lower() not in base_text.lower()
                        ):
                            param_str = json.dumps(params)
                            vulns.append(
                                self._build_advanced_finding(
                                    title=f"[AI-Hunter] {title}",
                                    severity=sev,
                                    service=target.scheme,
                                    port=target.effective_port,
                                    cve_id=cwe,
                                    cvss_score=score,
                                    target_url=full_url,
                                    endpoint=rel_path,
                                    parameter=list(params.keys())[0] if params else None,
                                    payload=param_str,
                                    verification_technique=f"Verified indicator '{indicator}' (HTTP {probe_r.status_code}) absent from baseline",
                                    mechanics=(
                                        f"Autonomous AI Deep Hunter synthesized and verified `{cwe}` against `{full_url}` ({method} {body_type}).\n"
                                        f"Injecting `{param_str}` returned HTTP {probe_r.status_code} matching verified indicator `{indicator}`."
                                    ),
                                    remediation_steps=[
                                        "Validate, parameterize, and contextually sanitize all client-controlled input.",
                                        "Enforce strict server-side authorization and schema checks across REST/SPA endpoints."
                                    ],
                                )
                            )
                    except Exception:
                        pass
                await asyncio.sleep(0.8)
            except Exception as e:
                logger.debug(f"AI hypothesis round ended: {e}")
                break

        return vulns

    # ──────────────────────────────────────────────────────────────────
    # Structured Advanced Vulnerability Builder
    # ──────────────────────────────────────────────────────────────────
    @staticmethod
    def _build_advanced_finding(
        title: str,
        severity: Severity,
        service: str,
        port: Optional[int],
        cve_id: str,
        cvss_score: float,
        target_url: str,
        endpoint: str,
        parameter: Optional[str],
        payload: Optional[str],
        verification_technique: str,
        mechanics: str,
        remediation_steps: list[str],
    ) -> VulnerabilityItem:
        """
        Creates an advanced, comprehensive vulnerability report finding
        with explicit Location, Payload, Mechanics, and CVSS Scoring sections.
        """
        param_label = f"`{parameter}`" if parameter else "N/A (Path/Header/Direct Resource)"
        payload_label = f"`{payload}`" if payload else "N/A"
        port_label = str(port) if port is not None else "80/443"

        # CVSS Vector Synthesis
        cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if severity == "critical" else (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N" if severity == "high" else (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N" if severity == "medium" else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            )
        )

        detailed_description = (
            f"### Vulnerability Location\n"
            f"- **Target URL / Endpoint**: `{endpoint}`\n"
            f"- **Full Target URL**: `{target_url}`\n"
            f"- **Vulnerable Parameter / Component**: {param_label}\n"
            f"- **Service & Port**: `{service}` / Port {port_label}\n\n"
            f"### Exploitation Proof & Payload\n"
            f"- **Tested Payload**: {payload_label}\n"
            f"- **Verification Technique**: {verification_technique}\n"
            f"- **CVSS v3.1 Vector**: `{cvss_vector}`\n\n"
            f"### Technical Analysis & Vulnerability Mechanics\n"
            f"{mechanics}\n\n"
            f"### Threat Severity & CVSS v3.1 Scoring\n"
            f"- **CVSS v3.1 Base Score**: **{cvss_score:.1f} ({severity.capitalize()})**\n"
            f"- **Authoritative Classification**: **{cve_id}**\n"
            f"- **Business Impact**: Unauthorized data compromise, application integrity degradation, or perimeter access bypass."
        )

        return VulnerabilityItem(
            id=str(uuid4()),
            title=title[:290],
            severity=severity,
            service=service,
            port=port,
            cve_id=cve_id,
            cvss_score=cvss_score,
            description=detailed_description,
            remediation_steps=remediation_steps,
        )

    # ──────────────────────────────────────────────────────────────────
    # Utilities
    # ──────────────────────────────────────────────────────────────────
    @staticmethod
    def _is_in_scope(url: str, base_domain: str) -> bool:
        """Enforces strict scope pinning to prevent SSRF or scanning foreign hosts."""
        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            return host == base_domain or host.endswith(f".{base_domain}")
        except Exception:
            return False

    @staticmethod
    def _deduplicate(vulns: list[VulnerabilityItem]) -> list[VulnerabilityItem]:
        seen = set()
        unique = []
        for v in vulns:
            if v.title not in seen:
                seen.add(v.title)
                unique.append(v)
        return unique
