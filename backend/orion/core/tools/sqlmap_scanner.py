"""
Orion Security Platform — SQLMap Scanner Wrapper & Native SQLi Engine.

PURPOSE: Executes SQLMap safely when available.
Provides an Active Pure-Python SQL Injection Scanner Fallback that tests both
GET query parameters and POST forms using error-based, database crash differential,
and authentication bypass probes against MySQL, MSSQL, PostgreSQL, Oracle, and SQLite.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import tempfile
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx
from orion.core.schemas import FormEntry, SanitizedTarget, VulnerabilityItem
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

# Known SQL Error Signatures across Database Management Systems
SQLI_ERROR_SIGNATURES = [
    # Microsoft SQL Server / ASP.NET / Access
    (r"Unclosed quotation mark after the character string", "Microsoft SQL Server"),
    (r"Microsoft OLE DB Provider for SQL Server", "Microsoft SQL Server"),
    (r"ODBC SQL Server Driver", "Microsoft SQL Server"),
    (r"System\.Data\.SqlClient\.", "ASP.NET / MS SQL Server"),
    (r"Microsoft Access Driver", "Microsoft Access"),
    (r"Syntax error in string in query expression", "Microsoft Access / Jet"),
    # MySQL / MariaDB
    (r"You have an error in your SQL syntax", "MySQL"),
    (r"supplied argument is not a valid MySQL result resource", "MySQL"),
    (r"check the manual that corresponds to your MySQL server version", "MySQL"),
    # PostgreSQL
    (r"ERROR:\s+syntax error at or near", "PostgreSQL"),
    (r"pg_query\(\):\s+Query failed", "PostgreSQL"),
    # Oracle
    (r"ORA-01756:\s+quoted string not properly terminated", "Oracle"),
    (r"ORA-00933:\s+SQL command not properly ended", "Oracle"),
    # SQLite / Sequelize / Node.js ORMs
    (r"SQLite3::SQLException", "SQLite"),
    (r"SQLITE_ERROR", "SQLite"),
    (r"SequelizeDatabaseError", "SQLite / Sequelize"),
    (r"SQLITE_CONSTRAINT", "SQLite"),
    (r"near \".+?\": syntax error", "SQLite"),
    (r"incomplete input", "SQLite"),
    (r"unrecognized token", "SQLite"),
    (r"QueryFailedError", "ORM / SQL Backend"),
    # Generic SQL errors
    (r"SQL syntax.*?MySQL", "MySQL"),
    (r"Warning:.*?mysqli_", "PHP MySQLi"),
]

JWT_RE = re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")


class SqlmapScanner(ToolInterface):
    name = "sqlmap"

    def __init__(self, timeout: float = 120.0) -> None:
        super().__init__(timeout=timeout)
        self.discovered_jwt: Optional[str] = None

    async def _run_impl(self, target: SanitizedTarget, options: dict[str, Any]) -> list[VulnerabilityItem]:
        sqlmap_bin = shutil.which("sqlmap")
        scan_mode = options.get("scan_mode", "standard")
        candidate_urls = [u for u in options.get("urls", []) if "?" in u]

        # Always execute active native HTTP + JSON API SQLi probing first
        vulns = await self._native_sqli_scan(target, options)

        if sqlmap_bin and candidate_urls:
            already_confirmed_paths = {urlparse(u).path for u in options.get("urls", []) if any(urlparse(u).path in v.description for v in vulns)}
            cli_urls = [u for u in candidate_urls if urlparse(u).path not in already_confirmed_paths][:1]
            seen_titles = {v.title for v in vulns}
            for scan_url in cli_urls:
                temp_dir = tempfile.mkdtemp(prefix="orion_sqlmap_")
                cmd = [
                    sqlmap_bin,
                    "-u", scan_url,
                    "--batch",
                    "--level=1",
                    "--risk=1",
                    "--threads=1",
                    "--timeout=5",
                    "--retries=0",
                    "--time-sec=2",
                    "--flush-session",
                    "--ignore-redirects",
                    "--disable-coloring",
                    "--output-dir", temp_dir,
                ]
                try:
                    returncode, stdout, stderr = await self.run_subprocess(cmd, timeout=25.0)
                    if stdout.strip():
                        for v in await self.parse_output(stdout, target):
                            if v.title not in seen_titles:
                                seen_titles.add(v.title)
                                vulns.append(v)
                except Exception as e:
                    logger.debug(f"SQLMap CLI skipped/failed on {scan_url}: {e}")
                finally:
                    shutil.rmtree(temp_dir, ignore_errors=True)

        return vulns

    async def _native_sqli_scan(self, target: SanitizedTarget, options: dict[str, Any]) -> list[VulnerabilityItem]:
        """Audits query params, JSON API search endpoints, HTML forms, and JSON auth endpoints for SQLi."""
        vulns: list[VulnerabilityItem] = []
        seen_keys: set[str] = set()
        scan_mode = options.get("scan_mode", "standard")
        candidate_urls: list[str] = list(dict.fromkeys(options.get("urls", [])))
        forms: list[FormEntry] = list(options.get("forms", []))

        if target.url not in candidate_urls:
            candidate_urls.insert(0, target.url)

        # Expand search/filter REST endpoints without query string into testable URLs
        expanded_urls: list[str] = []
        for u in candidate_urls:
            expanded_urls.append(u)
            parsed_u = urlparse(u)
            if not parsed_u.query and any(k in parsed_u.path.lower() for k in ("search", "find", "filter", "lookup", "query")):
                expanded_urls.append(f"{u}?q=orion_nomatch_99182")
        candidate_urls = list(dict.fromkeys(expanded_urls))

        sqli_probes = [
            ("'", "Error-based Single Quote"),
            ("'))", "Nested Paren-Quote Breakout"),
            ("''", "Syntax Balance Probe"),
            ("' OR '1'='1", "Boolean-based Always True"),
            ("' OR 1=1--", "Inline Comment Bypass"),
            ("')) OR 1=1--", "Nested Paren Comment Bypass"),
            ("\" OR 1=1--", "Double-quote Comment Bypass"),
        ]

        url_limit = 32 if scan_mode == "advanced" else 18
        # Rank search/query/email parameterized API endpoints FIRST ahead of generic metadata keys
        candidate_urls.sort(
            key=lambda u: (
                0 if ("?" in u and any(k in u.lower() for k in ("/search", "?q=", "security-question", "?email=", "?query=", "/login"))) else (
                    1 if ("?" in u and any(k in u.lower() for k in ("/rest/", "/api/"))) else (2 if "?" in u else 3)
                ),
                u,
            )
        )

        async with httpx.AsyncClient(
            verify=False,
            timeout=8.0,
            follow_redirects=True,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            consecutive_503 = 0

            # 1. Test JSON REST Authentication Endpoints FIRST (never truncated by url_limit)
            auth_candidates: list[str] = []
            for u in candidate_urls:
                low_p = urlparse(u).path.lower()
                if any(k in low_p for k in ("/login", "/signin", "/auth/login", "/user/login")):
                    auth_candidates.append(u.split("?")[0])
            for auth_url in list(dict.fromkeys(auth_candidates))[:6]:
                if consecutive_503 >= 4:
                    break
                try:
                    inv_payload = {"email": "orion_nobody_99@invalid.test", "password": "WrongPassword99!"}
                    b_resp = await client.post(auth_url, json=inv_payload)
                    if b_resp.status_code in (429, 503):
                        consecutive_503 += 1
                        continue
                    consecutive_503 = 0
                    base_has_jwt = bool(JWT_RE.search(b_resp.text))
                    for bypass_val in ("' OR 1=1--", "admin' OR 1=1--", "' OR '1'='1'--", "'"):
                        for field_name in ("email", "username"):
                            payload_json = {field_name: bypass_val, "password": "orion_test_password"}
                            resp = await client.post(auth_url, json=payload_json)
                            if resp.status_code in (429, 503):
                                consecutive_503 += 1
                                break
                            consecutive_503 = 0
                            body = resp.text
                            jwt_match = JWT_RE.search(body)
                            if (
                                resp.status_code == 200
                                and not base_has_jwt
                                and (jwt_match or '"authentication"' in body.lower() or '"access_token"' in body.lower())
                            ):
                                if jwt_match and not self.discovered_jwt:
                                    self.discovered_jwt = jwt_match.group(1)
                                key = f"sqli-auth:{auth_url}"
                                if key not in seen_keys:
                                    seen_keys.add(key)
                                    vulns.append(
                                        self.make_vuln(
                                            title=f"Critical SQL Injection Authentication Bypass at '{urlparse(auth_url).path}'",
                                            severity="critical",
                                            service=target.scheme,
                                            port=target.effective_port,
                                            cvss_score=10.0,
                                            cve_id="CWE-89",
                                            description=(
                                                f"Sending JSON SQLi authentication bypass payload `{json.dumps(payload_json)}` to `{auth_url}` "
                                                f"bypassed password verification (baseline HTTP {b_resp.status_code}) and issued a valid session token (HTTP 200)."
                                            ),
                                            remediation_steps=[
                                                "Parameterize all credential lookup queries and never concatenate email/username into raw SQL.",
                                                "Enforce account lockout, prepared statements, and strict schema validation on authentication APIs."
                                            ],
                                        )
                                    )
                                break
                            for pattern, dbms in SQLI_ERROR_SIGNATURES:
                                if re.search(pattern, body, re.IGNORECASE):
                                    key = f"sqli:{auth_url}:{field_name}"
                                    if key not in seen_keys:
                                        seen_keys.add(key)
                                        vulns.append(
                                            self.make_vuln(
                                                title=f"SQL Injection in JSON Field '{field_name}' ({dbms})",
                                                severity="critical",
                                                service=target.scheme,
                                                port=target.effective_port,
                                                cvss_score=9.8,
                                                cve_id="CWE-89",
                                                description=(
                                                    f"JSON endpoint `{auth_url}` returned {dbms} error signature `{pattern}` when injecting `{bypass_val}` into `{field_name}`."
                                                ),
                                                remediation_steps=[
                                                    "Use parameterized queries or safe ORM query builders for JSON API payloads."
                                                ],
                                            )
                                        )
                                    break
                        if f"sqli-auth:{auth_url}" in seen_keys or consecutive_503 >= 4:
                            break
                except Exception:
                    pass

            # 2. Test Query Parameters on Candidate URLs (HTML + JSON APIs)
            for url in candidate_urls[:url_limit]:
                if consecutive_503 >= 4:
                    break
                parsed = urlparse(url)
                qs = parse_qs(parsed.query)
                if not qs:
                    continue

                base_len = 0
                base_status = 200
                try:
                    base_resp = await client.get(url)
                    if base_resp.status_code in (429, 503):
                        consecutive_503 += 1
                        continue
                    consecutive_503 = 0
                    base_len = len(base_resp.text)
                    base_status = base_resp.status_code
                except Exception:
                    continue

                for param, vals in qs.items():
                    orig_val = vals[0]
                    found_on_param = False

                    # Check Error-based & Differential SQLi
                    for probe_val, probe_desc in sqli_probes:
                        mutated_qs = dict(qs)
                        mutated_qs[param] = [orig_val + probe_val] if probe_val in ("'", "'))", "''") else [probe_val]
                        new_query = urlencode(mutated_qs, doseq=True)
                        test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

                        try:
                            resp = await client.get(test_url)
                            if resp.status_code in (429, 503):
                                consecutive_503 += 1
                                break
                            consecutive_503 = 0
                            body = resp.text

                            # Check A: SQL error signatures in response
                            for pattern, dbms in SQLI_ERROR_SIGNATURES:
                                if re.search(pattern, body, re.IGNORECASE):
                                    key = f"sqli:{parsed.path}:{param}"
                                    if key not in seen_keys:
                                        seen_keys.add(key)
                                        vulns.append(
                                            self.make_vuln(
                                                title=f"SQL Injection in '{param}' Parameter ({dbms})",
                                                severity="critical",
                                                service=target.scheme,
                                                port=target.effective_port,
                                                cvss_score=9.8,
                                                cve_id="CWE-89",
                                                description=(
                                                    f"Parameter '{param}' on `{parsed.path}` is vulnerable to {probe_desc} SQL Injection.\n"
                                                    f"Database error signature `{pattern}` was returned by {dbms}.\n"
                                                    f"Tested URL: `{test_url}`"
                                                ),
                                                remediation_steps=[
                                                    "Use parameterized queries (prepared statements) for all database access.",
                                                    "Implement an Object-Relational Mapper (ORM) with strict query binding.",
                                                    "Disable detailed database error messages in production environments."
                                                ],
                                            )
                                        )
                                    found_on_param = True
                                    break

                            if found_on_param:
                                break

                            # Check B: Database syntax crash differential
                            if probe_val in ("'", "'))") and (
                                (len(body) == 0 and base_len > 500)
                                or (resp.status_code == 500 and base_status == 200)
                            ):
                                key = f"sqli:{parsed.path}:{param}"
                                if key not in seen_keys:
                                    seen_keys.add(key)
                                    vulns.append(
                                        self.make_vuln(
                                            title=f"SQL Syntax Error Crash in '{param}' Parameter",
                                            severity="critical",
                                            service=target.scheme,
                                            port=target.effective_port,
                                            cvss_score=9.5,
                                            cve_id="CWE-89",
                                            description=(
                                                f"Injecting syntax probe `{probe_val}` into parameter `{param}` at `{parsed.path}` "
                                                f"caused an unhandled HTTP {resp.status_code} database error differential "
                                                f"(baseline {base_status}/{base_len} bytes vs {resp.status_code}/{len(body)} bytes).\n"
                                                f"Tested URL: `{test_url}`"
                                            ),
                                            remediation_steps=[
                                                "Sanitize query parameters and bind inputs using prepared statements."
                                            ],
                                        )
                                    )
                                found_on_param = True
                                break
                        except Exception:
                            pass

                    # Check C: Boolean Record-Extraction Differential on JSON/Search APIs
                    if not found_on_param and consecutive_503 < 4:
                        try:
                            false_qs = dict(qs)
                            false_qs[param] = ["orion_nomatch_99182' AND 1=2--"]
                            f_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(false_qs, doseq=True), parsed.fragment))
                            f_resp = await client.get(f_url)
                            for true_payload in ("qwert')) OR 1=1--", "')) OR 1=1--", "' OR '1'='1'--"):
                                true_qs = dict(qs)
                                true_qs[param] = [true_payload]
                                t_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(true_qs, doseq=True), parsed.fragment))
                                t_resp = await client.get(t_url)
                                if (
                                    f_resp.status_code == 200
                                    and t_resp.status_code == 200
                                    and len(t_resp.text) > max(len(f_resp.text), base_len) + 350
                                    and "json" in t_resp.headers.get("Content-Type", "").lower()
                                ):
                                    key = f"sqli:{parsed.path}:{param}"
                                    if key not in seen_keys:
                                        seen_keys.add(key)
                                        vulns.append(
                                            self.make_vuln(
                                                title=f"Boolean-Based SQL Injection in '{param}' API Parameter",
                                                severity="critical",
                                                service=target.scheme,
                                                port=target.effective_port,
                                                cvss_score=9.4,
                                                cve_id="CWE-89",
                                                description=(
                                                    f"Boolean SQL predicate `{true_payload}` injected into `{param}` on `{parsed.path}` dumped full dataset "
                                                    f"({len(t_resp.text)} bytes vs {len(f_resp.text)} bytes on false condition).\n"
                                                    f"True PoC URL: `{t_url}`"
                                                ),
                                                remediation_steps=[
                                                    "Replace raw string query interpolation with parameterized ORM queries."
                                                ],
                                            )
                                        )
                                    break
                        except Exception:
                            pass

            # 3. Test Discovered HTML Forms & OpenAPI Body Forms
            tested_forms: set[tuple[str, str]] = set()
            for form in forms[:25]:
                base_url = form.url if form.url.startswith("http") else urljoin(target.url, form.url)
                full_form_url = urljoin(base_url, form.action) if form.action else base_url
                
                base_text = ""
                try:
                    dummy_data = {p: "orion_invalid_acc_99" for p in form.params}
                    if form.method.upper() == "POST":
                        b_resp = await client.post(full_form_url, data=dummy_data)
                    else:
                        b_resp = await client.get(full_form_url, params=dummy_data)
                    base_text = b_resp.text
                except Exception:
                    pass

                for param in form.params:
                    if param.lower() in ["submit", "btn", "__viewstate", "__eventvalidation"]:
                        continue

                    if (full_form_url, param) in tested_forms:
                        continue
                    tested_forms.add((full_form_url, param))

                    for probe_val in ["admin' --", "' OR 1=1--", "admin' or 1=1--", "' OR '1'='1"]:
                        form_data = {p: "orion_invalid_pass_99" for p in form.params}
                        form_data[param] = probe_val

                        try:
                            if form.method.upper() == "POST":
                                resp = await client.post(full_form_url, data=form_data)
                            else:
                                resp = await client.get(full_form_url, params=form_data)

                            body = resp.text

                            # Check A: Authentication Bypass indicators
                            auth_indicators = ["Sign Off", "Logout", "Sign Out", "Hello ", "Account Balance", "Welcome, ", "Logged in as"]
                            has_auth = any(ind in body for ind in auth_indicators) and not any(ind in base_text for ind in auth_indicators)

                            if has_auth:
                                vulns.append(
                                    self.make_vuln(
                                        title=f"Critical SQL Injection Authentication Bypass at '{full_form_url}'",
                                        severity="critical",
                                        service=target.scheme,
                                        port=target.effective_port,
                                        cvss_score=10.0,
                                        cve_id="CWE-89",
                                        description=(
                                            f"Injecting authentication bypass payload '{probe_val}' into field '{param}' at {full_form_url} "
                                            "successfully authenticated without a valid password."
                                        ),
                                        remediation_steps=[
                                            "Use parameterized queries for authentication credentials validation.",
                                            "Never concatenate raw user credentials into SQL statements."
                                        ],
                                    )
                                )
                                break

                            # Check B: SQL error signatures in form response
                            for pattern, dbms in SQLI_ERROR_SIGNATURES:
                                if re.search(pattern, body, re.IGNORECASE):
                                    vulns.append(
                                        self.make_vuln(
                                            title=f"SQL Injection in Form Field '{param}' ({dbms})",
                                            severity="critical",
                                            service=target.scheme,
                                            port=target.effective_port,
                                            cvss_score=9.8,
                                            cve_id="CWE-89",
                                            description=(
                                                f"HTML Form at {full_form_url} is vulnerable to SQL Injection in input '{param}'. "
                                                f"Response leaked {dbms} error signature: {pattern}"
                                            ),
                                            remediation_steps=[
                                                "Sanitize and parameterize all form inputs before database query execution."
                                            ],
                                        )
                                    )
                                    break

                            if any("Authentication Bypass" in v.title for v in vulns):
                                break
                        except Exception:
                            pass

        return vulns

    async def parse_output(self, raw_output: str, target: SanitizedTarget) -> list[VulnerabilityItem]:
        vulns = []
        blocks = re.split(r"(?m)^\s*Parameter:\s*", raw_output)[1:]
        seen = set()

        for b in blocks:
            first_line = b.splitlines()[0]
            m = re.match(r"(.+?)\s+\(([^)]+)\)\s*$", first_line)
            if not m:
                continue

            param = m.group(1).strip()
            where = m.group(2).strip()

            if (param, where) in seen:
                continue
            seen.add((param, where))

            types = list(dict.fromkeys(
                t.strip() for t in re.findall(r"(?m)^\s*Type:\s*(.+)$", b)
            ))
            inj_type = ", ".join(types) or "SQL Injection"

            vulns.append(self.make_vuln(
                title=f"SQL Injection in '{param}' parameter ({where})",
                severity="critical",
                service=target.scheme,
                port=target.effective_port,
                description=(
                    f"SQLMap confirmed that the '{param}' parameter ({where}) is vulnerable "
                    f"to {inj_type}. An attacker could manipulate database queries to bypass "
                    "authentication, steal sensitive data, or modify records."
                ),
                remediation_steps=[
                    "Use parameterized queries (prepared statements) for all database interactions.",
                    "Implement strict input validation and whitelist allowed characters.",
                    "Apply the principle of least privilege to the database user."
                ],
                cvss_score=9.8
            ))

        return vulns
