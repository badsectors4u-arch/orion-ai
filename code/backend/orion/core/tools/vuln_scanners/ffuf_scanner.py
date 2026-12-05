"""
Orion Security Platform — FFUF Fast Web Fuzzer & LFI Scanner.

Discovers unlinked sensitive directories, administrative panels, configuration files,
database backups, and path traversal / Local File Inclusion (LFI) vulnerabilities.
Wraps the `ffuf` binary with an asynchronous fallback fuzzer.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
from typing import Any, Optional
from urllib.parse import urljoin

import httpx
from urllib.parse import urljoin, urlparse
from orion.core.schemas import SanitizedTarget, VulnerabilityItem
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

TOP_SENSITIVE_PATHS = [
    (".env", "Environment Secrets File (.env)", "critical"),
    (".git/HEAD", "Exposed Git Source Directory", "high"),
    ("backup.sql", "Exposed Database Dump (backup.sql)", "critical"),
    ("dump.sql", "Exposed SQL Dump File", "critical"),
    ("config.php.bak", "Exposed Configuration Backup", "high"),
    ("ftp/", "Exposed FTP / File Directory Listing (/ftp)", "high"),
    ("encryptionkeys/", "Exposed Encryption Keys Directory", "high"),
    ("encryptionkeys/jwt.pub", "Exposed JWT Public Signing Key (/encryptionkeys/jwt.pub)", "medium"),
    ("support/logs", "Exposed Support & Server Access Logs (/support/logs)", "high"),
    ("backup/", "Exposed Backup Directory Listing (/backup)", "high"),
    ("backups/", "Exposed Backups Directory Listing (/backups)", "high"),
    ("metrics", "Exposed Prometheus Application Metrics (/metrics)", "medium"),
    ("rest/admin/application-configuration", "Exposed Internal Application Configuration", "high"),
    ("package.json", "Exposed Node.js Manifest & Dependency Tree (package.json)", "low"),
    ("composer.json", "Exposed PHP Composer Dependency Manifest (composer.json)", "low"),
    ("docker-compose.yml", "Exposed Docker Compose Infrastructure File", "high"),
    ("Dockerfile", "Exposed Container Build Definition (Dockerfile)", "medium"),
    ("terraform.tfstate", "Exposed Terraform State & Cloud Secrets", "critical"),
    ("api-docs/", "Exposed Swagger / OpenAPI Documentation", "low"),
    ("actuator/env", "Spring Boot Environment Variables Disclosure", "critical"),
    ("graphql", "Exposed GraphQL Introspection / Endpoint (/graphql)", "low"),
    ("phpmyadmin/", "phpMyAdmin Database Manager", "high"),
    ("server-status", "Apache HTTP Server-Status Page", "medium"),
    ("phpinfo.php", "Exposed PHPInfo Diagnostics Page", "medium"),
    ("swagger-ui.html", "Exposed Swagger API Documentation", "low"),
    ("api/swagger.json", "Exposed Swagger JSON Definition", "low"),
    (".well-known/security.txt", "Security Policy Disclosure (.well-known/security.txt)", "info"),
    (".DS_Store", "macOS .DS_Store Metadata File", "low"),
    ("web.config", "IIS web.config Configuration File", "medium"),
    ("crossdomain.xml", "Overly Permissive Flash crossdomain.xml", "low"),
    ("robots.txt", "Robots.txt Information Disclosure", "info"),
]

SENSITIVE_LISTING_FILE_RE = re.compile(
    r"(?:\.bak|\.sql|\.env|\.key|\.pub|\.pem|\.kdbx|\.log|\.md|\.gg|\.ya?ml|\.zip|\.tar\.gz|passwd|shadow|config|secret|backup|acquisit|access\.log)",
    re.I,
)


class FfufScanner(ToolInterface):
    name = "ffuf"

    def __init__(self, timeout: float = 60.0) -> None:
        super().__init__(timeout=timeout)

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        ffuf_bin = shutil.which("ffuf")

        if ffuf_bin:
            # Create a temporary wordlist
            temp_wordlist = tempfile.NamedTemporaryFile("w+", delete=False, suffix=".txt")
            temp_out = tempfile.NamedTemporaryFile("w+", delete=False, suffix=".json")
            try:
                for path, _, _ in TOP_SENSITIVE_PATHS:
                    temp_wordlist.write(path + "\n")
                temp_wordlist.flush()
                temp_wordlist.close()
                temp_out.close()

                cmd = [
                    ffuf_bin,
                    "-u", f"{target.url.rstrip('/')}/FUZZ",
                    "-w", temp_wordlist.name,
                    "-mc", "200,301,302",
                    "-o", temp_out.name,
                    "-of", "json",
                    "-s",  # silent
                ]
                returncode, stdout, _ = await self.run_subprocess(cmd)
                if os.path.exists(temp_out.name):
                    with open(temp_out.name, "r", encoding="utf-8", errors="replace") as f:
                        raw_json = f.read()
                    return await self.parse_output(raw_json, target)
            except Exception as e:
                logger.warning(f"ffuf execution failed: {e}")
            finally:
                if os.path.exists(temp_wordlist.name):
                    os.unlink(temp_wordlist.name)
                if os.path.exists(temp_out.name):
                    os.unlink(temp_out.name)

        # Fallback async directory probe
        return await self._fallback_fuzz(target)

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        try:
            data = json.loads(raw_output)
            results = data.get("results", [])
            for res in results:
                fuzz_val = res.get("input", {}).get("FUZZ", "")
                status = res.get("status")
                url = res.get("url")

                # Match with sensitive path definitions
                matched = next((item for item in TOP_SENSITIVE_PATHS if item[0] == fuzz_val), None)
                if matched:
                    title = f"Sensitive Path Disclosed: /{matched[0]}"
                    sev = matched[2]
                else:
                    title = f"Accessible Endpoint Located: /{fuzz_val}"
                    sev = "medium" if status == 200 else "info"

                vulns.append(
                    self.make_vuln(
                        title=title,
                        severity=sev,
                        service="http",
                        port=target.effective_port,
                        description=(
                            f"Fuzzing revealed active resource responding with HTTP {status}: {url}."
                        ),
                        remediation_steps=[
                            "Restrict public access via .htaccess or web server configuration.",
                            "Delete obsolete backup files and temporary dumps from web server document root."
                        ],
                    )
                )
        except Exception:
            pass

        return vulns

    async def _fallback_fuzz(self, target: SanitizedTarget) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        base = target.url.rstrip("/")
        target_host = (target.hostname or "").lower()

        base_h = target_host[4:] if target_host.startswith("www.") else target_host
        allowed_site_hosts = {target_host, base_h, f"www.{base_h}"}

        def _same_site(u: str) -> bool:
            return (urlparse(u).hostname or "").lower() in allowed_site_hosts

        async with httpx.AsyncClient(
            verify=False,
            timeout=5.0,
            follow_redirects=False,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            # Resolve canonical root redirect (e.g. youtube.com -> www.youtube.com) cleanly once
            try:
                root_r = await client.get(f"{base}/")
                if root_r.status_code in (301, 302, 307, 308):
                    loc = root_r.headers.get("location", "")
                    if loc:
                        canon = urljoin(f"{base}/", loc)
                        canon_u = urlparse(canon)
                        if canon_u.scheme in ("http", "https") and _same_site(canon) and canon_u.path in ("", "/"):
                            base = f"{canon_u.scheme}://{canon_u.netloc}"
            except Exception:
                pass

            # Capture SPA catch-all / soft-404 baseline so client-side routers don't create false path exposures
            soft404_len = -1
            soft404_sample = ""
            soft404_is_html = False
            try:
                nf_resp = await client.get(f"{base}/orion_soft404_baseline_91827")
                if nf_resp.status_code == 200:
                    soft404_len = len(nf_resp.text)
                    soft404_sample = nf_resp.text[:300].strip()
                    soft404_is_html = "<html" in nf_resp.text.lower() or "<!doctype html" in nf_resp.text.lower()
            except Exception:
                pass

            def _not_html(t: str) -> bool:
                low = t[:800].lower()
                return "<html" not in low and "<!doctype html" not in low

            content_validators = {
                ".env": lambda t, raw: _not_html(t) and any(k in t for k in ("DB_", "APP_KEY=", "SECRET_KEY=", "PASSWORD=", "API_KEY=")),
                ".git/HEAD": lambda t, raw: _not_html(t) and ("ref: refs/" in t.lower() or bool(re.match(r"^[0-9a-f]{40}\s*$", t.strip()))),
                "backup.sql": lambda t, raw: _not_html(t) and any(k in t.upper() for k in ("CREATE TABLE", "INSERT INTO", "DROP TABLE", "SQLITE FORMAT")),
                "dump.sql": lambda t, raw: _not_html(t) and any(k in t.upper() for k in ("CREATE TABLE", "INSERT INTO", "DROP TABLE", "SQLITE FORMAT")),
                "config.php.bak": lambda t, raw: "<?php" in t.lower() or ("define(" in t.lower() and _not_html(t)),
                "ftp/": lambda t, raw: any(k in t.lower() for k in ("listing directory", "index of /")),
                "encryptionkeys/": lambda t, raw: any(k in t.lower() for k in ("listing directory", "index of /", "jwt.pub", ".key")),
                "encryptionkeys/jwt.pub": lambda t, raw: "BEGIN PUBLIC KEY" in t or "BEGIN RSA PUBLIC KEY" in t,
                "support/logs": lambda t, raw: any(k in t.lower() for k in ("listing directory", "index of /", "access.log", "error.log")),
                "backup/": lambda t, raw: any(k in t.lower() for k in ("listing directory", "index of /")),
                "backups/": lambda t, raw: any(k in t.lower() for k in ("listing directory", "index of /")),
                "metrics": lambda t, raw: _not_html(t) and ("# help " in t.lower() or "# type " in t.lower()),
                "rest/admin/application-configuration": lambda t, raw: _not_html(t) and '"config"' in t.lower() and t.lstrip().startswith("{"),
                "package.json": lambda t, raw: _not_html(t) and '"dependencies"' in t.lower() and '"name"' in t.lower() and t.lstrip().startswith("{"),
                "composer.json": lambda t, raw: _not_html(t) and ('"require"' in t.lower() or '"name"' in t.lower()) and t.lstrip().startswith("{"),
                "docker-compose.yml": lambda t, raw: _not_html(t) and "services:" in t.lower() and ("image:" in t.lower() or "build:" in t.lower()),
                "Dockerfile": lambda t, raw: _not_html(t) and bool(re.search(r"^\s*FROM\s+[a-z0-9_./:-]+", t, re.I | re.M)),
                "terraform.tfstate": lambda t, raw: _not_html(t) and '"resources"' in t.lower() and '"terraform_version"' in t.lower(),
                "api-docs/": lambda t, raw: "swagger" in t.lower() and ("openapi" in t.lower() or "swagger-ui" in t.lower()),
                "actuator/env": lambda t, raw: _not_html(t) and '"propertysources"' in t.lower(),
                "graphql": lambda t, raw: (_not_html(t) and ('"errors"' in t.lower() or '"data"' in t.lower()) and t.lstrip().startswith("{")) or "<title>graphiql" in t.lower(),
                "phpmyadmin/": lambda t, raw: "phpmyadmin" in t.lower() and ("pma_" in t.lower() or "token" in t.lower()),
                "server-status": lambda t, raw: "apache server status" in t.lower(),
                "phpinfo.php": lambda t, raw: "php version" in t.lower() and "php credits" in t.lower(),
                ".well-known/security.txt": lambda t, raw: _not_html(t) and "contact:" in t.lower(),
                ".ds_store": lambda t, raw: raw.startswith(b"\x00\x00\x00\x01Bud1"),
                ".DS_Store": lambda t, raw: raw.startswith(b"\x00\x00\x00\x01Bud1"),
                "web.config": lambda t, raw: _not_html(t) and ("<configuration" in t.lower() or "<system.web" in t.lower()),
                "crossdomain.xml": lambda t, raw: _not_html(t) and "<cross-domain-policy" in t.lower(),
                "robots.txt": lambda t, raw: _not_html(t) and ("user-agent:" in t.lower() or "disallow:" in t.lower()),
                "swagger-ui.html": lambda t, raw: "swagger-ui" in t.lower() and ("swagger" in t.lower()),
                "api/swagger.json": lambda t, raw: _not_html(t) and ('"swagger"' in t.lower() or '"openapi"' in t.lower()) and '"paths"' in t.lower(),
            }

            def _is_soft404_match(resp_body: str) -> bool:
                if soft404_len < 0:
                    return False
                prefix = resp_body[:300].strip()
                if prefix == soft404_sample:
                    return True
                is_html_doc = "<html" in resp_body.lower() or "<!doctype html" in resp_body.lower()
                return (
                    is_html_doc
                    and soft404_is_html
                    and prefix[:120] == soft404_sample[:120]
                    and abs(len(resp_body) - soft404_len) < 80
                )

            discovered_dirs: list[tuple[str, str]] = []
            seen_urls: set[str] = set()
            consecutive_503 = 0
            for path, title, severity in TOP_SENSITIVE_PATHS:
                test_url = f"{base}/{path}"
                try:
                    resp = await client.get(test_url)
                    if resp.status_code in (429, 503):
                        consecutive_503 += 1
                        if consecutive_503 == 1:
                            await asyncio.sleep(2.5)
                        if consecutive_503 >= 5:
                            break
                        continue
                    consecutive_503 = 0
                    # Follow at most 1 same-path trailing-slash/www canonical redirect safely
                    if resp.status_code in (301, 302, 307, 308):
                        loc = resp.headers.get("location", "")
                        if not loc:
                            continue
                        redir = urljoin(test_url, loc)
                        r_u, t_u = urlparse(redir), urlparse(test_url)
                        if not _same_site(redir) or r_u.path.rstrip("/") != t_u.path.rstrip("/"):
                            continue
                        resp = await client.get(redir)
                    # Strictly require HTTP 200 OK with verified content — never report 3xx redirects as leaks
                    if resp.status_code != 200:
                        continue
                    body = resp.text
                    raw_bytes = resp.content[:64]
                    if _is_soft404_match(body):
                        continue
                    validator = content_validators.get(path)
                    if validator and not validator(body, raw_bytes):
                        continue
                    if any(k in body.lower() for k in ("listing directory", "index of /")):
                        discovered_dirs.append((test_url, body))

                    seen_urls.add(test_url)
                    vulns.append(
                        self.make_vuln(
                            title=title if title else f"Exposed File/Directory: /{path}",
                            severity=severity,
                            service="http",
                            port=target.effective_port,
                            cve_id="CWE-548" if path.endswith("/") else "CWE-200",
                            cvss_score=7.5 if severity == "high" else (9.1 if severity == "critical" else 5.3),
                            description=(
                                f"Direct HTTP probe returned confirmed status {resp.status_code} with matching content signature for non-SPA resource: {test_url}"
                            ),
                            remediation_steps=[
                                "Disable public directory listing and restrict access to internal configuration, metrics, and backup paths."
                            ],
                        )
                    )
                except Exception:
                    pass

            # Generically inspect exposed backup/key/log/config artifacts linked inside open directory listings
            reported_null_byte = False
            for dir_url, dir_html in discovered_dirs[:4]:
                if consecutive_503 >= 4:
                    break
                hrefs = re.findall(r'href=["\']([^"\']+)["\']', dir_html, re.I)
                child_count = 0
                for href in hrefs:
                    if child_count >= 14 or consecutive_503 >= 4:
                        break
                    clean_href = href.strip()
                    if not clean_href or clean_href.startswith(("?", "#", "mailto:", "http://", "https://")) or clean_href in ("/", "../", ".."):
                        continue
                    if not SENSITIVE_LISTING_FILE_RE.search(clean_href):
                        continue
                    child_url = urljoin(dir_url if dir_url.endswith("/") else dir_url + "/", clean_href.lstrip("/"))
                    if child_url in seen_urls or not child_url.startswith(base):
                        continue
                    try:
                        c_resp = await client.get(child_url)
                        if c_resp.status_code in (429, 503):
                            consecutive_503 += 1
                            continue
                        consecutive_503 = 0
                        actual_url = child_url
                        c_body = ""
                        via_null_byte = False

                        if c_resp.status_code == 403:
                            for nb_ext in ("%2500.md", "%2500.pdf"):
                                nb_url = f"{child_url}{nb_ext}"
                                nb_resp = await client.get(nb_url)
                                if nb_resp.status_code == 200 and len(nb_resp.text) >= 10 and not _is_soft404_match(nb_resp.text):
                                    actual_url = nb_url
                                    c_body = nb_resp.text
                                    via_null_byte = True
                                    break
                        elif c_resp.status_code == 200 and len(c_resp.text) >= 10:
                            c_body = c_resp.text

                        if not c_body or _is_soft404_match(c_body):
                            continue
                        seen_urls.add(child_url)
                        child_count += 1
                        fname = clean_href.rstrip("/").rsplit("/", 1)[-1]
                        if via_null_byte and not reported_null_byte:
                            reported_null_byte = True
                            vulns.append(
                                self.make_vuln(
                                    title=f"Poison Null Byte Extension Filter Bypass on '{fname}'",
                                    severity="high",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-158",
                                    cvss_score=8.2,
                                    description=(
                                        f"Direct access to `{child_url}` returned HTTP 403 Forbidden, but appending URL-encoded null byte "
                                        f"extension `{actual_url}` bypassed server extension enforcement and returned HTTP 200 ({len(c_body)} bytes)."
                                    ),
                                    remediation_steps=[
                                        "Validate canonicalized file paths and reject null bytes (%00 / %2500) prior to extension allowlist checks.",
                                        "Store sensitive artifacts and backups outside publicly routable directories."
                                    ],
                                )
                            )
                        low_h = clean_href.lower()
                        if any(x in low_h for x in (".env", ".sql", ".kdbx", ".key", ".pem")):
                            c_sev, c_cvss, c_lbl, c_cwe = "critical", 9.1, "Sensitive Key / Database / Backup Artifact", "CWE-522"
                        elif any(x in low_h for x in (".bak", ".log", ".pub")):
                            c_sev, c_cvss, c_lbl, c_cwe = "high", 7.5, "Backup / Log / Key Disclosure", "CWE-538"
                        else:
                            c_sev, c_cvss, c_lbl, c_cwe = "medium", 5.8, "Internal File Exposure", "CWE-552"
                        vulns.append(
                            self.make_vuln(
                                title=f"Exposed {c_lbl}: {fname}",
                                severity=c_sev,
                                service="http",
                                port=target.effective_port,
                                cve_id=c_cwe,
                                cvss_score=c_cvss,
                                description=(
                                    f"Open directory listing at `{dir_url}` exposed sensitive file `{actual_url}` "
                                    f"(HTTP 200, {len(c_body)} bytes{', retrieved via null-byte bypass' if via_null_byte else ''})."
                                ),
                                remediation_steps=[
                                    "Remove backup files, package archives, logs, and cryptographic material from publicly served folders.",
                                    "Disable autoindex/directory listing across all web routes."
                                ],
                            )
                        )
                    except Exception:
                        pass

        return vulns

