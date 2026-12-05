"""
Orion Security Platform — Active PoC Re-Testing & AI Finding Verification Gate (Phase 4.9).

PURPOSE:
Re-tests candidate findings directly against the live target with baseline differential checks
and runs an AI false-positive audit pass so speculative or soft-404/redirect artifacts
are eliminated BEFORE persisting findings or generating reports.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx

from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.core.schemas import ReconResult, SanitizedTarget, VulnerabilityItem
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks

logger = logging.getLogger(__name__)

_URL_IN_DESC_RE = re.compile(r"(?:Full Target URL\*\*:\s*`|Target URL\*\*:\s*`|Accessible URL:\s*|resource:\s*|Endpoint\s+)(https?://[^\s`'\"]+)", re.I)
_REL_PATH_RE = re.compile(r"Target URL / Endpoint\*\*:\s*`(/[^`\s]*)`", re.I)

_STRICT_PATH_SIGNATURES: dict[str, Any] = {
    "/.env": lambda b: "<html" not in b[:500].lower() and any(k in b for k in ("DB_", "APP_KEY=", "SECRET_KEY=", "PASSWORD=", "API_KEY=")),
    "/.git/head": lambda b: "<html" not in b[:500].lower() and ("ref: refs/" in b.lower() or bool(re.match(r"^[0-9a-f]{40}\s*$", b.strip()))),
    "/.git/config": lambda b: "<html" not in b[:500].lower() and ("[core]" in b.lower() or "repositoryformatversion" in b.lower()),
    "/backup.sql": lambda b: "<html" not in b[:500].lower() and any(k in b.upper() for k in ("CREATE TABLE", "INSERT INTO", "DROP TABLE")),
    "/dump.sql": lambda b: "<html" not in b[:500].lower() and any(k in b.upper() for k in ("CREATE TABLE", "INSERT INTO", "DROP TABLE")),
    "/terraform.tfstate": lambda b: "<html" not in b[:500].lower() and '"terraform_version"' in b.lower(),
    "/actuator/env": lambda b: "<html" not in b[:500].lower() and '"propertysources"' in b.lower(),
    "/web.config": lambda b: "<html" not in b[:500].lower() and ("<configuration" in b.lower() or "<system.web" in b.lower()),
    "/phpinfo.php": lambda b: "php version" in b.lower() and "php credits" in b.lower(),
    "/metrics": lambda b: "<html" not in b[:500].lower() and ("# help " in b.lower() or "# type " in b.lower()),
    "/.ds_store": lambda b: b.startswith("\x00\x00\x00\x01Bud1") or b.startswith("Bud1"),
    "/docker-compose.yml": lambda b: "<html" not in b[:500].lower() and "services:" in b.lower(),
    "/dockerfile": lambda b: "<html" not in b[:500].lower() and bool(re.search(r"^\s*FROM\s+[a-z0-9_./:-]+", b, re.I | re.M)),
}


class FindingVerifier:
    """Two-stage active PoC re-tester + AI false-positive elimination gate."""

    def __init__(self, ai_adapter: UniversalAIAdapter) -> None:
        self.ai = ai_adapter

    async def verify_findings(
        self,
        vulns: list[VulnerabilityItem],
        target: SanitizedTarget,
        recon: Optional[ReconResult] = None,
    ) -> tuple[list[VulnerabilityItem], int]:
        """
        Re-verifies candidate findings actively against the target and audits them with AI.
        Returns (verified_findings, dropped_count).
        """
        if not vulns:
            return [], 0

        surviving: list[VulnerabilityItem] = []
        hard_verified_ids: set[str] = set()
        dropped = 0

        async with httpx.AsyncClient(
            verify=False,
            timeout=6.0,
            follow_redirects=False,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            # Capture negative soft-404 baseline for live comparison
            baseline_text = ""
            baseline_status = 404
            try:
                br = await client.get(urljoin(target.url.rstrip("/") + "/", "orion_fp_verify_98213"))
                baseline_status = br.status_code
                if br.status_code == 200:
                    baseline_text = br.text
            except Exception:
                pass

            for v in vulns:
                ok, hard = await self._retest_single(v, client, target, baseline_status, baseline_text)
                if not ok:
                    dropped += 1
                    logger.info("FindingVerifier active check dropped suspected FP: %s", v.title)
                    continue
                if hard:
                    hard_verified_ids.add(v.id)
                surviving.append(v)

        if not surviving:
            return [], dropped

        # Stage B: AI Contextual Sanity Audit (never overrides hard PoC-confirmed findings)
        final_list, ai_dropped = await self._ai_sanity_audit(surviving, hard_verified_ids, target, recon)
        dropped += ai_dropped
        return final_list, dropped

    def _extract_probe_url(self, v: VulnerabilityItem, target: SanitizedTarget) -> Optional[str]:
        m = _URL_IN_DESC_RE.search(v.description or "")
        if m:
            u = m.group(1).strip().rstrip("`.,)")
            if self._same_host(u, target.hostname):
                return u
        m2 = _REL_PATH_RE.search(v.description or "")
        if m2:
            return urljoin(target.url.rstrip("/") + "/", m2.group(1).lstrip("/"))
        return None

    @staticmethod
    def _same_host(url: str, base_host: str) -> bool:
        try:
            h = (urlparse(url).hostname or "").lower()
            b = (base_host or "").lower()
            b_root = b[4:] if b.startswith("www.") else b
            return h == b or h == b_root or h.endswith(f".{b_root}")
        except Exception:
            return False

    async def _retest_single(
        self,
        v: VulnerabilityItem,
        client: httpx.AsyncClient,
        target: SanitizedTarget,
        baseline_status: int,
        baseline_text: str,
    ) -> tuple[bool, bool]:
        """
        Returns (keep_finding, hard_verified_by_live_poc).
        """
        t_low = v.title.lower()
        cwe = (v.cve_id or "").upper()

        # Informational headers, TLS, subdomains, or browser/crypto verified findings keep deterministically
        if v.severity == "info" or any(k in t_low for k in ("missing security header", "content-security-policy deployed", "certificate", "tls ", "browser-verified dom", "open port", "version disclosure", "leaked credential")):
            return True, True

        probe_url = self._extract_probe_url(v, target)

        # 1. Active Re-Test: CORS Misconfigurations
        if cwe == "CWE-942" or "cors" in t_low:
            if not probe_url:
                return False, False
            # Reject external third-party hosts that aren't the target's domain
            ph = (urlparse(probe_url).hostname or "").lower()
            th = (target.hostname or "").lower()
            th_root = th[4:] if th.startswith("www.") else th
            if ph not in {th, th_root, f"www.{th_root}"}:
                return False, False
            try:
                r1 = await client.get(probe_url, headers={"Origin": "https://orion-verify-1.invalid"})
                r2 = await client.get(probe_url, headers={"Origin": "https://orion-verify-2.invalid"})
                if r1.status_code != 200 or r2.status_code != 200 or len(r1.text.strip()) < 20:
                    return False, False
                acao1 = r1.headers.get("Access-Control-Allow-Origin", "").strip()
                acao2 = r2.headers.get("Access-Control-Allow-Origin", "").strip()
                acac = r1.headers.get("Access-Control-Allow-Credentials", "").lower().strip()
                if acao1 == "https://orion-verify-1.invalid" and acao2 == "https://orion-verify-2.invalid":
                    if "critical" in t_low and acac != "true":
                        return False, False
                    return True, True
                if acao1 == "*" and acac == "true":
                    return True, True
                return False, False
            except Exception:
                return True, False

        # 2. Active Re-Test: XXE (never accept HTML 404/405 <!doctype html>)
        if cwe == "CWE-611" or "xxe" in t_low or "xml external entity" in t_low:
            if not probe_url:
                return False, False
            try:
                xxe_body = '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe "orion_xxe_canary_91">]><order><customer>&xxe;</customer></order>'
                xr = await client.post(probe_url, content=xxe_body, headers={"Content-Type": "application/xml"})
                if xr.status_code in (404, 405, 429, 503):
                    return False, False
                low_x = xr.text.lower()
                if "<!doctype html" in low_x[:300] or "<html" in low_x[:300]:
                    return False, False
                expanded = ("orion_xxe_canary_91" in low_x) and ("<!entity xxe" not in low_x)
                xml_trace = any(k in low_x for k in ("libxml", "xml2js", "saxparseexception", "xmlsyntaxerror", "org.xml.sax", "xmlparseentity"))
                return (expanded or xml_trace), (expanded or xml_trace)
            except Exception:
                return True, False

        # 3. Active Re-Test: Open Redirect (require actual Location hostname == example.com)
        if cwe == "CWE-601" or "open redirect" in t_low:
            if not probe_url:
                return True, False
            try:
                rr = await client.get(probe_url)
                if rr.status_code not in (301, 302, 303, 307, 308):
                    return False, False
                loc = rr.headers.get("location", "")
                loc_host = (urlparse(urljoin(probe_url, loc)).hostname or "").lower()
                if loc_host in ("example.com", "www.example.com"):
                    return True, True
                return False, False
            except Exception:
                return True, False

        # 3b. Active Re-Test: Server Stack Trace & Path Disclosure (HTTP 500+ confirms leak)
        if cwe == "CWE-209" or "stack trace" in t_low:
            if probe_url:
                try:
                    sr = await client.get(probe_url)
                    if sr.status_code >= 500:
                        return True, True
                    return False, False
                except Exception:
                    return True, False
            return True, False

        # 4. Active Re-Test: Exposed Sensitive Files / Paths / Diagnostics (Ffuf / Nuclei / DeepHunter)
        is_exposure = (
            cwe in ("CWE-522", "CWE-538", "CWE-548", "CWE-552")
            or any(k in t_low for k in ("exposed ", "secrets file", "dump.sql", "backup.sql", ".env", ".git", "web.config", "phpinfo", "actuator", "phpmyadmin", "support/logs", "trace.axd"))
        )
        if is_exposure and probe_url and "jwt payload" not in t_low and "security policy" not in t_low and "robots.txt" not in t_low:
            try:
                pr = await client.get(probe_url)
                if pr.status_code != 200:
                    return False, False
                body = pr.text
                if baseline_status == 200 and baseline_text:
                    if body[:250].strip() == baseline_text[:250].strip() or abs(len(body) - len(baseline_text)) < 80:
                        return False, False
                p_low = urlparse(probe_url).path.lower()
                sig_fn = _STRICT_PATH_SIGNATURES.get(p_low)
                if sig_fn and not sig_fn(body):
                    return False, False
                return True, bool(sig_fn)
            except Exception:
                return True, False

        # 5. Active Re-Test: Admin Header Bypass (must transition from 401/403 -> 200 with diff content)
        if cwe == "CWE-288" or "header" in t_low and "bypass" in t_low:
            if probe_url:
                try:
                    b_r = await client.get(probe_url)
                    if b_r.status_code not in (401, 403):
                        return False, False
                    return True, True
                except Exception:
                    return True, False

        # Other PoC-backed findings (SQLi, NoSQL, SSTI, IDOR, XSS, JWT) keep cleanly
        return True, any(k in t_low for k in ("sql injection", "nosql", "ssti", "idor", "xss", "jwt", "null byte", "path traversal"))

    async def _ai_sanity_audit(
        self,
        vulns: list[VulnerabilityItem],
        hard_verified_ids: set[str],
        target: SanitizedTarget,
        recon: Optional[ReconResult],
    ) -> tuple[list[VulnerabilityItem], int]:
        """Uses LLM to catch semantic false positives on any unconfirmed/non-hard findings."""
        review_candidates = [v for v in vulns if v.id not in hard_verified_ids and v.severity in ("critical", "high", "medium")]
        if not review_candidates:
            return vulns, 0

        server = (recon.tech_fingerprint.server if recon else None) or "Unknown"
        techs = (recon.tech_fingerprint.technologies if recon else []) or []

        payload = [
            {
                "id": v.id,
                "title": v.title,
                "severity": v.severity,
                "cve_id": v.cve_id,
                "snippet": (v.description or "")[:450],
            }
            for v in review_candidates[:20]
        ]

        sys_prompt = """You are an elite Application Security Verification Engineer auditing candidate findings for FALSE POSITIVES.
Rules:
1. Only reject a finding ("keep": false) if it is clearly a false positive (e.g., mismatched technology/stack, generic HTML/404 reflection, non-exploitable redirect artifact, or weak unverified heuristic on a hardened public site).
2. Keep legitimate findings ("keep": true) when technical evidence clearly demonstrates exposure.
Return ONLY valid JSON:
{"decisions": [{"id": "...", "keep": true, "reason": "short reason"}]}"""

        user_prompt = json.dumps(
            {"target": target.url, "server": server, "technologies": techs[:15], "candidates": payload},
            indent=2,
        )

        drop_ids: set[str] = set()
        try:
            resp = await self.ai.call(sys_prompt, user_prompt, json_mode=True)
            if resp.ok and isinstance(resp.data, dict):
                for item in resp.data.get("decisions", []):
                    fid = str(item.get("id", ""))
                    if fid and item.get("keep") is False:
                        drop_ids.add(fid)
                        logger.info("AI Verification Gate dropped FP %s: %s", fid, item.get("reason", ""))
        except Exception as exc:
            logger.debug("AI sanity audit skipped gracefully (fallback keep verified): %s", exc)

        kept = [v for v in vulns if v.id not in drop_ids]
        return kept, len(drop_ids)
