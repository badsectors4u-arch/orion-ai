"""
Orion Security Platform — Authoritative NIST NVD, CISA KEV & FIRST EPSS Enrichment Service.

Queries public threat-intelligence feeds to provide exact CVSS scores, CVSS v3.x/v4.0 vector
strings, official NVD base severity, CWE mappings, vendor patch advisories, CISA Known Exploited
Vulnerabilities (KEV) status, and EPSS exploitation probability.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import os
import re
import time
from typing import Any, Optional

import httpx

from orion.core.schemas import VulnerabilityItem

logger = logging.getLogger(__name__)

_ORIG_ASYNC_CLIENT = httpx.AsyncClient
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.I)
_CWE_RE = re.compile(r"\b(CWE-\d{1,5})\b", re.I)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

_CVE_TTL_SECONDS = 86400  # 24 hours
_KEV_TTL_SECONDS = 21600  # 6 hours
_CVE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_KEV_CACHE: tuple[float, dict[str, dict[str, Any]]] = (0.0, {})
_SEARCH_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}

# Authoritative CWE -> CVSS v3.1 baseline fallback when no explicit CVE is tied to a web misconfig
_CWE_BASELINES: dict[str, dict[str, Any]] = {
    "CWE-89": {"name": "SQL Injection", "cvss_score": 9.8, "severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "CWE-78": {"name": "OS Command Injection", "cvss_score": 9.8, "severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "CWE-94": {"name": "Code Injection / SSTI", "cvss_score": 9.8, "severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "CWE-942": {"name": "Permissive Cross-Domain Policy (CORS)", "cvss_score": 8.1, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"},
    "CWE-611": {"name": "XML External Entity (XXE)", "cvss_score": 8.2, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L"},
    "CWE-22": {"name": "Path Traversal / Arbitrary File Read", "cvss_score": 8.6, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"},
    "CWE-639": {"name": "Broken Object Level Authorization (IDOR)", "cvss_score": 7.5, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"},
    "CWE-347": {"name": "Improper Cryptographic Signature Verification (JWT)", "cvss_score": 9.1, "severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "CWE-522": {"name": "Insufficiently Protected Credentials / Private Keys", "cvss_score": 9.1, "severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "CWE-538": {"name": "Insertion of Sensitive Information into Externally-Accessible File", "cvss_score": 7.5, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "CWE-548": {"name": "Exposure of Information Through Directory Listing", "cvss_score": 6.5, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "CWE-552": {"name": "Externally Accessible Sensitive Files", "cvss_score": 8.6, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "CWE-158": {"name": "Improper Neutralization of Null Byte / NUL Character", "cvss_score": 8.2, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "CWE-79": {"name": "Cross-Site Scripting (XSS)", "cvss_score": 6.1, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "CWE-601": {"name": "Open Redirect", "cvss_score": 6.1, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "CWE-288": {"name": "Authentication Bypass Using Alternate Path/Channel", "cvss_score": 8.1, "severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "CWE-693": {"name": "Protection Mechanism Failure (Security Headers)", "cvss_score": 5.3, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "CWE-1021": {"name": "Improper Restriction of Rendered UI Layers (Clickjacking)", "cvss_score": 4.3, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "CWE-319": {"name": "Cleartext Transmission of Sensitive Information (HSTS/TLS)", "cvss_score": 5.9, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "CWE-209": {"name": "Error Message Information Exposure", "cvss_score": 5.3, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "CWE-200": {"name": "Exposure of Sensitive Information", "cvss_score": 3.7, "severity": "low", "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"},
}


def _external_network_allowed() -> bool:
    """Allows live requests in runtime, and in tests whenever httpx.AsyncClient is mocked."""
    if os.getenv("ORION_TESTING") == "1" and httpx.AsyncClient is _ORIG_ASYNC_CLIENT:
        return False
    return True


def _nvd_headers() -> dict[str, str]:
    headers = {"User-Agent": "Orion-Security-Platform/2.0", "Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def get_cwe_baseline(cwe_id: Optional[str]) -> Optional[dict[str, Any]]:
    if not cwe_id:
        return None
    norm = cwe_id.strip().upper()
    entry = _CWE_BASELINES.get(norm)
    if not entry:
        return None
    return {"cwe_id": norm, **entry}


def _extract_cvss_from_nvd_metrics(metrics: dict[str, Any]) -> tuple[Optional[float], str, str, str]:
    """Returns (cvss_score, cvss_vector, severity, version) from NVD 2.0 metrics block."""
    for key, version in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        items = metrics.get(key) or []
        if not items:
            continue
        primary = next((m for m in items if m.get("type") == "Primary"), items[0])
        data = primary.get("cvssData") or {}
        score = data.get("baseScore")
        vector = str(data.get("vectorString") or "")
        sev = str(data.get("baseSeverity") or primary.get("baseSeverity") or "").strip().lower()
        if not sev and isinstance(score, (int, float)):
            sev = "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low"
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        try:
            score_f = round(float(score), 1) if score is not None else None
        except (TypeError, ValueError):
            score_f = None
        return score_f, vector, sev, version
    return None, "", "medium", ""


def _parse_nvd_cve_item(cve: dict[str, Any]) -> dict[str, Any]:
    cve_id = str(cve.get("id") or "").upper()
    metrics = cve.get("metrics") or {}
    cvss_score, cvss_vector, severity, cvss_version = _extract_cvss_from_nvd_metrics(metrics)

    descriptions = cve.get("descriptions") or []
    desc_en = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    if not desc_en and descriptions:
        desc_en = str(descriptions[0].get("value") or "")

    cwe_ids: list[str] = []
    for w in cve.get("weaknesses") or []:
        for wd in w.get("description") or []:
            val = str(wd.get("value") or "")
            if val.upper().startswith("CWE-") and val.upper() not in cwe_ids:
                cwe_ids.append(val.upper())

    refs: list[dict[str, Any]] = []
    for ref in (cve.get("references") or [])[:6]:
        url = str(ref.get("url") or "").strip()
        if url.startswith(("https://", "http://")):
            refs.append({
                "url": url,
                "source": str(ref.get("source") or ""),
                "tags": [str(t) for t in (ref.get("tags") or [])[:3]],
            })

    return {
        "cve_id": cve_id,
        "source": "NIST NVD v2.0",
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else "",
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cvss_version": cvss_version,
        "severity": severity,
        "description": desc_en[:1200],
        "cwe_ids": cwe_ids,
        "published": str(cve.get("published") or "")[:10],
        "last_modified": str(cve.get("lastModified") or "")[:10],
        "references": refs,
        "kev_listed": False,
        "kev_due_date": "",
        "kev_ransomware_use": "",
        "kev_required_action": "",
        "epss_score": None,
        "epss_percentile": None,
    }


async def _get_kev_map(client: httpx.AsyncClient) -> dict[str, dict[str, Any]]:
    global _KEV_CACHE
    now = time.time()
    if now - _KEV_CACHE[0] < _KEV_TTL_SECONDS and _KEV_CACHE[1]:
        return _KEV_CACHE[1]

    try:
        r = await client.get(CISA_KEV_URL, timeout=7.0)
        if r.status_code == 200:
            data = r.json()
            entries: dict[str, dict[str, Any]] = {}
            for item in data.get("vulnerabilities") or []:
                cid = str(item.get("cveID") or "").upper()
                if cid:
                    entries[cid] = {
                        "kev_due_date": str(item.get("dueDate") or ""),
                        "kev_ransomware_use": str(item.get("knownRansomwareCampaignUse") or ""),
                        "kev_required_action": str(item.get("requiredAction") or ""),
                    }
            _KEV_CACHE = (now, entries)
            return entries
    except Exception as exc:
        logger.debug("CISA KEV fetch failed gracefully: %s", exc)
    return _KEV_CACHE[1]


async def lookup_cve(cve_id: str) -> Optional[dict[str, Any]]:
    """
    Fetches authoritative CVE intelligence from NIST NVD API v2.0, CISA KEV, and FIRST EPSS.
    Results are cached in memory for 24 hours.
    """
    m = _CVE_RE.search(cve_id or "")
    if not m:
        return None
    norm_id = m.group(1).upper()

    now = time.time()
    cached = _CVE_CACHE.get(norm_id)
    if cached and (now - cached[0] < _CVE_TTL_SECONDS):
        return dict(cached[1])

    if not _external_network_allowed():
        return None

    record: Optional[dict[str, Any]] = None
    try:
        async with httpx.AsyncClient(timeout=6.5, headers=_nvd_headers(), follow_redirects=False) as client:
            nvd_resp = await client.get(NVD_API_URL, params={"cveId": norm_id})
            if nvd_resp.status_code == 200:
                payload = nvd_resp.json()
                vulns = payload.get("vulnerabilities") or []
                if vulns and isinstance(vulns[0], dict) and vulns[0].get("cve"):
                    record = _parse_nvd_cve_item(vulns[0]["cve"])

            if record is not None:
                # Attach CISA KEV + EPSS concurrently (best-effort)
                kev_task = asyncio.create_task(_get_kev_map(client))
                epss_task = asyncio.create_task(client.get(EPSS_API_URL, params={"cve": norm_id}, timeout=4.5))
                kev_map = await kev_task
                if norm_id in kev_map:
                    record["kev_listed"] = True
                    record.update(kev_map[norm_id])
                try:
                    er = await epss_task
                    if er.status_code == 200:
                        ed = (er.json().get("data") or [])
                        if ed:
                            record["epss_score"] = round(float(ed[0]["epss"]) * 100.0, 2)
                            record["epss_percentile"] = round(float(ed[0]["percentile"]) * 100.0, 1)
                except Exception:
                    pass
    except Exception as exc:
        logger.debug("NVD lookup for %s failed gracefully: %s", norm_id, exc)
        return None

    if record is not None:
        if len(_CVE_CACHE) > 500:
            _CVE_CACHE.clear()
        _CVE_CACHE[norm_id] = (now, record)
        return dict(record)
    return None


async def search_cves(keyword: str, limit: int = 6) -> list[dict[str, Any]]:
    """Searches NIST NVD API v2.0 by technology/product keyword (e.g. 'OpenSSH 8.2' or 'Apache 2.4.49')."""
    q = re.sub(r"[^A-Za-z0-9._:/ -]", " ", (keyword or "").strip())
    q = re.sub(r"\s+", " ", q).strip()[:80]
    if len(q) < 2:
        return []

    cache_key = f"{q.lower()}:{limit}"
    now = time.time()
    cached = _SEARCH_CACHE.get(cache_key)
    if cached and (now - cached[0] < _CVE_TTL_SECONDS):
        return list(cached[1])

    if not _external_network_allowed():
        return []

    results: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=7.5, headers=_nvd_headers(), follow_redirects=False) as client:
            resp = await client.get(NVD_API_URL, params={"keywordSearch": q, "resultsPerPage": max(1, min(limit, 12))})
            if resp.status_code == 200:
                kev_map = await _get_kev_map(client)
                for item in resp.json().get("vulnerabilities") or []:
                    if isinstance(item, dict) and item.get("cve"):
                        parsed = _parse_nvd_cve_item(item["cve"])
                        cid = parsed.get("cve_id", "")
                        if cid and cid in kev_map:
                            parsed["kev_listed"] = True
                            parsed.update(kev_map[cid])
                        results.append(parsed)
    except Exception as exc:
        logger.debug("NVD keyword search failed gracefully for %r: %s", q, exc)
        return []

    results.sort(key=lambda r: (1 if r.get("kev_listed") else 0, float(r.get("cvss_score") or 0.0)), reverse=True)
    if len(_SEARCH_CACHE) > 200:
        _SEARCH_CACHE.clear()
    _SEARCH_CACHE[cache_key] = (now, results)
    return results


def _extract_cve_from_fields(*texts: Optional[str]) -> Optional[str]:
    for t in texts:
        if t:
            m = _CVE_RE.search(str(t))
            if m:
                return m.group(1).upper()
    return None


async def enrich_vulnerabilities(vulns: list[VulnerabilityItem]) -> list[VulnerabilityItem]:
    """
    Concurrently enriches scan findings with authoritative NVD CVSS scores/vectors,
    CISA KEV exploitation status, EPSS probabilities, and CWE baselines.
    """
    if not vulns:
        return []

    cve_by_idx: dict[int, str] = {}
    unique_cves: set[str] = set()
    for i, v in enumerate(vulns):
        cid = _extract_cve_from_fields(v.cve_id, v.title, v.description)
        if cid:
            cve_by_idx[i] = cid
            unique_cves.add(cid)

    nvd_results: dict[str, dict[str, Any]] = {}
    if unique_cves:
        sem = asyncio.Semaphore(3)

        async def _fetch(cid: str) -> None:
            async with sem:
                info = await lookup_cve(cid)
                if info:
                    nvd_results[cid] = info

        await asyncio.gather(*[_fetch(c) for c in sorted(unique_cves)], return_exceptions=True)

    enriched: list[VulnerabilityItem] = []
    for i, v in enumerate(vulns):
        cid = cve_by_idx.get(i)
        nvd = nvd_results.get(cid) if cid else None
        if nvd:
            new_score = nvd["cvss_score"] if nvd.get("cvss_score") is not None else v.cvss_score
            new_sev = nvd.get("severity") or v.severity
            if new_sev not in ("critical", "high", "medium", "low", "info"):
                new_sev = v.severity
            cwe_str = ", ".join(nvd.get("cwe_ids") or []) or (v.cve_id or cid)
            vec = nvd.get("cvss_vector") or ""
            nvd_block = (
                f"\n\n### Authoritative NVD & CISA Threat Intelligence\n"
                f"- **Official CVE**: `{nvd['cve_id']}` ({nvd['nvd_url']})\n"
                f"- **NVD CVSS v{nvd.get('cvss_version') or '3.1'} Score**: **{new_score if new_score is not None else 'N/A'} ({new_sev.capitalize()})**\n"
                + (f"- **CVSS v3.1 Vector String**: `{vec}`\n" if vec else "")
                + f"- **CISA KEV Status**: {'ACTIVELY EXPLOITED IN THE WILD' if nvd.get('kev_listed') else 'Not listed in CISA KEV'}\n"
                + (f"- **EPSS Exploit Probability (30d)**: **{nvd['epss_score']}%** (Percentile: {nvd.get('epss_percentile')}%)\n" if nvd.get("epss_score") is not None else "")
                + (f"- **CWE Classification**: **{cwe_str}**\n" if cwe_str else "")
                + (f"- **NVD Advisory Summary**: {nvd['description'][:420]}\n" if nvd.get("description") else "")
            )
            desc = v.description if "Authoritative NVD & CISA Threat Intelligence" in v.description else (v.description + nvd_block)
            steps = list(v.remediation_steps or [])
            for ref in (nvd.get("references") or [])[:2]:
                ref_note = f"Vendor Advisory / Reference ({nvd['cve_id']}): {ref['url']}"
                if ref_note not in steps:
                    steps.append(ref_note)

            enriched.append(
                VulnerabilityItem(
                    id=v.id,
                    title=v.title,
                    severity=new_sev,
                    service=v.service,
                    port=v.port,
                    cve_id=nvd["cve_id"],
                    cvss_score=new_score,
                    description=desc,
                    remediation_steps=steps,
                )
            )
        else:
            # Apply authoritative CWE baseline calibration if missing CVSS score
            cwe_match = _CWE_RE.search(v.cve_id or "")
            base = get_cwe_baseline(cwe_match.group(1) if cwe_match else None)
            if base and v.cvss_score is None:
                enriched.append(
                    VulnerabilityItem(
                        id=v.id,
                        title=v.title,
                        severity=v.severity,
                        service=v.service,
                        port=v.port,
                        cve_id=v.cve_id,
                        cvss_score=base["cvss_score"],
                        description=v.description,
                        remediation_steps=v.remediation_steps,
                    )
                )
            else:
                enriched.append(v)

    return enriched


async def get_intel_for_finding(cve: Optional[str], title: str = "", description: str = "") -> Optional[dict[str, Any]]:
    """Returns NVD/KEV/EPSS intel for a Finding DB row (exact CVE if present, otherwise CWE baseline)."""
    cid = _extract_cve_from_fields(cve, title, description)
    if cid:
        info = await lookup_cve(cid)
        if info:
            return info
        return {
            "cve_id": cid,
            "source": "NIST NVD v2.0",
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "cvss_score": None,
            "cvss_vector": "",
            "severity": "",
            "description": "",
            "cwe_ids": [],
            "references": [],
            "kev_listed": False,
            "epss_score": None,
        }

    for text in (cve, description, title):
        if text:
            cm = _CWE_RE.search(str(text))
            if cm:
                base = get_cwe_baseline(cm.group(1))
                if base:
                    return {
                        "cve_id": None,
                        "cwe_id": base["cwe_id"],
                        "source": "MITRE CWE Reference Taxonomy",
                        "cwe_url": f"https://cwe.mitre.org/data/definitions/{base['cwe_id'].split('-')[1]}.html",
                        "cvss_score": None,
                        "cvss_vector": "",
                        "severity": "",
                        "description": base["name"],
                        "cwe_ids": [base["cwe_id"]],
                        "references": [],
                        "kev_listed": False,
                        "epss_score": None,
                    }
    return None


def run_coro_sync(coro, timeout_sec: float = 25.0):
    """Safely executes a coroutine from synchronous FastAPI route threads."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(coro)).result(timeout=timeout_sec)
