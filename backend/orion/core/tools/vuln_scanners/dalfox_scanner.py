"""
Orion Security Platform — DalFox Advanced XSS Scanner & Native Reflection Engine.

Executes `dalfox` when available to detect Reflected, Stored, and DOM XSS.
Provides an Active Python Parameter & Form Reflection Engine Fallback that audits
both GET query strings and POST form fields using multiple HTML/SVG breakout payloads.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx
from orion.core.schemas import FormEntry, SanitizedTarget, VulnerabilityItem
from orion.core.ssrf_guard import (
    allow_private_for_target,
    async_ssrf_event_hooks,
    install_playwright_ssrf_route,
)
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)


class DalfoxScanner(ToolInterface):
    name = "dalfox"

    def __init__(self, timeout: float = 60.0) -> None:
        super().__init__(timeout=timeout)

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        dalfox_bin = shutil.which("dalfox")
        urls = list(dict.fromkeys(options.get("urls", [target.url])))
        forms = list(options.get("forms", []))
        js_files = list(options.get("js_files", []))
        scan_mode = options.get("scan_mode", "standard")
        all_vulns: list[VulnerabilityItem] = []

        if dalfox_bin:
            for u in urls[:3]:
                cmd = [
                    dalfox_bin,
                    "url", u,
                    "--format", "json",
                    "--silence",
                    "--skip-bav",
                ]
                try:
                    returncode, stdout, _ = await self.run_subprocess(cmd, timeout=25.0)
                    all_vulns.extend(await self.parse_output(stdout, target))
                except Exception as e:
                    logger.debug(f"DalFox error on {u}: {e}")

        # Active native reflection checks + SPA JS sanitizer-bypass sink audit
        native_vulns = await self._native_xss_test(urls, forms, target, scan_mode=scan_mode, js_files=js_files)
        seen_titles = {v.title for v in all_vulns}
        for nv in native_vulns:
            if nv.title not in seen_titles:
                seen_titles.add(nv.title)
                all_vulns.append(nv)

        # Headless Chromium DOM XSS verification for SPA hash routes & reactive inputs
        if options.get("enable_browser", True):
            max_browser_routes = int(options.get("max_browser_routes", 16 if scan_mode == "advanced" else 6))
            browser_vulns = await self._browser_dom_xss_scan(urls, target, max_routes=max_browser_routes)
            for bv in browser_vulns:
                if bv.title not in seen_titles:
                    seen_titles.add(bv.title)
                    all_vulns.append(bv)

        return all_vulns

    async def _browser_dom_xss_scan(
        self,
        urls: list[str],
        target: SanitizedTarget,
        max_routes: int = 8,
    ) -> list[VulnerabilityItem]:
        """Executes headless Chromium against query & SPA hash routes to verify live DOM XSS execution."""
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return []

        vulns: list[VulnerabilityItem] = []
        base = target.url.rstrip("/")
        marker_payload = '<img src=x onerror="window.__orionXssHits.push(\'dom_img\')">'
        iframe_payload = '<iframe src="javascript:window.__orionXssHits.push(\'dom_iframe\')">'

        # Build test URLs covering discovered query routes + common SPA hash search routes
        test_urls: list[tuple[str, str, str]] = []
        for u in urls:
            if "?" in u and urlparse(u).hostname == target.hostname:
                p = urlparse(u)
                qs = parse_qs(p.query)
                if qs:
                    param = next(iter(qs))
                    mqs = dict(qs)
                    mqs[param] = [marker_payload]
                    t_url = urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(mqs, doseq=True), p.fragment))
                    test_urls.append((t_url, param, marker_payload))
                    if "#" in u or p.path.endswith("/"):
                        break

        spa_probe_routes = [
            (f"{base}/#/search?q={marker_payload}", "hash:search?q", marker_payload),
            (f"{base}/#/search?q={iframe_payload}", "hash:search?q (iframe)", iframe_payload),
            (f"{base}/?q={marker_payload}", "q", marker_payload),
        ]
        seen_probes = set()
        combined = []
        for item in spa_probe_routes + test_urls:
            if item[0] not in seen_probes:
                seen_probes.add(item[0])
                combined.append(item)

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
                ctx = await browser.new_context(ignore_https_errors=True)
                await ctx.add_init_script("window.__orionXssHits = [];")
                page = await ctx.new_page()
                await install_playwright_ssrf_route(page, allow_private=allow_private_for_target(target))
                dialogs: list[str] = []
                page.on("dialog", lambda d: (dialogs.append(d.message), asyncio.create_task(d.dismiss())))

                for route_url, param_name, payload in combined[:max_routes]:
                    try:
                        await page.evaluate("() => { window.__orionXssHits = []; }")
                        dialogs.clear()
                        resp = await page.goto(route_url, wait_until="domcontentloaded", timeout=7000)
                        if resp and resp.status >= 500:
                            continue
                        await page.wait_for_timeout(900)
                        hits = await page.evaluate("() => Array.isArray(window.__orionXssHits) ? window.__orionXssHits : []")
                        if hits or dialogs:
                            vulns.append(
                                self.make_vuln(
                                    title=f"Browser-Verified DOM Cross-Site Scripting (XSS) via '{param_name}'",
                                    severity="high",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-79",
                                    cvss_score=8.2,
                                    description=(
                                        f"Headless Chromium executed injected DOM XSS payload at `{route_url}` "
                                        f"(parameter `{param_name}`). Observed live execution triggers: {hits or dialogs}.\n"
                                        f"Payload: `{payload}`"
                                    ),
                                    remediation_steps=[
                                        "Avoid DomSanitizer.bypassSecurityTrustHtml and raw HTML injection on route/search parameters.",
                                        "Apply DOMPurify sanitization before inserting dynamic markup and enforce strict CSP script-src."
                                    ],
                                )
                            )
                            break
                    except Exception:
                        pass

                # Interactive search input probe on root SPA page if still no browser XSS verified
                if not vulns:
                    try:
                        await page.goto(base, wait_until="domcontentloaded", timeout=7000)
                        await page.wait_for_timeout(1200)
                        search_inp = page.locator("input[type='search'], input[matinput], input[placeholder*='search' i]").first
                        if await search_inp.count() > 0:
                            await page.evaluate("() => { window.__orionXssHits = []; }")
                            await search_inp.fill(marker_payload)
                            await search_inp.press("Enter")
                            await page.wait_for_timeout(1000)
                            hits = await page.evaluate("() => window.__orionXssHits || []")
                            if hits or dialogs:
                                vulns.append(
                                    self.make_vuln(
                                        title="Browser-Verified SPA Search DOM Cross-Site Scripting (XSS)",
                                        severity="high",
                                        service="http",
                                        port=target.effective_port,
                                        cve_id="CWE-79",
                                        cvss_score=8.2,
                                        description=(
                                            f"Submitting `{marker_payload}` into the live SPA search bar on `{base}` triggered client-side JS execution "
                                            f"(`{hits or dialogs}`) in rendered Chromium DOM."
                                        ),
                                        remediation_steps=[
                                            "Sanitize bound search criteria prior to rendering DOM elements and disallow javascript:/onerror handlers."
                                        ],
                                    )
                                )
                    except Exception:
                        pass

                await ctx.close()
                await browser.close()
        except Exception as exc:
            logger.debug(f"Playwright DOM XSS browser check skipped: {exc}")

        return vulns

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []

        for line in raw_output.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
                vuln_type = data.get("type", "XSS")
                param = data.get("param", "unknown")
                poc = data.get("poc", "")
                severity = "high"

                vulns.append(
                    self.make_vuln(
                        title=f"Cross-Site Scripting (XSS) in Parameter: {param}",
                        severity=severity,
                        service="http",
                        port=target.effective_port,
                        cve_id="CWE-79",
                        cvss_score=7.5,
                        description=(
                            f"Identified {vuln_type} vulnerability in parameter '{param}'. "
                            f"Proof of concept payload: {poc}"
                        ),
                        remediation_steps=[
                            "Contextually encode all user-supplied data before rendering into HTML/DOM.",
                            "Implement a robust Content Security Policy (CSP) with strict script-src directives.",
                            "Use modern frontend frameworks (React/Vue/Angular) that perform automatic output escaping."
                        ],
                    )
                )
            except Exception:
                pass

        return vulns

    @staticmethod
    def _unescaped_html_tag(text: str, canary: str) -> bool:
        """True when active HTML/SVG/iframe markup containing canary appears unescaped (< and > literal)."""
        markers = (
            f"<svg/onload={canary}",
            f"<img src=x onerror={canary}",
            f"<iframe src=javascript:{canary}",
            f"<script>{canary}</script>",
        )
        return any(m in text for m in markers)

    async def _native_xss_test(
        self,
        urls: list[str],
        forms: list[FormEntry],
        target: SanitizedTarget,
        scan_mode: str = "standard",
        js_files: Optional[list[str]] = None,
    ) -> list[VulnerabilityItem]:
        """Tests parameter, SPA JSON search reflection, HTML form, and JS DOM XSS sinks."""
        vulns: list[VulnerabilityItem] = []
        canary = "orionxss773"
        tested_targets: set[tuple[str, str]] = set()
        seen_titles: set[str] = set()

        test_payloads = [
            f"{canary}<svg/onload={canary}>",
            f"{canary}<img src=x onerror={canary}>",
            f"{canary}<iframe src=javascript:{canary}>",
            f'"><script>{canary}</script>',
        ]

        candidate_urls: list[str] = []
        for u in urls:
            candidate_urls.append(u)
            parsed_u = urlparse(u)
            if not parsed_u.query and any(k in parsed_u.path.lower() for k in ("search", "find", "filter", "query", "echo")):
                candidate_urls.append(f"{u}?q=test")
        candidate_urls = sorted(
            dict.fromkeys(candidate_urls),
            key=lambda u: (
                0 if ("?" in u and any(k in u.lower() for k in ("/search", "?q=", "redirect", "?to=", "?url=", "/rest/"))) else (
                    1 if ("?" in u and "/api/" in u.lower()) else 2
                ),
                u,
            ),
        )
        url_limit = 30 if scan_mode == "advanced" else 16

        consecutive_503 = 0
        async with httpx.AsyncClient(
            verify=False,
            timeout=6.0,
            follow_redirects=True,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            # 1. Audit Query Parameters (HTML and unencoded JSON/API reflections)
            for u in candidate_urls[:url_limit]:
                if consecutive_503 >= 4:
                    break
                parsed = urlparse(u)
                qs = parse_qs(parsed.query)
                if not qs:
                    continue

                try:
                    base_resp = await client.get(u)
                    if base_resp.status_code in (429, 503):
                        consecutive_503 += 1
                        continue
                    consecutive_503 = 0
                    if canary in base_resp.text:
                        continue
                except Exception:
                    pass

                for param in qs.keys():
                    if consecutive_503 >= 4:
                        break
                    if (parsed.path, param) in tested_targets:
                        continue
                    tested_targets.add((parsed.path, param))

                    for payload in test_payloads:
                        mutated_qs = dict(qs)
                        mutated_qs[param] = [payload]
                        new_query = urlencode(mutated_qs, doseq=True)
                        test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

                        try:
                            resp = await client.get(test_url)
                            if resp.status_code in (429, 503):
                                consecutive_503 += 1
                                break
                            consecutive_503 = 0
                            body = resp.text
                            if payload in body or self._unescaped_html_tag(body, canary):
                                title = f"Reflected / DOM Cross-Site Scripting (XSS) in '{param}'"
                                if title not in seen_titles:
                                    seen_titles.add(title)
                                    ctype = resp.headers.get("Content-Type", "text/html")
                                    vulns.append(
                                        self.make_vuln(
                                            title=title,
                                            severity="high",
                                            service="http",
                                            port=target.effective_port,
                                            cve_id="CWE-79",
                                            cvss_score=7.5,
                                            description=(
                                                f"Endpoint `{parsed.path}` (`{ctype}`) reflected unencoded HTML/event markup from parameter `{param}` "
                                                f"without HTML entity encoding.\nInjected URL: `{test_url}`\nInjected payload: `{payload}`"
                                            ),
                                            remediation_steps=[
                                                "Contextually HTML-encode or sanitize user input before rendering in HTML/DOM.",
                                                "Avoid dangerous SPA DOM sinks (innerHTML, bypassSecurityTrustHtml) on untrusted API fields.",
                                                "Enforce a strict Content-Security-Policy (CSP) blocking inline event handlers and unsafe scripts."
                                            ],
                                        )
                                    )
                                break
                        except Exception:
                            pass

            # 2. SPA Bundle DOM XSS Sink Inspection (e.g., bypassSecurityTrustHtml / dangerouslySetInnerHTML)
            app_bundles = [u for u in (js_files or []) if any(k in u.lower() for k in ("main", "app", "bundle", "index", "chunk"))][:10]
            if not app_bundles:
                try:
                    home_r = await client.get(target.url)
                    if home_r.status_code == 200:
                        for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.m?js[^"\']*)["\']', home_r.text, re.I):
                            resolved = urljoin(target.url.rstrip("/") + "/", src.lstrip("/"))
                            if any(k in resolved.lower() for k in ("main", "app", "bundle", "index")):
                                app_bundles.append(resolved)
                except Exception:
                    pass
            for js_u in list(dict.fromkeys(app_bundles))[:8]:
                if consecutive_503 >= 4:
                    break
                try:
                    jr = await client.get(js_u)
                    if jr.status_code == 200:
                        txt = jr.text[:3_000_000]
                        if re.search(r"bypassSecurityTrustHtml\s*\(", txt) and any(k in txt for k in ("search", "queryParams", "innerHTML")):
                            title = "DOM-Based Cross-Site Scripting (XSS) Risk via Sanitizer Bypass in SPA Bundle"
                            if title not in seen_titles:
                                seen_titles.add(title)
                                vulns.append(
                                    self.make_vuln(
                                        title=title,
                                        severity="medium",
                                        service="http",
                                        port=target.effective_port,
                                        cve_id="CWE-79",
                                        cvss_score=6.1,
                                        description=(
                                            f"First-party application bundle `{js_u}` calls `bypassSecurityTrustHtml(...)` alongside DOM/query "
                                            "state, disabling framework automatic HTML sanitization and exposing DOM XSS vectors when untrusted input reaches templates."
                                        ),
                                        remediation_steps=[
                                            "Eliminate calls to DomSanitizer.bypassSecurityTrustHtml on user- or API-controlled values.",
                                            "Enforce strict Content-Security-Policy (CSP) headers and sanitize rich text via DOMPurify."
                                        ],
                                    )
                                )
                except Exception:
                    pass

            # 2. Audit HTML Forms & JSON POST Submission Endpoints (skipping CAPTCHA-gated endpoints)
            for form in forms[:25]:
                base_url = form.url if form.url.startswith("http") else urljoin(target.url, form.url)
                target_form_url = urljoin(base_url, form.action) if form.action else base_url
                if "captcha" in target_form_url.lower():
                    continue

                for param in form.params:
                    if param.lower() in ["submit", "btn", "__viewstate", "__eventvalidation", "captcha", "captchaid"]:
                        continue

                    if (target_form_url, param) in tested_targets:
                        continue
                    tested_targets.add((target_form_url, param))

                    for payload in test_payloads[:2]:
                        form_data = {p: "test" for p in form.params}
                        form_data[param] = payload

                        try:
                            if form.method.upper() == "POST":
                                resp = await client.post(target_form_url, data=form_data)
                                if resp.status_code in (400, 415) or "/api/" in target_form_url.lower() or "/rest/" in target_form_url.lower():
                                    jresp = await client.post(target_form_url, json=form_data)
                                    if jresp.status_code in (200, 201):
                                        resp = jresp
                            else:
                                resp = await client.get(target_form_url, params=form_data)

                            if resp.status_code in (200, 201) and (payload in resp.text or self._unescaped_html_tag(resp.text, canary)):
                                title = f"Cross-Site Scripting (XSS) in '{param}' ({form.method})"
                                if title not in seen_titles:
                                    seen_titles.add(title)
                                    vulns.append(
                                        self.make_vuln(
                                            title=title,
                                            severity="high",
                                            service="http",
                                            port=target.effective_port,
                                            cve_id="CWE-79",
                                            cvss_score=7.5,
                                            description=(
                                                f"Endpoint `{target_form_url}` ({form.method}) echoed/stored unencoded script/HTML tags via `{param}`."
                                            ),
                                            remediation_steps=[
                                                "Apply HTML entity encoding and server-side DOM sanitization (e.g. sanitize-html / DOMPurify).",
                                                "Set Content-Security-Policy: default-src 'self'."
                                            ],
                                        )
                                    )
                                break
                        except Exception:
                            pass

        return vulns
