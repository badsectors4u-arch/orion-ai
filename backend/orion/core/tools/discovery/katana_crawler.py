"""
Orion Security Platform — Katana Web Crawler & Spider.

Crawls target website to discover internal endpoints, form parameters,
JavaScript bundles, and application paths.
Wraps ProjectDiscovery's `katana` binary with fallback to an asynchronous
pure-Python web crawler seeded with AI priority paths.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx
from orion.core.schemas import FormEntry, SanitizedTarget, VulnerabilityItem
from orion.core.ssrf_guard import (
    allow_private_for_target,
    async_ssrf_event_hooks,
    install_playwright_ssrf_route,
)
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

OPENAPI_SPEC_PATHS = [
    "/api-docs/swagger.json",
    "/api-docs",
    "/swagger.json",
    "/openapi.json",
    "/v2/api-docs",
    "/v3/api-docs",
]


class KatanaCrawler(ToolInterface):
    name = "katana"

    def __init__(self, timeout: float = 60.0) -> None:
        super().__init__(timeout=timeout)
        self.crawled_urls: list[str] = []
        self.forms: list[FormEntry] = []
        self.js_files: list[str] = []

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        urls, forms, js = await self.crawl(target, options)
        self.crawled_urls = urls
        self.forms = forms
        self.js_files = js

        vulns: list[VulnerabilityItem] = []
        # Flag exposed sensitive paths if crawled
        sensitive_patterns = [
            (r"\.env", "Exposed .env Configuration File", "critical"),
            (r"\.git/", "Exposed .git Source Code Repository", "high"),
            (r"phpinfo\.php", "Exposed PHPInfo Diagnostics Page", "medium"),
            (r"/wp-config\.php\.bak", "Exposed WordPress Config Backup", "critical"),
            (r"/admin/?$", "Exposed Administrative Portal", "info"),
        ]

        for u in urls:
            for pattern, title, severity in sensitive_patterns:
                if re.search(pattern, u, re.IGNORECASE):
                    vulns.append(
                        self.make_vuln(
                            title=title,
                            severity=severity,
                            service="http",
                            port=target.effective_port,
                            description=f"Crawler located sensitive resource accessible directly: {u}",
                            remediation_steps=[
                                "Restrict public access to administrative and internal configuration files.",
                                "Update web server rules to deny requests to hidden dot-files (.env, .git)."
                            ],
                        )
                    )
        return vulns

    async def crawl(
        self,
        target: SanitizedTarget,
        options: Optional[dict[str, Any]] = None,
    ) -> tuple[list[str], list[FormEntry], list[str]]:
        """
        Executes crawler and returns (urls, forms, js_files).
        Combines katana CLI output (when installed), SPA HTML/script/chunk crawling,
        headless Chromium XHR/route capture, and OpenAPI schema discovery.
        """
        options = options or {}
        depth = max(1, min(4, int(options.get("depth", 2))))
        max_pages = max(15, min(140, int(options.get("max_pages", 35))))
        enable_browser = bool(options.get("enable_browser", False))
        priority_paths = options.get("priority_paths", [])
        katana_bin = shutil.which("katana")

        crawled_set: set[str] = {target.url}
        forms: list[FormEntry] = []
        js_set: set[str] = set()

        # Always run Python SPA + OpenAPI discovery so scripts, forms, and JSON specs are never missed
        py_task = self._python_crawl(target, depth=depth, priority_paths=priority_paths, max_pages=max_pages)
        api_task = self._discover_openapi_endpoints(target)
        browser_task = self._browser_spa_crawl(target, max_routes=12 if depth >= 3 else 6) if enable_browser else asyncio.sleep(0, result=([], [], []))

        py_res = None
        api_res = None
        br_res = None
        if katana_bin:
            try:
                cmd = [
                    katana_bin,
                    "-u", target.url,
                    "-depth", str(depth),
                    "-rl", "20",
                    "-c", "6",
                    "-timeout", "8",
                    "-silent",
                    "-json",
                    "-jc",
                ]
                katana_task = self.run_subprocess(cmd, timeout=45.0)
                py_res, api_res, br_res, kat_res = await asyncio.gather(
                    py_task, api_task, browser_task, katana_task, return_exceptions=True
                )
                if isinstance(kat_res, tuple) and kat_res[0] == 0 and kat_res[1].strip():
                    k_urls, k_forms, k_js = self._parse_katana_json(kat_res[1], target)
                    crawled_set.update(k_urls)
                    forms.extend(k_forms)
                    js_set.update(k_js)
            except Exception as e:
                logger.warning(f"Katana CLI failed, using python crawler results: {e}")
                py_res, api_res, br_res = await asyncio.gather(py_task, api_task, browser_task, return_exceptions=True)
        else:
            py_res, api_res, br_res = await asyncio.gather(py_task, api_task, browser_task, return_exceptions=True)

        if isinstance(py_res, tuple) and len(py_res) == 3:
            crawled_set.update(py_res[0])
            forms.extend(py_res[1])
            js_set.update(py_res[2])
        if isinstance(api_res, tuple) and len(api_res) == 2:
            crawled_set.update(api_res[0])
            forms.extend(api_res[1])
        if isinstance(br_res, tuple) and len(br_res) == 3:
            crawled_set.update(br_res[0])
            forms.extend(br_res[1])
            js_set.update(br_res[2])

        return sorted(crawled_set), forms, sorted(js_set)

    async def _browser_spa_crawl(
        self,
        target: SanitizedTarget,
        max_routes: int = 8,
    ) -> tuple[list[str], list[FormEntry], list[str]]:
        """Uses headless Chromium to render SPAs, intercept XHR/Fetch API calls, and discover client routes."""
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return [], [], []

        found_urls: set[str] = set()
        found_js: set[str] = set()
        found_forms: list[FormEntry] = []
        base = target.url.rstrip("/")

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-setuid-sandbox"])
                context = await browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 800})
                page = await context.new_page()
                await install_playwright_ssrf_route(page, allow_private=allow_private_for_target(target))

                def _on_req(req):
                    try:
                        u = req.url
                        pu = urlparse(u)
                        if pu.hostname != target.hostname:
                            return
                        if self._is_js_asset(u):
                            found_js.add(u)
                        elif req.resource_type in ("xhr", "fetch", "document"):
                            found_urls.add(u)
                    except Exception:
                        pass

                page.on("request", _on_req)

                spa_routes = [
                    target.url,
                    f"{base}/#/search?q=test",
                    f"{base}/#/login",
                    f"{base}/#/register",
                    f"{base}/#/contact",
                    f"{base}/#/about",
                    f"{base}/#/score-board",
                    f"{base}/#/basket",
                    f"{base}/#/profile",
                    f"{base}/login",
                    f"{base}/search?q=test",
                    f"{base}/api-docs",
                ][:max_routes]

                for r_url in spa_routes:
                    try:
                        await page.goto(r_url, wait_until="domcontentloaded", timeout=6500)
                        await page.wait_for_timeout(850)

                        # Harvest rendered DOM links, scripts & input forms
                        dom_info = await page.evaluate(
                            """() => {
                                const links = Array.from(document.querySelectorAll('a[href], [routerlink], [ng-reflect-router-link]'))
                                    .map(el => el.getAttribute('href') || el.getAttribute('routerlink') || el.getAttribute('ng-reflect-router-link') || '')
                                    .filter(Boolean);
                                const scripts = Array.from(document.querySelectorAll('script[src]')).map(s => s.src).filter(Boolean);
                                const inputs = Array.from(document.querySelectorAll('form')).map(f => ({
                                    action: f.getAttribute('action') || '',
                                    method: (f.getAttribute('method') || 'GET').toUpperCase(),
                                    params: Array.from(f.querySelectorAll('input[name], select[name], textarea[name]')).map(i => i.name).filter(Boolean),
                                }));
                                return { links: links.slice(0, 60), scripts: scripts.slice(0, 40), inputs: inputs.slice(0, 12) };
                            }"""
                        )
                        for lnk in dom_info.get("links", []):
                            resolved = urljoin(base + "/", lnk.lstrip("/")) if not lnk.startswith(("#", "http")) else (f"{base}/{lnk}" if lnk.startswith("#") else lnk)
                            if urlparse(resolved).hostname == target.hostname:
                                found_urls.add(resolved)
                        for sc in dom_info.get("scripts", []):
                            if urlparse(sc).hostname == target.hostname and self._is_js_asset(sc):
                                found_js.add(sc)
                        for fm in dom_info.get("inputs", []):
                            if fm.get("params"):
                                found_forms.append(
                                    FormEntry(
                                        url=r_url,
                                        method=fm.get("method") or "GET",
                                        action=urljoin(base + "/", fm["action"]) if fm.get("action") else None,
                                        params=fm["params"],
                                    )
                                )
                    except Exception:
                        continue

                await context.close()
                await browser.close()
        except Exception as exc:
            logger.debug(f"Playwright SPA crawl skipped/partial on {target.hostname}: {exc}")

        return sorted(found_urls), found_forms, sorted(found_js)

    @staticmethod
    def _is_js_asset(url: str) -> bool:
        path = (urlparse(url).path or "").lower()
        return path.endswith((".js", ".mjs"))

    def _parse_katana_json(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> tuple[list[str], list[FormEntry], list[str]]:
        crawled_urls: set[str] = set()
        forms: list[FormEntry] = []
        js_files: set[str] = set()

        for line in raw_output.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
                endpoint = data.get("request", {}).get("endpoint") or data.get("url")
                if endpoint and urlparse(endpoint).hostname == target.hostname:
                    crawled_urls.add(endpoint)
                    if self._is_js_asset(endpoint):
                        js_files.add(endpoint)
            except Exception:
                continue

        return sorted(list(crawled_urls)), forms, sorted(list(js_files))

    async def _discover_openapi_endpoints(
        self,
        target: SanitizedTarget,
    ) -> tuple[list[str], list[FormEntry]]:
        """Detects Swagger/OpenAPI JSON definitions on target and converts routes to testable URLs/forms."""
        discovered_urls: set[str] = set()
        forms: list[FormEntry] = []
        base = target.url.rstrip("/")

        async with httpx.AsyncClient(
            verify=False,
            timeout=5.0,
            follow_redirects=True,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            for spec_path in OPENAPI_SPEC_PATHS:
                spec_url = f"{base}{spec_path}"
                try:
                    resp = await client.get(spec_url)
                    if resp.status_code != 200:
                        continue
                    ctype = resp.headers.get("Content-Type", "").lower()
                    if "json" not in ctype and not resp.text.lstrip().startswith("{"):
                        continue
                    data = resp.json()
                    paths = data.get("paths")
                    if not isinstance(paths, dict) or not paths:
                        continue

                    discovered_urls.add(spec_url)
                    base_path = data.get("basePath", "")
                    if not isinstance(base_path, str):
                        base_path = ""
                    base_path = base_path.rstrip("/")

                    for raw_path, methods in list(paths.items())[:80]:
                        if not isinstance(methods, dict):
                            continue
                        norm_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
                        full_path = f"{base_path}{norm_path}" if base_path and not norm_path.startswith(base_path) else norm_path
                        concrete_path = re.sub(r"\{[^}]+\}", "1", full_path)
                        full_url = f"{base}{concrete_path}"
                        discovered_urls.add(full_url)

                        for method_name, op in methods.items():
                            m_upper = method_name.upper()
                            if m_upper not in ("GET", "POST", "PUT", "PATCH"):
                                continue
                            params_list: list[str] = []
                            query_pairs: list[str] = []
                            if isinstance(op, dict):
                                for param in op.get("parameters", []) or []:
                                    if not isinstance(param, dict):
                                        continue
                                    pname = param.get("name")
                                    pin = param.get("in", "query")
                                    if not pname:
                                        continue
                                    if pin == "query":
                                        query_pairs.append(f"{pname}=test")
                                    elif pin in ("formData", "body"):
                                        schema = param.get("schema") or {}
                                        props = schema.get("properties") if isinstance(schema, dict) else None
                                        if isinstance(props, dict) and props:
                                            params_list.extend(list(props.keys())[:8])
                                        else:
                                            params_list.append(str(pname))
                                req_body = op.get("requestBody")
                                if isinstance(req_body, dict):
                                    content = req_body.get("content") or {}
                                    for cobj in content.values():
                                        if isinstance(cobj, dict) and isinstance(cobj.get("schema"), dict):
                                            props = cobj["schema"].get("properties") or {}
                                            if isinstance(props, dict):
                                                params_list.extend(list(props.keys())[:8])

                            if m_upper == "GET" and query_pairs:
                                discovered_urls.add(f"{full_url}?{'&'.join(query_pairs)}")
                            if m_upper in ("POST", "PUT") and params_list:
                                forms.append(
                                    FormEntry(
                                        url=full_url,
                                        method=m_upper,
                                        action=full_url,
                                        params=list(dict.fromkeys(params_list)),
                                    )
                                )
                    break  # Found a valid OpenAPI spec on this host
                except Exception:
                    continue

        return sorted(discovered_urls), forms

    async def _python_crawl(
        self,
        target: SanitizedTarget,
        depth: int = 2,
        priority_paths: list[str] | None = None,
        max_pages: int = 35,
    ) -> tuple[list[str], list[FormEntry], list[str]]:
        """Asynchronous pure-Python web crawler with AI priority seeding and SPA script capture."""
        visited: set[str] = set()
        to_visit: list[tuple[str, int]] = [(target.url, 0)]
        discovered_urls: set[str] = {target.url}
        discovered_forms: list[FormEntry] = []
        discovered_js: set[str] = set()
        base_domain = target.hostname

        # Seed priority crawl paths recommended by AI Decision Point #1
        for path in (priority_paths or []):
            seed_url = urljoin(target.url, path)
            if urlparse(seed_url).hostname == base_domain and seed_url not in discovered_urls:
                discovered_urls.add(seed_url)
                to_visit.append((seed_url, 1))

        async with httpx.AsyncClient(
            verify=False,
            timeout=8.0,
            follow_redirects=True,
            event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
        ) as client:
            while to_visit and len(visited) < max_pages:
                current_url, cur_depth = to_visit.pop(0)
                if current_url in visited:
                    continue
                visited.add(current_url)

                try:
                    resp = await client.get(current_url)
                    if current_url == target.url and resp.status_code in (429, 502, 503, 504):
                        for _ in range(3):
                            await asyncio.sleep(3.0)
                            resp = await client.get(current_url)
                            if resp.status_code == 200:
                                break
                    ctype = resp.headers.get("Content-Type", "").lower()
                    if resp.status_code != 200 or ("text/html" not in ctype and "javascript" not in ctype):
                        continue

                    html = resp.text

                    # Extract links
                    links = re.findall(r'href=["\'](.*?)["\']', html)
                    for link in links:
                        full_url = urljoin(current_url, link)
                        parsed = urlparse(full_url)
                        if parsed.hostname == base_domain and full_url not in discovered_urls:
                            discovered_urls.add(full_url)
                            if self._is_js_asset(full_url):
                                discovered_js.add(full_url)
                            elif cur_depth + 1 <= depth:
                                to_visit.append((full_url, cur_depth + 1))

                    # Extract script bundles (classic + ES module + webpack lazy chunk hints)
                    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)
                    scripts += re.findall(r'src=["\']([^"\']+\.(?:js|mjs)(?:\?[^"\']*)?)["\']', html, re.I)
                    for script in scripts:
                        full_js = urljoin(current_url, script)
                        if urlparse(full_js).hostname == base_domain and self._is_js_asset(full_js):
                            discovered_js.add(full_js)

                    # Inline chunk filenames referenced directly in SPA index.html
                    for chunk in re.findall(r'["\']([a-zA-Z0-9_.-]+\.(?:chunk|bundle|runtime|main|polyfills)\.[a-zA-Z0-9_.-]*js)["\']', html):
                        full_js = urljoin(current_url, chunk)
                        if urlparse(full_js).hostname == base_domain:
                            discovered_js.add(full_js)

                    # Extract forms (including action, method, and input parameters)
                    for fm in re.finditer(r'<form\b([^>]*)>(.*?)</form>', html, re.DOTALL | re.I):
                        attrs = fm.group(1)
                        inner = fm.group(2)
                        action_m = re.search(r'action=["\'](.*?)["\']', attrs, re.I)
                        method_m = re.search(r'method=["\'](.*?)["\']', attrs, re.I)
                        action = action_m.group(1).strip() if action_m else None
                        method = method_m.group(1).strip().upper() if method_m else "GET"
                        inputs = re.findall(r'name=["\'](.*?)["\']', inner)

                        if action:
                            resolved_action = urljoin(current_url, action)
                            parsed_act = urlparse(resolved_action)
                            if parsed_act.hostname == base_domain:
                                discovered_urls.add(resolved_action)

                        discovered_forms.append(
                            FormEntry(
                                url=current_url,
                                method=method,
                                action=action,
                                params=inputs,
                            )
                        )
                except Exception as e:
                    logger.debug(f"Crawler error on {current_url}: {e}")

        return sorted(list(discovered_urls)), discovered_forms, sorted(list(discovered_js))

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []
