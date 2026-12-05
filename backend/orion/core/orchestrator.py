"""
Orion Security Platform — Master Scan Orchestrator (Multi-Phase AI Pipeline).

PURPOSE: Coordinates the 5-phase intelligent security scanning pipeline:
  Phase 1: Reconnaissance (httpx + WhatWeb + subfinder) [Parallel]
  🧠 AI Decision Point #1: Tech & Subdomain Intelligence Analysis
  Phase 2: Discovery & Crawling (katana + gau + LinkFinder + SecretFinder + Arjun)
  🧠 AI Decision Point #2: Attack Surface Planning & Prioritization
  Phase 3: Core Scanning (Headers + SSL + Nmap)
  Phase 4: Vulnerability Hunting (nuclei + dalfox + SQLMap + ffuf + Corsy + jwt_tool + IDOR)
  🧠 AI Decision Point #3: Smart Deduplication, Attack Chains, & Risk Scoring
  Phase 5: Attack Graph & Final Reporting

This is the MAIN ENTRY POINT called by Member 2 inside Celery worker tasks.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any, Optional

from orion.ai.attack_graph_generator import AttackGraphGenerator
from orion.ai.attack_planner import AttackPlanner
from orion.ai.data_masker import DataMasker
from orion.ai.deep_hunter import AIDeepHunter
from orion.ai.finding_verifier import FindingVerifier
from orion.ai.ghost_analyst import GhostAnalyst
from orion.ai.recon_analyzer import ReconAnalyzer
from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.core.input_sanitizer import sanitize_target
from orion.core.ssrf_guard import async_ssrf_event_hooks
from orion.core.target_auth import perform_target_login
from orion.core.schemas import (
    AttackChain,
    AttackPlan,
    DiscoveryResult,
    ProgressMessage,
    ReconResult,
    SanitizedTarget,
    ScanResult,
    ToolResult,
    VulnerabilityItem,
)
from orion.core.tools.discovery.arjun_scanner import ArjunScanner
from orion.core.tools.discovery.gau_fetcher import GauFetcher
from orion.core.tools.discovery.katana_crawler import KatanaCrawler
from orion.core.tools.discovery.linkfinder_scanner import LinkFinderScanner
from orion.core.tools.discovery.secretfinder_scanner import SecretFinderScanner
from orion.core.tools.nmap_scanner import NmapScanner
from orion.core.tools.recon.httpx_scanner import HttpxScanner
from orion.core.tools.recon.subfinder_scanner import SubfinderScanner
from orion.core.tools.recon.whatweb_scanner import WhatWebScanner
from orion.core.tools.sqlmap_scanner import SqlmapScanner
from orion.core.tools.vuln_scanners.corsy_scanner import CorsyScanner
from orion.core.tools.vuln_scanners.dalfox_scanner import DalfoxScanner
from orion.core.tools.vuln_scanners.ffuf_scanner import FfufScanner
from orion.core.tools.vuln_scanners.idor_checker import IdorChecker
from orion.core.tools.vuln_scanners.jwt_scanner import JwtScanner
from orion.core.tools.vuln_scanners.nuclei_scanner import NucleiScanner
from orion.core.tools.web_scanners import HeadersAnalyzer, SSLChecker, XSSScanner

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    def __init__(self, ai_config: dict[str, Any] | None = None):
        # 1. Initialize Universal AI Brain
        if ai_config:
            self.ai_adapter = UniversalAIAdapter(ai_config)
        else:
            default_p = os.getenv("AI_PROVIDER") or ("custom" if os.getenv("AI_API_KEY") else "cloud")
            self.ai_adapter = UniversalAIAdapter({"provider": default_p})

        # 2. AI Decision Modules
        self.recon_analyzer = ReconAnalyzer(self.ai_adapter)
        self.attack_planner = AttackPlanner(self.ai_adapter)
        self.graph_gen = AttackGraphGenerator(self.ai_adapter)
        self.analyst = GhostAnalyst(self.ai_adapter)
        self.deep_hunter = AIDeepHunter(self.ai_adapter)
        self.verifier = FindingVerifier(self.ai_adapter)

    async def _publish_progress(
        self,
        redis_client: Any,
        scan_id: str,
        percentage: int,
        tool: str | None,
        message: str,
        phase: Optional[str] = None,
        phase_number: Optional[int] = None,
    ) -> None:
        """Publishes real-time progress to Redis Pub/Sub and updates Scan in database."""
        # Update database scan record for live polling and WebSocket broadcast
        if scan_id:
            try:
                from orion.db import SessionLocal
                from orion.models import Scan, utcnow
                with SessionLocal() as db:
                    s = db.get(Scan, scan_id)
                    if s and s.status in ("queued", "running"):
                        s.progress = percentage
                        s.current_step = message[:160]
                        s.heartbeat_at = utcnow()
                        db.commit()
            except Exception as ex:
                logger.debug(f"DB progress update error: {ex}")

        if not redis_client or not scan_id:
            return

        msg = ProgressMessage(
            scan_id=scan_id,
            percentage=percentage,
            current_tool=tool,
            message=message,
            phase=phase,
            phase_number=phase_number,
        )
        try:
            await redis_client.publish(f"scan:{scan_id}", msg.model_dump_json())
        except Exception as e:
            logger.warning(f"Failed to publish progress to Redis: {e}")

    async def _run_tool_safe(
        self,
        tool: Any,
        target: SanitizedTarget,
        options: Optional[dict[str, Any]] = None,
    ) -> list[VulnerabilityItem]:
        """Runs a tool safely; catches exceptions to maintain pipeline resilience."""
        try:
            result: ToolResult = await tool.run(target, options or {})
            if not result.success:
                logger.warning(f"Tool {tool.name} failed: {result.error}")
                return []
            return result.vulnerabilities
        except Exception as e:
            logger.error(f"Tool {tool.name} crashed: {e}")
            return []

    async def run_full_scan(
        self,
        target_url: str,
        scan_type: str = "full",
        scan_id: str | None = None,
        redis_client: Any = None,
        allow_private: bool = False,
        plan: str = "advanced",
        ai_hunter_duration: int = 300,
        scan_mode: str = "standard",
        duration_minutes: int = 7,
        enable_browser: bool = True,
        target_auth: Optional[dict[str, str]] = None,
    ) -> ScanResult:
        """
        Master Pipeline Runner. Coordinates Phases 1 through 5.
        """
        start_time = time.monotonic()
        all_vulns: list[VulnerabilityItem] = []
        tools_used: list[str] = []

        recon_result = ReconResult()
        discovery_result = DiscoveryResult()
        attack_chains: list[AttackChain] = []

        # ──────────────────────────────────────────────────────────
        # Phase 0: Validation & Sanitization (0% - 5%)
        # ──────────────────────────────────────────────────────────
        await self._publish_progress(redis_client, scan_id, 3, None, "Validating target and DNS resolution...")
        try:
            target = await sanitize_target(target_url, allow_private=allow_private)
        except ValueError as e:
            logger.error(f"Target validation failed: {e}")
            raise e

        # Mask sensitive data (including any supplied target credentials)
        masker = DataMasker.create_fresh()
        masker.add_known(target.hostname, "HOST")
        masker.add_known(target.url, "URL")

        supplied_auth_jwt: Optional[str] = None
        if isinstance(target_auth, dict) and target_auth.get("username") and target_auth.get("password"):
            await self._publish_progress(
                redis_client, scan_id, 4, "auth_session",
                "Establishing deterministic authenticated session on target...",
                phase="reconnaissance", phase_number=1,
            )
            auth_sess = await perform_target_login(
                target,
                username=str(target_auth.get("username", "")),
                password=str(target_auth.get("password", "")),
                login_path=str(target_auth.get("login_path", "")),
                masker=masker,
            )
            if auth_sess.authenticated and auth_sess.token:
                supplied_auth_jwt = auth_sess.token
                tools_used.append("target_auth")

        # ──────────────────────────────────────────────────────────
        # Phase 1: Reconnaissance (5% - 17%) [Quick skips this]
        # ──────────────────────────────────────────────────────────
        seed_recon_paths: list[str] = []
        if scan_type in ["standard", "full"]:
            await self._publish_progress(
                redis_client, scan_id, 6, "recon",
                "Phase 1 (1/3): Fingerprinting web server, CMS stack, and subdomain inventory...",
                phase="reconnaissance", phase_number=1
            )

            httpx_scanner = HttpxScanner()
            whatweb_scanner = WhatWebScanner()
            subfinder_scanner = SubfinderScanner()

            # Execute core reconnaissance tools in parallel
            t_httpx = httpx_scanner.fingerprint(target)
            t_whatweb = whatweb_scanner.detect_cms(target)
            t_subfinder = subfinder_scanner.enumerate_subdomains(target)

            res_httpx, res_whatweb, res_subfinder = await asyncio.gather(
                t_httpx, t_whatweb, t_subfinder, return_exceptions=True
            )

            if isinstance(res_httpx, tuple):
                recon_result.tech_fingerprint = res_httpx[0]
                all_vulns.extend(res_httpx[1])
                tools_used.append("httpx")

            if isinstance(res_whatweb, tuple):
                recon_result.cms_info = res_whatweb[0]
                all_vulns.extend(res_whatweb[1])
                tools_used.append("whatweb")

            if isinstance(res_subfinder, tuple):
                recon_result.subdomains = res_subfinder[0]
                recon_result.live_subdomains = [s.subdomain for s in res_subfinder[0] if s.is_alive]
                all_vulns.extend(res_subfinder[1])
                tools_used.append("subfinder")

            await self._publish_progress(
                redis_client, scan_id, 11, "recon",
                "Phase 1 (2/3): Probing robots.txt, sitemaps, security.txt, HTTP OPTIONS & live subdomains...",
                phase="reconnaissance", phase_number=1
            )
            seed_recon_paths = await self._phase1_footprint_enrichment(target, recon_result, scan_mode=scan_mode)

            # 🧠 AI Decision Point #1 (15% - 17%)
            await self._publish_progress(
                redis_client, scan_id, 15, "ai_recon",
                "Phase 1 (3/3): AI Decision Point #1 evaluating surface topology and crawl priorities...",
                phase="reconnaissance", phase_number=1
            )
            ai_recon_decisions = await self.recon_analyzer.analyze(recon_result, target.url)
            if isinstance(ai_recon_decisions, dict):
                merged_prio = list(dict.fromkeys((ai_recon_decisions.get("priority_paths") or []) + seed_recon_paths))
                ai_recon_decisions["priority_paths"] = merged_prio[:40]

        # ──────────────────────────────────────────────────────────
        # Phase 2: Discovery & Crawling (17% - 42%) [Full only]
        # ──────────────────────────────────────────────────────────
        aggression = min(1.0, max(0.0, (int(duration_minutes or 7) - 7) / 23.0)) if scan_mode == "advanced" else 0.0
        if scan_type == "full":
            await self._publish_progress(
                redis_client, scan_id, 18, "crawler",
                "Phase 2 (1/4): Deep spidering DOM routes, OpenAPI specs, Chromium XHR & GAU archives...",
                phase="discovery", phase_number=2
            )

            crawler = KatanaCrawler()
            gau = GauFetcher()

            crawl_depth = 4 if (scan_mode == "advanced" and aggression >= 0.4) else (3 if scan_mode == "advanced" else 2)
            crawl_pages = (65 + int(aggression * 55)) if scan_mode == "advanced" else 35
            crawl_options = {
                "depth": crawl_depth,
                "max_pages": crawl_pages,
                "enable_browser": bool(enable_browser),
                "priority_paths": (ai_recon_decisions.get("priority_paths", []) if "ai_recon_decisions" in locals() else []) or seed_recon_paths,
                "subdomains": recon_result.live_subdomains,
            }
            gau_limit = (250 + int(aggression * 150)) if scan_mode == "advanced" else 150

            c_res, g_res = await asyncio.gather(
                crawler.crawl(target, crawl_options),
                gau.fetch_urls(target, {"limit": gau_limit}),
                return_exceptions=True
            )

            if isinstance(c_res, tuple):
                discovery_result.crawled_urls, discovery_result.forms, discovery_result.js_files = c_res
                tools_used.append("katana")

            if isinstance(g_res, list):
                discovery_result.archived_urls = g_res
                tools_used.append("gau")

            await self._publish_progress(
                redis_client, scan_id, 26, "linkfinder",
                "Phase 2 (2/4): Harvesting JavaScript bundles, lazy chunks & client-side API definitions...",
                phase="discovery", phase_number=2
            )

            # Fallback JS bundle harvest from root HTML if crawler encountered transient cold start
            if not discovery_result.js_files:
                try:
                    import re as _re
                    from urllib.parse import urljoin as _ujoin, urlparse as _uparse
                    import httpx as _httpx
                    async with _httpx.AsyncClient(
                        verify=False,
                        timeout=10.0,
                        follow_redirects=True,
                        event_hooks=async_ssrf_event_hooks(allow_private=allow_private),
                    ) as _cli:
                        for _attempt in range(3):
                            _hr = await _cli.get(target.url)
                            if _hr.status_code == 200:
                                _found_js = set()
                                for _src in _re.findall(r'<script[^>]+src=["\']([^"\']+\.m?js[^"\']*)["\']', _hr.text, _re.I):
                                    _furl = _ujoin(target.url, _src)
                                    if _uparse(_furl).hostname == target.hostname:
                                        _found_js.add(_furl)
                                discovery_result.js_files = sorted(_found_js)
                                break
                            if _hr.status_code in (429, 502, 503, 504):
                                await asyncio.sleep(3.0)
                            else:
                                break
                except Exception:
                    pass

            # Parallel JS Disassembly, Secret Scanning & Hidden Parameter Discovery
            await self._publish_progress(
                redis_client, scan_id, 32, "js_analysis",
                "Phase 2 (3/4): Disassembling JS bundles with LinkFinder, SecretFinder & Arjun parameter fuzzer...",
                phase="discovery", phase_number=2
            )

            linkfinder = LinkFinderScanner()
            secretfinder = SecretFinderScanner()
            arjun = ArjunScanner()

            arjun_limit = (20 + int(aggression * 15)) if scan_mode == "advanced" else 12
            js_bundle_limit = (25 + int(aggression * 20)) if scan_mode == "advanced" else 15
            all_discovered_urls = list(dict.fromkeys(discovery_result.crawled_urls + discovery_result.archived_urls + [f"{target.url.rstrip('/')}{p if p.startswith('/') else '/' + p}" for p in seed_recon_paths[:15]]))

            lf_task = linkfinder.extract_endpoints(discovery_result.js_files, target_host=target.hostname, max_bundles=js_bundle_limit)
            sf_task = secretfinder.find_secrets(discovery_result.js_files, target)
            arjun_task = arjun.discover_params(all_discovered_urls, target, max_urls=arjun_limit, scan_mode=scan_mode)

            lf_res, sf_res, arj_res = await asyncio.gather(
                lf_task, sf_task, arjun_task, return_exceptions=True
            )

            if isinstance(lf_res, list):
                discovery_result.js_endpoints = lf_res
                tools_used.append("linkfinder")

            if isinstance(sf_res, tuple):
                discovery_result.leaked_secrets = sf_res[0]
                all_vulns.extend(sf_res[1])
                tools_used.append("secretfinder")

            if isinstance(arj_res, dict):
                discovery_result.hidden_params = arj_res
                tools_used.append("arjun")

            await self._publish_progress(
                redis_client, scan_id, 38, "discovery",
                f"Phase 2 (4/4): Surface mapping complete ({len(discovery_result.crawled_urls)} URLs, {len(discovery_result.js_endpoints)} JS endpoints, {len(discovery_result.hidden_params)} parameterized targets).",
                phase="discovery", phase_number=2
            )

        # 🧠 AI Decision Point #2 (40% - 42%)
        attack_plan = AttackPlan()
        if scan_type in ["standard", "full"]:
            await self._publish_progress(
                redis_client, scan_id, 41, "ai_planner",
                "AI Decision Point #2: Prioritizing attack surface & synthesizing exploit paths...",
                phase="discovery", phase_number=2
            )
            attack_plan = await self.attack_planner.build_plan(
                recon_result, discovery_result, target.url, immediate_vulns=[]
            )

        # ──────────────────────────────────────────────────────────
        # Phase 3: Core Scanners (42% - 55%) [Headers, SSL, Nmap]
        # ──────────────────────────────────────────────────────────
        await self._publish_progress(
            redis_client, scan_id, 43, "headers",
            "Phase 3: Auditing HTTP headers, SSL/TLS certificates, and service ports...",
            phase="core_scanning", phase_number=3
        )

        headers_tool = HeadersAnalyzer()
        ssl_tool = SSLChecker()
        nmap_tool = NmapScanner()

        # Execute Core Scanners
        h_vulns = await self._run_tool_safe(headers_tool, target)
        tools_used.append("headers")
        all_vulns.extend(h_vulns)

        await self._publish_progress(redis_client, scan_id, 47, "ssl", "Auditing TLS cryptographic configuration...")
        ssl_vulns = await self._run_tool_safe(ssl_tool, target)
        tools_used.append("ssl")
        all_vulns.extend(ssl_vulns)

        await self._publish_progress(redis_client, scan_id, 51, "nmap", "Executing Nmap service port scan...")
        nmap_vulns = await self._run_tool_safe(nmap_tool, target)
        tools_used.append("nmap")
        all_vulns.extend(nmap_vulns)

        # ──────────────────────────────────────────────────────────
        # Phase 4: Specialized Vulnerability Hunting (55% - 88%)
        # ──────────────────────────────────────────────────────────
        if scan_type in ["standard", "full"]:
            await self._publish_progress(
                redis_client, scan_id, 56, "nuclei",
                "Phase 4: Launching specialized vulnerability hunting engines...",
                phase="vulnerability_hunting", phase_number=4
            )

            # Layer A: High-speed Go engines
            nuclei = NucleiScanner()
            dalfox = DalfoxScanner()
            ffuf = FfufScanner()
            corsy = CorsyScanner()

            # Resolve JS endpoints safely (ignore protocol-relative '//' third-party URLs)
            from urllib.parse import urljoin, urlparse
            base_root = target.url.rstrip("/") + "/"
            resolved_js_urls: list[str] = []
            for ep in discovery_result.js_endpoints:
                ep_s = ep.strip()
                if not ep_s or ep_s.startswith("//"):
                    continue
                if ep_s.startswith(("http://", "https://")) and urlparse(ep_s).hostname != target.hostname:
                    continue
                full = ep_s if ep_s.startswith(("http://", "https://")) else urljoin(base_root, ep_s.lstrip("/"))
                if urlparse(full).hostname == target.hostname:
                    resolved_js_urls.append(full)
            resolved_js_urls = list(dict.fromkeys(resolved_js_urls))
            synthesized_search_urls = [
                f"{u}?q=test"
                for u in resolved_js_urls
                if "?" not in u and any(k in urlparse(u).path.lower() for k in ("search", "find", "filter", "query"))
            ]

            nuclei = NucleiScanner()
            dalfox = DalfoxScanner()
            ffuf = FfufScanner()
            corsy = CorsyScanner()

            # Stage 4A: Fast lightweight exposure & CORS checks (do not flood target dyno)
            await self._publish_progress(redis_client, scan_id, 58, "ffuf", "Checking exposed endpoints, config files, and CORS policies...")
            cors_targets = list(dict.fromkeys(list(attack_plan.corsy_targets) + [u for u in resolved_js_urls if any(k in u.lower() for k in ("/api/", "/rest/"))][:8]))
            res_fast = await asyncio.gather(
                ffuf.run(target, {"urls": attack_plan.ffuf_targets, "scan_mode": scan_mode}),
                corsy.run(target, {"urls": cors_targets}),
                return_exceptions=True,
            )
            for tool_inst, res in zip([ffuf, corsy], res_fast):
                if isinstance(res, ToolResult) and res.success:
                    all_vulns.extend(res.vulnerabilities)
                    tools_used.append(tool_inst.name)

            # Stage 4B: SQLi & Auth Bypass FIRST (before heavy template scanners) so JWT & SQLi never starve on 503
            obtained_auth_jwt = supplied_auth_jwt or attack_plan.jwt_token
            if scan_type == "full":
                await self._publish_progress(redis_client, scan_id, 66, "sqlmap", "Testing endpoints, REST APIs, and JSON auth for SQL Injection...")
                sqlmap = SqlmapScanner()
                candidate_sqli_urls = list(dict.fromkeys(
                    synthesized_search_urls +
                    [u for u in resolved_js_urls if any(k in u.lower() for k in ("login", "signin", "auth", "search", "?"))] +
                    attack_plan.sqlmap_targets +
                    [u for u in discovery_result.crawled_urls if "?" in u or "/login" in u.lower() or "/search" in u.lower()] +
                    [target.url]
                ))
                sqli_vulns = await self._run_tool_safe(
                    sqlmap, target, {"urls": candidate_sqli_urls, "forms": discovery_result.forms, "scan_mode": scan_mode}
                )
                tools_used.append("sqlmap")
                all_vulns.extend(sqli_vulns)
                if getattr(sqlmap, "discovered_jwt", None) and not obtained_auth_jwt:
                    obtained_auth_jwt = sqlmap.discovered_jwt

                # JWT Scanner (including live alg:none probe on protected endpoints)
                if attack_plan.jwt_enabled or obtained_auth_jwt:
                    await self._publish_progress(redis_client, scan_id, 72, "jwt_tool", "Auditing JSON Web Tokens cryptographic security...")
                    jwt_tool = JwtScanner()
                    jwt_probe_urls = [
                        u for u in resolved_js_urls
                        if any(k in u.lower() for k in ("whoami", "basket", "users", "order-history", "wallet"))
                    ][:4]
                    jwt_vulns = await self._run_tool_safe(
                        jwt_tool,
                        target,
                        {"token": obtained_auth_jwt, "headers": recon_result.tech_fingerprint.headers, "probe_urls": jwt_probe_urls},
                    )
                    tools_used.append("jwt_tool")
                    all_vulns.extend(jwt_vulns)

                # IDOR Checker (runs with obtained JWT too!)
                derived_idor_urls = list(dict.fromkeys(
                    self.attack_planner._heuristic_idor_targets(resolved_js_urls + discovery_result.crawled_urls)
                    + list(attack_plan.idor_targets)
                ))
                if derived_idor_urls:
                    await self._publish_progress(redis_client, scan_id, 76, "idor", "Checking for Broken Object Level Authorization (IDOR)...")
                    idor = IdorChecker()
                    idor_vulns = await self._run_tool_safe(
                        idor, target, {"urls": derived_idor_urls, "auth_token": obtained_auth_jwt, "scan_mode": scan_mode}
                    )
                    tools_used.append("idor")
                    all_vulns.extend(idor_vulns)

            # Stage 4C: Reflected & SPA DOM XSS
            await self._publish_progress(redis_client, scan_id, 80, "dalfox", "Auditing XSS vectors and SPA DOM sanitizer usage...")
            candidate_xss_urls = list(dict.fromkeys(
                synthesized_search_urls +
                [u for u in resolved_js_urls if "?" in u] +
                attack_plan.xss_targets +
                [u for u in discovery_result.crawled_urls if "?" in u] +
                [target.url]
            ))
            dalfox_res = await dalfox.run(
                target,
                {
                    "urls": candidate_xss_urls,
                    "forms": discovery_result.forms,
                    "js_files": discovery_result.js_files,
                    "scan_mode": scan_mode,
                    "enable_browser": enable_browser,
                    "max_browser_routes": (14 + int(min(1.0, max(0.0, (int(duration_minutes or 7) - 7) / 23.0)) * 14)) if scan_mode == "advanced" else 6,
                },
            )
            if isinstance(dalfox_res, ToolResult) and dalfox_res.success:
                all_vulns.extend(dalfox_res.vulnerabilities)
                tools_used.append("dalfox")

            # Stage 4D: Rate-limited Nuclei CVE & Misconfiguration Templates
            await self._publish_progress(redis_client, scan_id, 83, "nuclei", "Running rate-controlled Nuclei templates and exposure checks...")
            nuclei_res = await nuclei.run(target, {"tags": attack_plan.nuclei_tags, "urls": attack_plan.nuclei_targets})
            if isinstance(nuclei_res, ToolResult) and nuclei_res.success:
                all_vulns.extend(nuclei_res.vulnerabilities)
                tools_used.append("nuclei")

            # ──────────────────────────────────────────────────────────
            # Phase 4.5: Autonomous AI Deep Hunter
            # ──────────────────────────────────────────────────────────
            is_advanced_plan = plan.lower() in ["starter", "pro", "enterprise", "advanced", "unlimited", "free"]
            if is_advanced_plan and scan_type in ["standard", "full"] and (ai_hunter_duration is None or ai_hunter_duration > 0):
                if scan_mode == "advanced":
                    max_ai_cap = 1400
                    default_ai = max(300, int((duration_minutes or 7) * 60 * 0.72))
                    duration_sec = float(min(ai_hunter_duration or default_ai, max_ai_cap))
                else:
                    duration_sec = float(min(ai_hunter_duration or 150, 150))
                duration_min = max(1, int(round(duration_sec / 60)))
                await self._publish_progress(
                    redis_client, scan_id, 86, "ai_deep_hunter",
                    f"Phase 4.5: Launching Autonomous AI Deep Hunter ({duration_min}m budget, {scan_mode.capitalize()} Mode)...",
                    phase="vulnerability_hunting", phase_number=4
                )
                await asyncio.sleep(1.0)
                h_start = time.monotonic()
                hunter_vulns = await self.deep_hunter.hunt(
                    target=target,
                    recon=recon_result,
                    discovery=discovery_result,
                    existing_vulns=all_vulns,
                    max_duration_seconds=duration_sec,
                    scan_mode=scan_mode,
                    auth_token=obtained_auth_jwt,
                )
                h_elapsed = time.monotonic() - h_start
                if hunter_vulns:
                    all_vulns.extend(hunter_vulns)
                    tools_used.append("ai_deep_hunter")

                # Send completion notification
                await self._publish_progress(
                    redis_client, scan_id, 89, "ai_deep_hunter",
                    f"Notification: AI Deep Hunter completed in {h_elapsed:.1f}s. Confirmed {len(hunter_vulns)} findings.",
                    phase="vulnerability_hunting", phase_number=4
                )
            else:
                logger.info(
                    f"Skipping AI Deep Hunter (plan: '{plan}', scan_type: '{scan_type}')."
                )

        # ──────────────────────────────────────────────────────────
        # Phase 4.9: Active PoC Re-Verification & AI False-Positive Gate (89% - 91%)
        # ──────────────────────────────────────────────────────────
        await self._publish_progress(
            redis_client, scan_id, 89, "ai_verifier",
            f"Phase 4.9: Re-testing {len(all_vulns)} candidate finding(s) to confirm exploitability & drop false positives...",
            phase="reporting", phase_number=5
        )
        all_vulns, dropped_fp = await self.verifier.verify_findings(all_vulns, target, recon=recon_result)
        if dropped_fp:
            logger.info("Phase 4.9 FindingVerifier dropped %d unverified/false-positive items for %s", dropped_fp, target.url)
        tools_used.append("ai_verifier")

        # ──────────────────────────────────────────────────────────
        # Phase 5: AI Analysis, Attack Graph & Final Assembly (91% - 100%)
        # ──────────────────────────────────────────────────────────
        await self._publish_progress(
            redis_client, scan_id, 92, "ai_analyst",
            "Phase 5: Correlating verified findings, generating Attack Graph, and calculating unified risk score...",
            phase="reporting", phase_number=5
        )

        # 🧠 AI Decision Point #3: Smart Deduplication & Attack Chains
        deduped_vulns, attack_chains, ai_analysis = await self.analyst.correlate_and_analyze(
            all_vulns, target.url, recon_result, discovery_result
        )

        # Generate Visual Attack Graph
        await self._publish_progress(redis_client, scan_id, 96, "ai_graph", "Constructing interactive React Flow attack topology...")
        graph = await self.graph_gen.generate(deduped_vulns, target.url)

        duration = time.monotonic() - start_time
        await self._publish_progress(
            redis_client, scan_id, 100, None,
            f"Scan completed successfully in {duration:.1f}s.",
            phase="complete", phase_number=5
        )

        return ScanResult(
            vulnerabilities=deduped_vulns,
            attack_graph=graph,
            ai_analysis=ai_analysis,
            risk_score=ai_analysis.risk_score,
            tools_used=list(set(tools_used)),
            scan_duration_seconds=round(duration, 2),
            recon=recon_result if scan_type in ["standard", "full"] else None,
            discovery=discovery_result if scan_type == "full" else None,
            attack_chains=attack_chains,
        )

    async def _phase1_footprint_enrichment(
        self,
        target: SanitizedTarget,
        recon_result: ReconResult,
        scan_mode: str = "standard",
    ) -> list[str]:
        """Deep Phase 1 footprinting: robots.txt, sitemap.xml, security.txt, package manifests, OPTIONS & subdomains."""
        import re as _re
        from urllib.parse import urlparse as _uparse
        import httpx as _httpx

        seed_paths: list[str] = []
        base = target.url.rstrip("/")
        footprint_files = [
            "/robots.txt",
            "/sitemap.xml",
            "/.well-known/security.txt",
            "/package.json",
            "/manifest.json",
            "/humans.txt",
            "/api-docs/swagger.json",
            "/swagger.json",
        ]

        from orion.core.ssrf_guard import allow_private_for_target
        try:
            async with _httpx.AsyncClient(
                verify=False,
                timeout=7.0,
                follow_redirects=True,
                event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
            ) as cli:
                # 1. HTTP OPTIONS & Trace Probe
                try:
                    opt_r = await cli.request("OPTIONS", target.url)
                    allow_hdr = opt_r.headers.get("Allow") or opt_r.headers.get("Access-Control-Allow-Methods")
                    if allow_hdr and recon_result.tech_fingerprint:
                        existing = list(getattr(recon_result.tech_fingerprint, "headers", {}) or {})
                        if hasattr(recon_result.tech_fingerprint, "headers") and isinstance(recon_result.tech_fingerprint.headers, dict):
                            recon_result.tech_fingerprint.headers["Allow"] = allow_hdr
                except Exception:
                    pass

                # 2. Well-known reconnaissance artifacts
                for fp in footprint_files:
                    try:
                        r = await cli.get(f"{base}{fp}")
                        if r.status_code != 200:
                            continue
                        text = r.text[:250_000]
                        if fp == "/robots.txt" and ("disallow" in text.lower() or "allow" in text.lower() or "sitemap" in text.lower()):
                            for line in text.splitlines():
                                ln = line.strip()
                                low = ln.lower()
                                if low.startswith(("disallow:", "allow:")):
                                    p = ln.split(":", 1)[1].strip().split()[0] if ":" in ln else ""
                                    if p.startswith("/") and len(p) > 1 and "*" not in p:
                                        seed_paths.append(p)
                                elif low.startswith("sitemap:"):
                                    sm = ln.split(":", 1)[1].strip()
                                    if _uparse(sm).hostname == target.hostname:
                                        seed_paths.append(_uparse(sm).path)
                        elif fp == "/sitemap.xml" and "<loc>" in text.lower():
                            for loc in _re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text, _re.I)[:50]:
                                pu = _uparse(loc)
                                if pu.hostname == target.hostname and pu.path:
                                    seed_paths.append(pu.path)
                        await asyncio.sleep(0.06)
                    except Exception:
                        continue

                # 3. Probe discovered live subdomains (titles/headers)
                sub_limit = 12 if scan_mode == "advanced" else 5
                for sub in (recon_result.live_subdomains or [])[:sub_limit]:
                    if sub == target.hostname:
                        continue
                    try:
                        await cli.head(f"https://{sub}/", timeout=4.0)
                    except Exception:
                        pass
        except Exception as exc:
            logger.debug(f"Phase 1 enrichment error: {exc}")

        return list(dict.fromkeys(seed_paths))[:35]
