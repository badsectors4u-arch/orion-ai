"""
Orion Security Platform — LinkFinder JavaScript Endpoint Extractor.

Disassembles JavaScript bundles and inline scripts using regular expressions
and AST matching to discover hidden API endpoints, routes, and paths.
Based on the GerbenJavado LinkFinder project specifications.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Optional

from urllib.parse import urlparse

import httpx

from orion.core.ssrf_guard import async_ssrf_event_hooks
from orion.core.schemas import SanitizedTarget, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

# Matches explicit relative/absolute API & web routes inside quotes or template literals
LINKFINDER_REGEX = re.compile(
    r"""(?:"|'|`|\$\{[^}]+\})("""
    r"""(https?://[a-zA-Z0-9.-]+(?::\d+)?/[a-zA-Z0-9_\-/:.?=&%]+)|"""
    r"""(/(?:api|rest|b2b|graphql|auth|oauth|admin|v[0-9]|user|users|basket|cart|order|orders|product|products|feedback|complaint|recycle|wallet|ftp|metrics|profile|address|card|track-order|file-upload|file|upload|redirect|encryptionkeys|support)[a-zA-Z0-9_\-/:.?=&${}]*)|"""
    r"""((?:api|rest|b2b|graphql|auth|oauth|v[0-9])/[a-zA-Z0-9_\-/:.?=&${}]{2,})|"""
    r"""([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:php|asp|aspx|jsp|json|action|xml|do)(?:\?[a-zA-Z0-9_=&%+-]*)?)"""
    r""")(?:"|'|`)""",
    re.VERBOSE,
)

STATIC_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".css", ".scss", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".ico", ".map", ".webp", ".mp3", ".mp4", ".avif", ".js", ".mjs",
)
NOISE_PREFIXES = (
    "./", "//", "http://www.w3.org", "https://www.w3.org", "http://schemas.",
    "http://json-schema", "https://json-schema", "application/", "text/", "image/", "font/",
)


def _bundle_priority(url: str) -> tuple[int, str]:
    low = url.lower()
    if any(k in low for k in ("main", "app.", "bundle", "index.", "routes")):
        return (0, low)
    if any(k in low for k in ("vendor", "polyfill", "runtime", "swagger")):
        return (2, low)
    return (1, low)


def _endpoint_priority(ep: str) -> tuple[int, str]:
    low = ep.lower()
    if any(k in low for k in ("/search", "/login", "/redirect", "security-question", "/track-order", "/basket", "/users")):
        return (0, low)
    if any(k in low for k in ("/rest/", "rest/", "/api/", "api/", "/graphql", "/b2b/", "metrics", "ftp", "encryptionkeys")):
        return (1, low)
    return (2, low)


class LinkFinderScanner(ToolInterface):
    name = "linkfinder"

    def __init__(self, timeout: float = 40.0) -> None:
        super().__init__(timeout=timeout)
        self.endpoints: list[str] = []

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        js_urls = options.get("js_urls", [])
        target_host = options.get("target_host") or target.hostname
        max_bundles = int(options.get("max_bundles", 15))
        self.endpoints = await self.extract_endpoints(js_urls, target_host=target_host, max_bundles=max_bundles)
        return []

    async def extract_endpoints(
        self,
        js_urls: list[str],
        target_host: Optional[str] = None,
        max_bundles: int = 15,
    ) -> list[str]:
        """Fetches and parses first-party JS files to extract clean in-scope API/route endpoints."""
        discovered: set[str] = set()
        prioritized = sorted(dict.fromkeys(js_urls), key=_bundle_priority)[:max_bundles]

        async with httpx.AsyncClient(
            verify=False,
            timeout=12.0,
            follow_redirects=True,
            event_hooks=async_ssrf_event_hooks(allow_private=False),
        ) as client:
            for js_url in prioritized:
                try:
                    resp = await client.get(js_url)
                    if resp.status_code != 200:
                        continue
                    content = resp.text[:4_000_000]
                    matches = LINKFINDER_REGEX.findall(content)
                    for match in matches:
                        raw_ep = match[0].strip()
                        if not raw_ep or raw_ep.startswith("//"):
                            continue
                        if raw_ep.startswith(("http://", "https://")):
                            if target_host and urlparse(raw_ep).hostname != target_host:
                                continue
                        # Substitute JS template expressions (${id}) and Express/Angular :id tokens with '1'
                        endpoint = re.sub(r"\$\{[^}]+\}", "1", raw_ep)
                        endpoint = re.sub(r"/:([a-zA-Z0-9_]*id[a-zA-Z0-9_]*)", "/1", endpoint, flags=re.I)
                        # Clean trailing empty query operators like '?current=' -> '?current=test'
                        if endpoint.endswith("="):
                            endpoint += "test"
                        low = endpoint.lower().split("?", 1)[0]
                        if (
                            not endpoint
                            or len(endpoint) > 160
                            or "/" not in endpoint
                            or any(ch in endpoint for ch in ("{", "}", "`", "<", ">", " ", "|", ";", "\n", "\r", "\\"))
                            or low.endswith(STATIC_EXTS)
                            or any(low.startswith(p) for p in NOISE_PREFIXES)
                            or re.fullmatch(r"/+\.?\d+", low)
                        ):
                            continue
                        discovered.add(endpoint)

                    # Capture explicit REST/API/redirect query patterns concatenated or interpolated in JS bundles
                    for qmatch in re.findall(r"""(?:"|'|`|\$\{[^}]+\})(/?(?:api|rest|v\d|redirect)[a-zA-Z0-9_\-/]*\?[a-zA-Z0-9_]+=(?:\$\{[^}]+\})?)""", content, re.I):
                        q_ep = re.sub(r"\$\{[^}]+\}", "test", qmatch.strip())
                        if q_ep.endswith("="):
                            q_ep += "test"
                        if len(q_ep) < 140 and not any(ch in q_ep for ch in ("{", "}", "`", " ")):
                            discovered.add(q_ep)
                except Exception as e:
                    logger.debug(f"Failed to fetch JS {js_url}: {e}")

        return sorted(list(discovered), key=_endpoint_priority)

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []

