"""
Orion Security Platform — WhatWeb CMS & Framework Detection.

Identifies Content Management Systems (WordPress, Drupal, Joomla, Shopify),
installed plugins, themes, and server application frameworks.

Wraps WhatWeb binary with structured JSON logging, or executes an embedded
signature-based Python analyzer when Ruby/WhatWeb is not installed.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
from typing import Any, Optional

import httpx
from orion.core.ssrf_guard import allow_private_for_target, async_ssrf_event_hooks
from orion.core.schemas import CMSInfo, SanitizedTarget, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)


class WhatWebScanner(ToolInterface):
    name = "whatweb"

    def __init__(self, timeout: float = 30.0) -> None:
        super().__init__(timeout=timeout)
        self.last_cms_info: Optional[CMSInfo] = None

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        cms_info, vulns = await self.detect_cms(target, options)
        self.last_cms_info = cms_info
        return vulns

    async def detect_cms(
        self,
        target: SanitizedTarget,
        options: Optional[dict[str, Any]] = None,
    ) -> tuple[CMSInfo, list[VulnerabilityItem]]:
        """
        Detects CMS and frameworks, returning (CMSInfo, list[VulnerabilityItem]).
        """
        options = options or {}
        whatweb_bin = shutil.which("whatweb")

        if whatweb_bin:
            try:
                cmd = [
                    whatweb_bin,
                    target.url,
                    "--log-json", "-",
                    "--quiet",
                ]
                returncode, stdout, stderr = await self.run_subprocess(cmd)
                if returncode == 0 and stdout.strip():
                    return self._parse_whatweb_json(stdout, target)
            except Exception as e:
                logger.warning(f"WhatWeb CLI failed, falling back to python signatures: {e}")

        return await self._python_fallback(target)

    def _parse_whatweb_json(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> tuple[CMSInfo, list[VulnerabilityItem]]:
        """Parse WhatWeb JSON output."""
        cms_name: Optional[str] = None
        cms_version: Optional[str] = None
        plugins: list[str] = []
        theme: Optional[str] = None
        vulns: list[VulnerabilityItem] = []

        try:
            data = json.loads(raw_output)
            if isinstance(data, list) and data:
                entry = data[0]
                plugins_data = entry.get("plugins", {})

                for plugin_key, details in plugins_data.items():
                    name_lower = plugin_key.lower()
                    if "wordpress" in name_lower:
                        cms_name = "WordPress"
                        version = details.get("version")
                        if version:
                            cms_version = str(version[0]) if isinstance(version, list) else str(version)
                    elif "drupal" in name_lower:
                        cms_name = "Drupal"
                    elif "joomla" in name_lower:
                        cms_name = "Joomla"
                    elif "shopify" in name_lower:
                        cms_name = "Shopify"
                    elif "magento" in name_lower:
                        cms_name = "Magento"
                    else:
                        plugins.append(plugin_key)

            if cms_name:
                desc = f"Target is running {cms_name}"
                if cms_version:
                    desc += f" version {cms_version}"
                vulns.append(
                    self.make_vuln(
                        title=f"CMS Detected: {cms_name} {cms_version or ''}".strip(),
                        severity="info",
                        service="http",
                        port=target.effective_port,
                        description=desc,
                        remediation_steps=[
                            "Keep CMS core and all third-party plugins regularly updated to their latest security patches."
                        ],
                    )
                )
        except Exception as e:
            logger.warning(f"Error parsing WhatWeb JSON: {e}")

        cms_info = CMSInfo(
            cms_name=cms_name,
            cms_version=cms_version,
            plugins=plugins[:20],
            theme=theme,
        )
        return cms_info, vulns

    async def _python_fallback(
        self,
        target: SanitizedTarget,
    ) -> tuple[CMSInfo, list[VulnerabilityItem]]:
        """Signature-based CMS and plugin detection."""
        cms_name: Optional[str] = None
        cms_version: Optional[str] = None
        plugins: list[str] = []
        theme: Optional[str] = None
        vulns: list[VulnerabilityItem] = []

        try:
            async with httpx.AsyncClient(
                verify=False,
                timeout=10.0,
                follow_redirects=True,
                event_hooks=async_ssrf_event_hooks(allow_private=allow_private_for_target(target)),
            ) as client:
                resp = await client.get(target.url)
                body = resp.text
                low_body = body.lower()
                headers = resp.headers
                cookies_low = headers.get("Set-Cookie", "").lower()
                gen_hdr = headers.get("X-Generator", "")
                powered_hdr = headers.get("X-Powered-By", "")

                # WordPress & ecosystem Detection
                if "wp-content" in low_body or "wp-includes" in low_body:
                    cms_name = "WordPress"
                    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)', body, re.I)
                    if gen_match:
                        cms_version = gen_match.group(1)
                    plugins = list(set(re.findall(r"/wp-content/plugins/([a-zA-Z0-9_\-]+)/", body)))
                    if "woocommerce" in low_body and "WooCommerce" not in plugins:
                        plugins.append("WooCommerce")
                    theme_match = re.search(r"/wp-content/themes/([a-zA-Z0-9_\-]+)/", body)
                    if theme_match:
                        theme = theme_match.group(1)
                elif "cdn.shopify.com" in low_body or "shopify.theme" in low_body:
                    cms_name = "Shopify"
                elif "joomla" in low_body or "/media/jui/" in low_body:
                    cms_name = "Joomla"
                elif "drupal" in gen_hdr.lower() or "drupal.js" in low_body:
                    cms_name = "Drupal"
                elif "mage/cookies" in low_body:
                    cms_name = "Magento"
                elif "/_next/static/" in low_body or "__next_data__" in low_body:
                    cms_name = "Next.js"
                elif "/_nuxt/" in low_body or "__nuxt__" in low_body:
                    cms_name = "Nuxt.js"
                elif "ng-version" in low_body:
                    cms_name = "Angular"
                    ng_match = re.search(r'ng-version=["\']([\d.]+)["\']', body, re.I)
                    if ng_match:
                        cms_version = ng_match.group(1)
                elif "laravel_session" in cookies_low:
                    cms_name = "Laravel"
                elif "csrftoken" in cookies_low:
                    cms_name = "Django"
                elif "asp.net" in powered_hdr.lower() or "asp.net_sessionid" in cookies_low:
                    cms_name = "ASP.NET"
                elif "express" in powered_hdr.lower() or "connect.sid" in cookies_low:
                    cms_name = "Express.js"
                elif "swagger-ui" in low_body:
                    cms_name = "OpenAPI / Swagger"

                if cms_name:
                    vulns.append(
                        self.make_vuln(
                            title=f"CMS Detected: {cms_name} {cms_version or ''}".strip(),
                            severity="info",
                            service="http",
                            port=target.effective_port,
                            description=f"Identified web application framework/CMS as {cms_name}.",
                            remediation_steps=[
                                "Ensure core framework and modules receive continuous security updates."
                            ],
                        )
                    )
        except Exception as e:
            logger.warning(f"Python CMS detection fallback error: {e}")

        cms_info = CMSInfo(
            cms_name=cms_name,
            cms_version=cms_version,
            plugins=plugins[:20],
            theme=theme,
        )
        return cms_info, vulns

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        _, vulns = self._parse_whatweb_json(raw_output, target)
        return vulns

