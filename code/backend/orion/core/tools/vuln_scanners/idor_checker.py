"""
Orion Security Platform — IDOR & Broken Access Control Checker.

Detects Insecure Direct Object References (IDOR / BOLA) by analyzing parameterized
endpoints, incrementing/decrementing numeric resource IDs, and verifying whether
unauthorized records are leaked across tenant boundaries.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx
from orion.core.schemas import SanitizedTarget, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)


PUBLIC_CATALOG_RESOURCES = frozenset({
    "product", "products", "challenge", "challenges", "country", "countries",
    "language", "languages", "security-question", "security-questions", "static", "assets", "v1", "v2", "v3", "api", "rest",
})

SENSITIVE_OBJECT_FIELDS = (
    "email", "password", "totpsecret", "cardnum", "iban", "balance",
    "phone", "ssn", "userid", "products", "address", "street", "zipcode",
    "token", "username", "role", "deluxe", "orderid",
)


class IdorChecker(ToolInterface):
    name = "idor"

    def __init__(self, timeout: float = 45.0) -> None:
        super().__init__(timeout=timeout)

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        candidate_urls = options.get("urls", [])
        auth_token = options.get("auth_token")
        scan_mode = options.get("scan_mode", "standard")
        return await self.check_idor(candidate_urls, target, auth_token=auth_token, scan_mode=scan_mode)

    async def check_idor(
        self,
        urls: list[str],
        target: SanitizedTarget,
        auth_token: Optional[str] = None,
        scan_mode: str = "standard",
    ) -> list[VulnerabilityItem]:
        vulns: list[VulnerabilityItem] = []
        seen_titles: set[str] = set()

        header_sets: list[tuple[str, dict[str, str]]] = []
        if auth_token:
            header_sets.append(("Authenticated Bearer Token", {"Authorization": f"Bearer {auth_token}"}))
        header_sets.append(("Unauthenticated", {}))

        # Prioritize REST endpoints (/rest/, /api/) first and scale limit by scan_mode
        url_cap = 25 if scan_mode == "advanced" else 15
        prioritized_urls = sorted(
            dict.fromkeys(urls),
            key=lambda x: (
                0 if any(k in x.lower() for k in ("/basket", "/users", "/orders", "/cards", "/address", "/complaint", "/recycle", "/wallet", "/order-history", "/securityanswer")) else 1,
                x,
            ),
        )[:url_cap]

        consecutive_503 = 0
        async with httpx.AsyncClient(verify=False, timeout=6.0) as client:
            for u in prioritized_urls:
                if consecutive_503 >= 4:
                    break
                parsed = urlparse(u)

                # 1. Path-based IDOR: /rest/basket/1, /api/Users/1, /api/v1/orders/123
                path_match = re.search(r"/([a-zA-Z0-9_-]+)/(\d+)(?=/|\?|$)", parsed.path)
                if path_match:
                    resource_type = path_match.group(1)
                    if resource_type.lower() not in PUBLIC_CATALOG_RESOURCES:
                        original_id = int(path_match.group(2))
                        tampered_id = original_id + 1 if original_id < 50 else max(1, original_id - 1)
                        tampered_path = re.sub(
                            rf"/{re.escape(resource_type)}/{original_id}(?=/|\?|$)",
                            f"/{resource_type}/{tampered_id}",
                            parsed.path,
                            count=1,
                        )
                        tampered_url = urlunparse((parsed.scheme, parsed.netloc, tampered_path, parsed.params, parsed.query, parsed.fragment))

                        for auth_mode, extra_hdrs in header_sets:
                            try:
                                resp_orig = await client.get(u, headers=extra_hdrs)
                                if resp_orig.status_code in (429, 503):
                                    consecutive_503 += 1
                                    break
                                resp_tamp = await client.get(tampered_url, headers=extra_hdrs)
                                if resp_tamp.status_code in (429, 503):
                                    consecutive_503 += 1
                                    break
                                consecutive_503 = 0
                                ctype = resp_tamp.headers.get("Content-Type", "").lower()
                                low_body = resp_tamp.text.lower()
                                has_pii_or_data = any(k in low_body for k in SENSITIVE_OBJECT_FIELDS)

                                if (
                                    resp_orig.status_code == 200
                                    and resp_tamp.status_code == 200
                                    and ("json" in ctype or resp_tamp.text.lstrip().startswith("{"))
                                    and len(resp_tamp.text) > 25
                                    and resp_tamp.text != resp_orig.text
                                    and '"error"' not in low_body[:60]
                                    and (has_pii_or_data or auth_mode != "Unauthenticated")
                                ):
                                    title = f"Insecure Direct Object Reference (IDOR) on /{resource_type}"
                                    if title not in seen_titles:
                                        seen_titles.add(title)
                                        vulns.append(
                                            self.make_vuln(
                                                title=title,
                                                severity="high",
                                                service="http",
                                                port=target.effective_port,
                                                cve_id="CWE-639",
                                                cvss_score=8.1,
                                                description=(
                                                    f"Modifying resource identifier from {original_id} to {tampered_id} at {tampered_url} "
                                                    f"({auth_mode}) returned another object's valid JSON data without enforcing object-level authorization."
                                                ),
                                                remediation_steps=[
                                                    "Implement server-side authorization checks verifying that the requesting user owns the requested object.",
                                                    "Use indirect, unpredictable identifiers (UUIDv4) instead of sequential integers.",
                                                    "Enforce Role-Based Access Control (RBAC) and ownership assertions at the API handler layer."
                                                ],
                                            )
                                        )
                                    break
                            except Exception:
                                pass

                # 2. Query parameter-based IDOR: ?id=100
                qs = parse_qs(parsed.query)
                for id_param in ["id", "uid", "user_id", "account_id", "order_id", "basket_id"]:
                    if id_param in qs and qs[id_param][0].isdigit():
                        orig_val = int(qs[id_param][0])
                        tamp_val = orig_val + 1
                        mutated_qs = dict(qs)
                        mutated_qs[id_param] = [str(tamp_val)]
                        new_query = urlencode(mutated_qs, doseq=True)
                        tampered_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

                        for auth_mode, extra_hdrs in header_sets:
                            try:
                                resp_orig = await client.get(u, headers=extra_hdrs)
                                resp_tamp = await client.get(tampered_url, headers=extra_hdrs)
                                if (
                                    resp_orig.status_code == 200
                                    and resp_tamp.status_code == 200
                                    and resp_tamp.text != resp_orig.text
                                    and len(resp_tamp.text) > 30
                                ):
                                    title = f"Insecure Direct Object Reference (IDOR) via Parameter '{id_param}'"
                                    if title not in seen_titles:
                                        seen_titles.add(title)
                                        vulns.append(
                                            self.make_vuln(
                                                title=title,
                                                severity="high",
                                                service="http",
                                                port=target.effective_port,
                                                cve_id="CWE-639",
                                                cvss_score=7.8,
                                                description=(
                                                    f"Parameter '{id_param}' on {parsed.path} ({auth_mode}) accepted sequential identifier "
                                                    f"{tamp_val} at {tampered_url} and returned distinct object data."
                                                ),
                                                remediation_steps=[
                                                    "Validate current session ownership for the requested object on every API call."
                                                ],
                                            )
                                        )
                                    break
                            except Exception:
                                pass

            # 3. Unauthenticated Sensitive Collection / Vertical Access Control Exposure
            sensitive_collection_paths = ("/users", "/complaints", "/recycles", "/cards", "/addresss", "/wallet", "/memories", "/whoami", "/order-history")
            seen_cols: set[str] = set()
            for u in prioritized_urls:
                if consecutive_503 >= 4:
                    break
                p_low = urlparse(u).path.lower().rstrip("/")
                if not any(p_low.endswith(s) or f"{s}/" in p_low for s in sensitive_collection_paths):
                    continue
                col_url = re.sub(r"/\d+(?=/|$)", "", u.split("?")[0]).rstrip("/")
                if col_url in seen_cols:
                    continue
                seen_cols.add(col_url)
                try:
                    c_resp = await client.get(col_url)
                    if c_resp.status_code in (429, 503):
                        consecutive_503 += 1
                        continue
                    consecutive_503 = 0
                    ctype = c_resp.headers.get("Content-Type", "").lower()
                    low_b = c_resp.text.lower()
                    if (
                        c_resp.status_code == 200
                        and ("json" in ctype or c_resp.text.lstrip().startswith(("{", "[")))
                        and len(c_resp.text) > 40
                        and '"error"' not in low_b[:60]
                        and any(k in low_b for k in ("email", "password", "totpsecret", "cardnum", "iban", "address", "comment", "userid"))
                    ):
                        ep_name = urlparse(col_url).path
                        title = f"Unauthenticated Broken Access Control on Sensitive Endpoint '{ep_name}'"
                        if title not in seen_titles:
                            seen_titles.add(title)
                            vulns.append(
                                self.make_vuln(
                                    title=title,
                                    severity="high",
                                    service="http",
                                    port=target.effective_port,
                                    cve_id="CWE-284",
                                    cvss_score=8.2,
                                    description=(
                                        f"Unauthenticated GET request to `{col_url}` returned sensitive user/account JSON data "
                                        f"(HTTP 200, {len(c_resp.text)} bytes) without requiring authentication or authorization."
                                    ),
                                    remediation_steps=[
                                        "Require valid authentication and enforce role/ownership checks before returning user or administrative collections."
                                    ],
                                )
                            )
                except Exception:
                    pass

        return vulns

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []

