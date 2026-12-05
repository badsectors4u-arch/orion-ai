"""
Orion Security Platform — Subfinder Passive Subdomain Enumeration.

Discovers subdomains passively via ProjectDiscovery's `subfinder` Go binary.
If absent, queries public Certificate Transparency (crt.sh) logs asynchronously.
Validates liveness and maps active IP addresses.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
from typing import Any, Optional
from uuid import uuid4

import httpx
from orion.core.schemas import SanitizedTarget, SubdomainEntry, VulnerabilityItem
from orion.core.tools.base_tool import ToolInterface

logger = logging.getLogger(__name__)

_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_NOISY_LABEL_RE = re.compile(r"(?:\.corp\.|staging-daily|cache\d+\.|o-o\.preferred|^tc\.v\d+\.)", re.I)
_PREFERRED_WEB_RE = re.compile(r"^(?:www|api|app|auth|accounts|mail|m|docs|dev|stage|staging|admin|portal|shop|blog)\.", re.I)


class SubfinderScanner(ToolInterface):
    name = "subfinder"

    def __init__(self, timeout: float = 60.0) -> None:
        super().__init__(timeout=timeout)
        self.last_subdomains: list[SubdomainEntry] = []

    async def _run_impl(
        self,
        target: SanitizedTarget,
        options: dict[str, Any],
    ) -> list[VulnerabilityItem]:
        subdomains, vulns = await self.enumerate_subdomains(target, options)
        self.last_subdomains = subdomains
        return vulns

    async def enumerate_subdomains(
        self,
        target: SanitizedTarget,
        options: Optional[dict[str, Any]] = None,
    ) -> tuple[list[SubdomainEntry], list[VulnerabilityItem]]:
        """
        Enumerates subdomains and returns (list[SubdomainEntry], list[VulnerabilityItem]).
        """
        options = options or {}
        subfinder_bin = shutil.which("subfinder")
        domain = target.hostname

        # Skip subdomain enumeration if target is an IP address
        if target.hostname.replace(".", "").isdigit():
            return [], []

        raw_subdomains: list[str] = []

        # Strip www. when enumerating parent domain certificates cleanly
        base_domain = domain[4:] if domain.startswith("www.") and domain.count(".") >= 2 else domain

        if subfinder_bin:
            try:
                cmd = [
                    subfinder_bin,
                    "-d", base_domain,
                    "-silent",
                    "-json",
                ]
                returncode, stdout, stderr = await self.run_subprocess(cmd)
                if returncode == 0 and stdout.strip():
                    for line in stdout.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            item = json.loads(line)
                            host = (item.get("host") or "").strip().rstrip(".").lower()
                            if self._valid_subdomain(host, base_domain) and host not in raw_subdomains:
                                raw_subdomains.append(host)
                        except json.JSONDecodeError:
                            cand = line.rstrip(".").lower()
                            if self._valid_subdomain(cand, base_domain) and cand not in raw_subdomains:
                                raw_subdomains.append(cand)
            except Exception as e:
                logger.warning(f"Subfinder CLI execution failed: {e}")

        # Fallback to crt.sh if no subdomains found or tool not installed
        if not raw_subdomains:
            raw_subdomains = await self._crtsh_fallback(base_domain)

        # Rank clean web subdomains ahead of internal corp/cache labels
        ranked = sorted(
            dict.fromkeys(raw_subdomains),
            key=lambda s: (
                0 if (s == domain or s == f"www.{base_domain}") else (
                    1 if (_PREFERRED_WEB_RE.match(s) and not _NOISY_LABEL_RE.search(s)) else (
                        3 if _NOISY_LABEL_RE.search(s) else 2
                    )
                ),
                s.count("."),
                len(s),
                s,
            ),
        )
        if domain not in ranked:
            ranked.insert(0, domain)

        # Probe candidates concurrently and keep ONLY verified DNS-resolved, non-wildcard assets
        subdomain_entries = await self._probe_liveness(ranked[:60], base_domain, keep_limit=30)

        vulns: list[VulnerabilityItem] = []
        live_only = [s for s in subdomain_entries if s.is_alive or s.ip]
        if len(live_only) > 1:
            vulns.append(
                self.make_vuln(
                    title=f"Subdomains Discovered: {len(live_only)} Verified Assets",
                    severity="info",
                    service="dns",
                    description=(
                        f"Passive reconnaissance verified {len(live_only)} active DNS-resolving subdomains "
                        f"(e.g. {', '.join(s.subdomain for s in live_only[:5])})."
                    ),
                    remediation_steps=[
                        "Regularly audit external DNS zones, decommission obsolete staging/dev subdomains, and prevent subdomain takeovers."
                    ],
                )
            )

        return live_only, vulns

    @staticmethod
    def _valid_subdomain(host: str, base_domain: str) -> bool:
        h = (host or "").strip().rstrip(".").lower()
        if not h or "*" in h or not _HOST_RE.match(h):
            return False
        return h == base_domain or h.endswith(f".{base_domain}")

    async def _crtsh_fallback(self, domain: str) -> list[str]:
        """Query Certificate Transparency logs on crt.sh."""
        subdomains: set[str] = set()
        try:
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    for entry in data[:800]:
                        name_value = entry.get("name_value", "")
                        for sub in name_value.split("\n"):
                            sub = sub.strip().rstrip(".").lower()
                            if self._valid_subdomain(sub, domain):
                                subdomains.add(sub)
        except Exception as e:
            logger.debug(f"crt.sh query failed: {e}")

        return sorted(list(subdomains))

    async def _detect_wildcard_ips(self, base_domain: str) -> set[str]:
        """Resolves random nonexistent subdomains to detect catch-all wildcard DNS records."""
        wildcard_ips: set[str] = set()
        loop = asyncio.get_running_loop()
        for _ in range(2):
            probe = f"orion-nx-{uuid4().hex[:10]}.{base_domain}"
            try:
                infos = await asyncio.wait_for(loop.getaddrinfo(probe, None), timeout=2.5)
                for info in infos:
                    ip = info[4][0].split("%", 1)[0]
                    if ip:
                        wildcard_ips.add(ip)
            except Exception:
                pass
        return wildcard_ips

    async def _probe_liveness(
        self,
        subdomains: list[str],
        base_domain: str = "",
        keep_limit: int = 30,
    ) -> list[SubdomainEntry]:
        """Probe subdomains concurrently for DNS validity (filtering wildcard/NXDOMAIN) & HTTP liveness."""
        wildcard_ips = await self._detect_wildcard_ips(base_domain) if base_domain else set()
        sem = asyncio.Semaphore(15)

        async def _check_sub(sub: str) -> Optional[SubdomainEntry]:
            is_alive = False
            status_code = None
            resolved_ip = None

            async with sem:
                # Resolve DNS with bounded timeout
                try:
                    loop = asyncio.get_running_loop()
                    addrinfo = await asyncio.wait_for(loop.getaddrinfo(sub, None), timeout=3.0)
                    ips = [info[4][0].split("%", 1)[0] for info in addrinfo if info[4][0]]
                    if ips:
                        if wildcard_ips and set(ips).issubset(wildcard_ips):
                            return None
                        resolved_ip = ips[0]
                except Exception:
                    return None

                if not resolved_ip:
                    return None

                # HTTP probe only against validated public IPs (never probe localhost/metadata/private ranges)
                from orion.core.ssrf_guard import _is_never_allowed_ip, async_ssrf_event_hooks
                from orion.core.input_sanitizer import is_private_ip

                if not _is_never_allowed_ip(resolved_ip) and not is_private_ip(resolved_ip):
                    for scheme in ("https", "http"):
                        try:
                            async with httpx.AsyncClient(
                                verify=False,
                                timeout=3.0,
                                follow_redirects=False,
                                event_hooks=async_ssrf_event_hooks(allow_private=False),
                            ) as client:
                                resp = await client.head(f"{scheme}://{sub}")
                                if resp.status_code == 405:
                                    resp = await client.get(f"{scheme}://{sub}")
                                status_code = resp.status_code
                                is_alive = True
                                break
                        except Exception:
                            continue

            return SubdomainEntry(
                subdomain=sub,
                ip=resolved_ip,
                status_code=status_code,
                is_alive=is_alive,
            )

        raw_results = await asyncio.gather(*[_check_sub(s) for s in subdomains], return_exceptions=False)
        verified = [r for r in raw_results if r is not None]
        verified.sort(key=lambda s: (0 if s.is_alive else 1, 0 if (s.status_code and s.status_code < 400) else 1, s.subdomain))
        return verified[:keep_limit]

    async def parse_output(
        self,
        raw_output: str,
        target: SanitizedTarget,
    ) -> list[VulnerabilityItem]:
        return []

