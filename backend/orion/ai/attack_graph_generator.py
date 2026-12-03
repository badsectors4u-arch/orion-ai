import json
import logging
from typing import Optional

from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.core.schemas import (
    AttackGraphPayload,
    GraphEdge,
    GraphNode,
    Severity,
    VulnerabilityItem,
)

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SYSTEM_PROMPT = """You are a Master Offensive Security Architect & Red Team Attack-Graph Modeler.
Given the discovered vulnerabilities for a target, construct a **multi-hop, convergent causal Attack Graph (DAG)** explaining how individual flaws chain and COMBINE together into higher-impact compromises.

Crucial modeling rules:
1. Build FOUR causal stages using node `stage`:
   - `"entry"`: One entry perimeter node (`type: "entry"`, e.g., `"Target Perimeter: <host>"`).
   - `"foothold"`: Real discovered vulnerabilities (`type: "vulnerability"`, concise titles <= 48 chars).
   - `"pivot"`: **Combined / Chained Escalations** (`type: "predicted"`) where **TWO OR MORE complementary footholds converge** into a new capability (for example: Exposed Public Key / Secret + Weak JWT Validation -> Forged Admin JWT; XSS + Permissive CORS / Missing CSP -> Cross-Origin Session Hijack; SQL Injection + Exposed Backup / Config -> Credential & Schema Extraction). Whenever multiple compatible flaws exist, draw TWO OR MORE incoming edges into the pivot node!
   - `"impact"`: **2 to 4 DISTINCT separated business-impact goals** (`type: "root"`), such as `"Database & PII Data Theft"`, `"Admin Account Takeover"`, and `"Server / Root Compromise"`. Never merge unrelated attack chains into a single impact node when distinct impacts apply!
2. Never connect every vulnerability directly to a single root node cleanly in parallel—model real causal chaining and convergence!
3. Every node MUST have `id`, `type` (`"entry"|"vulnerability"|"predicted"|"root"`), `stage` (`"entry"|"foothold"|"pivot"|"impact"`), `label` (max 52 chars), `severity` (`"info"|"low"|"medium"|"high"|"critical"`), and `desc` (1-2 clear sentences explaining how the step works).
4. Every edge MUST have unique `id`, valid `source`, valid `target`, concise causal `label` (max 34 chars, e.g. `"Exposes signing key"`, `"Forges admin token"`, `"Extracts DB rows"`), and `animated` (`true` on critical/chaining edges).
5. Output STRICTLY valid JSON matching:
{
  "nodes": [ ... ],
  "edges": [ ... ]
}
"""


def _sev_val(s: Severity | str | None) -> int:
    return _SEVERITY_RANK.get(str(s or "info").lower(), 0)


def _norm_sev(s: str | None) -> Severity:
    val = str(s or "info").lower().strip()
    if val in _SEVERITY_RANK:
        return val  # type: ignore[return-value]
    return "info"


def _classify_vuln(v: VulnerabilityItem) -> str:
    txt = f"{v.title} {v.service} {v.description} {v.cve_id or ''}".lower()
    if any(k in txt for k in ("sql injection", "sqli", "union select", "sqlite", "postgres", "mysql")):
        return "sqli"
    if any(k in txt for k in ("rce", "command injection", "ssrf", "xxe", "deserialization", "arbitrary file upload", "remote code")):
        return "rce_ssrf"
    if any(k in txt for k in ("jwt", "algorithm confusion", "bearer", "jwk", "none alg", "token forgery")):
        return "jwt"
    if any(k in txt for k in (".env", "backup", ".sql", "jwt.pub", "encryptionkey", "secret", "credential", "api key", "private key", "source map", ".git")):
        return "secret_backup"
    if any(k in txt for k in ("xss", "cross-site scripting", "bypasssecuritytrust", "dom injection", "script injection")):
        return "xss"
    if any(k in txt for k in ("cors", "access-control-allow-origin", "cross-origin")):
        return "cors"
    if any(k in txt for k in ("idor", "broken access", "mass assignment", "privilege", "bfla", "bola", "unauthorized")):
        return "access_control"
    if any(k in txt for k in ("content-security-policy", "x-frame-options", "strict-transport-security", "hsts", "referrer-policy", "x-content-type")):
        return "headers"
    if any(k in txt for k in ("telnet", "redis", "ssh", "ftp", "rdp", "smb", "mysql", "mongo", "open port", "unauthenticated service")):
        return "network_service"
    if any(k in txt for k in ("graphql", "swagger", "openapi", "actuator", "metrics", "directory", "stack trace", "disclosure")):
        return "recon_exposure"
    if any(k in txt for k in ("password", "brute", "login", "auth", "otp", "session", "cookie")):
        return "auth"
    return "general"


def _short_label(text: str, limit: int = 44) -> str:
    clean = " ".join((text or "").replace("Missing Security Header:", "Missing").split())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3].rstrip() + "..."


class AttackGraphGenerator:
    def __init__(self, ai_adapter: UniversalAIAdapter):
        self.ai = ai_adapter

    async def generate(self, vulnerabilities: list[VulnerabilityItem], target_url: str) -> AttackGraphPayload:
        if not vulnerabilities:
            return self._build_convergent_dag([], target_url)

        has_ai = bool(
            getattr(self.ai, "api_key", None)
            or getattr(self.ai, "provider", "") == "ollama"
        )
        if has_ai:
            sorted_v = sorted(vulnerabilities, key=lambda x: _sev_val(x.severity), reverse=True)[:12]
            vuln_ctx = json.dumps(
                [
                    {
                        "title": v.title,
                        "severity": v.severity,
                        "service": v.service,
                        "cwe": v.cve_id,
                        "summary": v.description[:220],
                    }
                    for v in sorted_v
                ],
                indent=2,
            )
            prompt = (
                f"Target: {target_url}\n"
                f"Discovered Vulnerabilities ({len(vulnerabilities)} total, top {len(sorted_v)} shown):\n"
                f"{vuln_ctx}\n\n"
                "Synthesize the multi-hop convergent Attack Graph JSON with entry, foothold, pivot (combining 2+ vulns when applicable), and multiple distinct impact nodes."
            )
            try:
                raw_text = await self.ai.generate_text(SYSTEM_PROMPT, prompt)
                parsed = self.ai._extract_json_safely(raw_text)
                if parsed and isinstance(parsed.get("nodes"), list) and isinstance(parsed.get("edges"), list):
                    normalized = self._normalize_ai_payload(parsed)
                    if normalized and len(normalized.nodes) >= 4 and len(normalized.edges) >= 3:
                        # Ensure AI actually included pivot or multi-hop depth; otherwise enrich deterministically
                        has_pivot_or_multi_impact = (
                            sum(1 for n in normalized.nodes if n.stage == "pivot" or n.type == "predicted") >= 1
                            and sum(1 for n in normalized.nodes if n.stage == "impact" or n.type == "root") >= 1
                        )
                        if has_pivot_or_multi_impact:
                            return normalized
            except Exception as e:
                logger.warning("Attack graph AI generation failed, building deterministic convergent DAG: %s", e)

        return self._build_convergent_dag(vulnerabilities, target_url)

    def _normalize_ai_payload(self, parsed: dict) -> Optional[AttackGraphPayload]:
        nodes: list[GraphNode] = []
        seen_ids: set[str] = set()
        for raw in parsed.get("nodes", []):
            if not isinstance(raw, dict):
                continue
            nid = str(raw.get("id") or "").strip()
            label = str(raw.get("label") or "").strip()
            if not nid or not label or nid in seen_ids:
                continue
            seen_ids.add(nid)
            ntype = str(raw.get("type") or "vulnerability").lower().strip()
            if ntype not in ("entry", "vulnerability", "predicted", "root"):
                ntype = "vulnerability"
            stage = str(raw.get("stage") or "").lower().strip()
            if stage not in ("entry", "foothold", "pivot", "impact"):
                stage = (
                    "entry"
                    if ntype == "entry"
                    else "pivot"
                    if ntype == "predicted"
                    else "impact"
                    if ntype == "root"
                    else "foothold"
                )
            nodes.append(
                GraphNode(
                    id=nid[:64],
                    type=ntype,
                    label=_short_label(label, 52),
                    severity=_norm_sev(raw.get("severity")),
                    stage=stage,
                    desc=str(raw.get("desc") or "").strip()[:360] or None,
                )
            )

        edges: list[GraphEdge] = []
        seen_edges: set[tuple[str, str]] = set()
        for idx, raw in enumerate(parsed.get("edges", [])):
            if not isinstance(raw, dict):
                continue
            src = str(raw.get("source") or "").strip()
            dst = str(raw.get("target") or "").strip()
            if src not in seen_ids or dst not in seen_ids or src == dst:
                continue
            if (src, dst) in seen_edges:
                continue
            seen_edges.add((src, dst))
            edges.append(
                GraphEdge(
                    id=str(raw.get("id") or f"e_{idx}_{src}_{dst}")[:64],
                    source=src,
                    target=dst,
                    label=_short_label(str(raw.get("label") or "Chains to"), 34),
                    animated=bool(raw.get("animated", False)),
                )
            )
        if not nodes or not edges:
            return None
        return AttackGraphPayload(nodes=nodes, edges=edges)

    def _build_branching_tree(self, vulnerabilities: list[VulnerabilityItem], target_url: str) -> AttackGraphPayload:
        return self._build_convergent_dag(vulnerabilities, target_url)

    def _build_convergent_dag(self, vulnerabilities: list[VulnerabilityItem], target_url: str) -> AttackGraphPayload:
        host = (target_url or "target").replace("https://", "").replace("http://", "").split("/")[0]
        entry_id = "entry_perimeter"
        nodes: list[GraphNode] = [
            GraphNode(
                id=entry_id,
                type="entry",
                stage="entry",
                label=f"Internet -> {_short_label(host, 28)}",
                severity="info",
                desc=f"External unauthenticated attack surface targeting {target_url or host}.",
            )
        ]
        edges: list[GraphEdge] = []
        node_ids: set[str] = {entry_id}
        edge_pairs: set[tuple[str, str]] = set()

        def add_node(node: GraphNode) -> str:
            if node.id not in node_ids:
                node_ids.add(node.id)
                nodes.append(node)
            return node.id

        def add_edge(src: str, dst: str, label: str, animated: bool = False) -> None:
            if src in node_ids and dst in node_ids and src != dst and (src, dst) not in edge_pairs:
                edge_pairs.add((src, dst))
                edges.append(
                    GraphEdge(
                        id=f"e_{len(edges)}_{src}_{dst}",
                        source=src,
                        target=dst,
                        label=_short_label(label, 34),
                        animated=animated,
                    )
                )

        if not vulnerabilities:
            p_id = add_node(
                GraphNode(
                    id="foothold_clean",
                    type="vulnerability",
                    stage="foothold",
                    label="Hardened Edge Perimeter",
                    severity="info",
                    desc="No exploitable vulnerabilities were detected across tested vectors.",
                )
            )
            r_id = add_node(
                GraphNode(
                    id="impact_contained",
                    type="root",
                    stage="impact",
                    label="Risk Contained / Protected",
                    severity="info",
                    desc="Automated attack paths were blocked by target controls.",
                )
            )
            add_edge(entry_id, p_id, "HTTP(S) Probe", False)
            add_edge(p_id, r_id, "Controls Hold", False)
            return AttackGraphPayload(nodes=nodes, edges=edges)

        # Deduplicate & prioritize up to 8 diverse footholds so every vector family gets represented
        sorted_vulns = sorted(vulnerabilities, key=lambda x: _sev_val(x.severity), reverse=True)
        selected: list[tuple[VulnerabilityItem, str, str]] = []
        seen_titles: set[str] = set()
        for v in sorted_vulns:
            t_key = v.title.lower().strip()
            if t_key in seen_titles:
                continue
            seen_titles.add(t_key)
            cat = _classify_vuln(v)
            nid = f"fh_{len(selected) + 1}_{cat}"
            selected.append((v, cat, nid))
            if len(selected) >= 8:
                break

        by_cat: dict[str, list[str]] = {}
        entry_verb = {
            "sqli": "Injects SQL payload",
            "rce_ssrf": "Triggers server payload",
            "jwt": "Captures / alters JWT",
            "secret_backup": "Fetches exposed file",
            "xss": "Injects DOM/JS payload",
            "cors": "Sends cross-origin req",
            "access_control": "Tampers object ID/role",
            "headers": "Lacks browser defense",
            "network_service": "Connects exposed port",
            "recon_exposure": "Queries exposed schema",
            "auth": "Abuses auth flow",
            "general": "Probes endpoint",
        }

        for v, cat, nid in selected:
            by_cat.setdefault(cat, []).append(nid)
            add_node(
                GraphNode(
                    id=nid,
                    type="vulnerability",
                    stage="foothold",
                    label=_short_label(v.title, 44),
                    severity=_norm_sev(v.severity),
                    desc=(v.description or "")[:240] or f"Discovered on {v.service}.",
                )
            )
            add_edge(entry_id, nid, entry_verb.get(cat, "Exploits vector"), _sev_val(v.severity) >= 3)

        # Impact nodes created lazily only when a real causal chain feeds them
        def ensure_impact(key: str, label: str, sev: Severity, desc: str) -> str:
            return add_node(GraphNode(id=f"impact_{key}", type="root", stage="impact", label=label, severity=sev, desc=desc))

        connected_footholds: set[str] = set()

        def link_pivot(
            pid: str,
            label: str,
            sev: Severity,
            desc: str,
            sources: list[tuple[str, str, bool]],
            impacts: list[tuple[str, str, str, Severity, str, bool]],
        ) -> None:
            add_node(GraphNode(id=pid, type="predicted", stage="pivot", label=label, severity=sev, desc=desc))
            for src_id, edge_lbl, anim in sources:
                add_edge(src_id, pid, edge_lbl, anim)
                connected_footholds.add(src_id)
            for ikey, ilabel, i_edge_lbl, isev, idesc, anim in impacts:
                imp_id = ensure_impact(ikey, ilabel, isev, idesc)
                add_edge(pid, imp_id, i_edge_lbl, anim)

        # Convergent Chain 1: Secret/Key/Backup + JWT/Auth/IDOR -> Forged Admin Token -> Data Exfil + Account Takeover
        secrets = by_cat.get("secret_backup", []) + by_cat.get("recon_exposure", [])
        auth_priv = by_cat.get("jwt", []) + by_cat.get("auth", []) + by_cat.get("access_control", [])
        if secrets and auth_priv:
            link_pivot(
                "pivot_token_forgery",
                "Forged Admin Session & Privilege Pivot",
                "critical",
                "Combines leaked keys/secrets or schema exposure with weak authentication/authorization checks to mint administrative credentials.",
                [(secrets[0], "Leaks key / secret", True), (auth_priv[0], "Bypasses token / ACL check", True)],
                [
                    ("data_theft", "Database & PII Exfiltration", "Queries protected records", "critical", "Bulk extraction of sensitive user PII, orders, and confidential tables.", True),
                    ("acct_takeover", "Admin Account Takeover", "Assumes admin identity", "critical", "Unrestricted control over administrative endpoints and customer accounts.", True),
                ],
            )
        elif len(auth_priv) >= 2:
            link_pivot(
                "pivot_priv_esc",
                "Authenticated Privilege Escalation",
                "critical",
                "Chains multiple authentication and access control flaws to elevate a low-privilege account into administrator roles.",
                [(auth_priv[0], "Gains weak session", True), (auth_priv[1], "Escalates role / IDOR", True)],
                [
                    ("acct_takeover", "Admin Account Takeover", "Seizes privileged controls", "critical", "Full administrative access across tenant accounts.", True),
                    ("data_theft", "Database & PII Exfiltration", "Downloads user records", "high", "Unauthorized export of private API records.", True),
                ],
            )

        # Convergent Chain 2: XSS + CORS/Headers/Recon -> Cross-Origin Session Hijack -> Account Takeover
        xss_nodes = by_cat.get("xss", [])
        client_weak = by_cat.get("cors", []) + [h for h in by_cat.get("headers", [])]
        if xss_nodes and client_weak:
            link_pivot(
                "pivot_session_hijack",
                "Cross-Origin Admin Session Hijack",
                "high",
                "Pairs JavaScript execution with weakened browser origin/CSP protections to silently exfiltrate bearer tokens and trigger privileged API actions.",
                [(xss_nodes[0], "Executes victim JS", True), (client_weak[0], "Drops browser guard", True)],
                [
                    ("acct_takeover", "Admin Account Takeover", "Steals active session", "critical", "Hijacks live administrator sessions in browser context.", True),
                ],
            )

        # Convergent Chain 3: SQLi / RCE / SSRF / Network Service (+ Secrets) -> Backend Shell / Root Access & Data Theft
        deep_server = by_cat.get("sqli", []) + by_cat.get("rce_ssrf", []) + by_cat.get("network_service", [])
        if deep_server:
            sources: list[tuple[str, str, bool]] = [(deep_server[0], "Breaks server boundary", True)]
            if len(deep_server) >= 2:
                sources.append((deep_server[1], "Pivots to host shell", True))
            elif secrets and secrets[0] not in connected_footholds:
                sources.append((secrets[0], "Supplies DB/OS creds", True))
            elif auth_priv and auth_priv[0] not in connected_footholds:
                sources.append((auth_priv[0], "Unlocks privileged route", True))

            impacts_srv = [
                ("root_access", "Full Server & Root Access", "Executes host OS commands", "critical", "Direct backend execution, Lateral Movement, or full OS/container compromise.", True),
            ]
            if by_cat.get("sqli") or len(deep_server) >= 2:
                impacts_srv.append(
                    ("data_theft", "Database & PII Exfiltration", "Dumps SQL/backend tables", "critical", "Full extraction of database credentials, hashes, and customer PII.", True)
                )
            link_pivot(
                "pivot_backend_compromise",
                "Backend Credential & Shell Pivot",
                "critical",
                "Escalates injection, SSRF, or exposed service flaws into direct backend data extraction and underlying OS execution.",
                sources,
                impacts_srv,
            )

        # Convergent Chain 4: Header-only / Transport / Recon convergence so even low-finding scans form rich multi-hop paths
        remaining_headers = [nid for nid in by_cat.get("headers", []) if nid not in connected_footholds]
        if len(remaining_headers) >= 2:
            link_pivot(
                "pivot_client_downgrade",
                "Client-Side Script & Framing Abuse",
                "medium",
                "Combines missing browser framing and script execution policies to widen phishing, clickjacking, and token-theft impact.",
                [(remaining_headers[0], "Allows injection / framing", True), (remaining_headers[1], "Weakens transport/policy", False)],
                [
                    ("acct_takeover", "Admin Account Takeover", "Phishes / hijacks session", "high", "Increases likelihood of user and admin credential interception.", True),
                ],
            )

        # Wire any remaining unchained footholds cleanly into meaningful category pivots -> distinct impacts
        unchained = [(v, cat, nid) for (v, cat, nid) in selected if nid not in connected_footholds]
        for v, cat, nid in unchained:
            if cat in ("sqli", "secret_backup", "recon_exposure"):
                imp = ensure_impact("data_theft", "Database & PII Exfiltration", "critical", "Unauthorized access to confidential records, keys, or backend storage.")
                add_edge(nid, imp, "Exposes sensitive data", _sev_val(v.severity) >= 2)
            elif cat in ("rce_ssrf", "network_service"):
                imp = ensure_impact("root_access", "Full Server & Root Access", "critical", "Compromise of underlying compute, internal services, or host shell.")
                add_edge(nid, imp, "Reaches host system", True)
            elif cat in ("jwt", "auth", "access_control", "xss", "cors"):
                imp = ensure_impact("acct_takeover", "Admin Account Takeover", "high", "Account impersonation, broken authorization, or session hijacking.")
                add_edge(nid, imp, "Compromises identity", _sev_val(v.severity) >= 2)
            else:
                imp = ensure_impact("surface_abuse", "Service & Logic Exposure", "medium", "Broadens attacker visibility or degrades transport/browser trust boundaries.")
                add_edge(nid, imp, "Weakens security boundary", False)

        # Guarantee at least 1 pivot if there were >=2 footholds but none matched the strict pair heuristics
        if not any(n.stage == "pivot" for n in nodes) and len(selected) >= 2:
            v0, _, n0 = selected[0]
            v1, _, n1 = selected[1]
            # Wire both into a synthesized Chained Pivot before existing impacts
            pivot_id = add_node(
                GraphNode(
                    id="pivot_combined_chain",
                    type="predicted",
                    stage="pivot",
                    label="Combined Foothold Escalation",
                    severity=_norm_sev(v0.severity if _sev_val(v0.severity) >= _sev_val(v1.severity) else v1.severity),
                    desc="Chains multiple discovered weaknesses simultaneously to expand attacker reach against critical target assets.",
                )
            )
            add_edge(n0, pivot_id, "Opens primary vector", True)
            add_edge(n1, pivot_id, "Amplifies exploitability", True)
            imp_id = ensure_impact("data_theft", "Database & PII Exfiltration", "high", "Combined findings expose critical business data or privileged controls.")
            add_edge(pivot_id, imp_id, "Reaches crown jewels", True)

        return AttackGraphPayload(nodes=nodes, edges=edges)
