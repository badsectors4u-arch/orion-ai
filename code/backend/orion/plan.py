"""Scan plans. A plan is data (a list of steps from a fixed catalog), never commands.
Rules build it; the AI may only choose among whitelisted options; the user must approve it."""
from typing import Optional

ALLOWED_TOP_PORTS = (100, 200, 1000)
DEFAULT_TOP_PORTS = 200

DEFAULT_PRICING = {
    "network_scan_credits": 5,
    "standard_scan_credits": 10,
    "advanced_base_credits": 4,
    "advanced_credits_per_min": 3,
    "min_advanced_minutes": 7,
    "max_advanced_minutes": 30,
}

CATALOG = {
    "net_discovery": {"kind": "network", "tool": "nmap", "title": "Find live hosts",
                      "description": "Ping and TCP probes to see which addresses in the range respond."},
    "net_services": {"kind": "network", "tool": "nmap", "title": "Detect open ports and services",
                     "description": "TCP connect scan of the most common ports with service and version detection."},
    "net_classify": {"kind": "network", "tool": "orion", "title": "Identify devices and build the network map",
                     "description": "Classify each host from its ports and vendor and record exposure findings."},
    "web_http": {"kind": "web", "tool": "orion-web", "title": "Check HTTP security headers, cookies and redirects",
                 "description": "Read-only GET requests to the authorized host."},
    "web_tls": {"kind": "web", "tool": "orion-web", "title": "Inspect the TLS certificate and protocol",
                "description": "Reads the certificate and negotiated TLS version of the HTTPS service."},
}


def calculate_scan_credits(
    kind: str,
    mode: str = "standard",
    duration_minutes: Optional[int] = None,
    pricing: Optional[dict] = None,
) -> int:
    """Computes credit cost from scan kind, mode, and advanced duration minutes."""
    cfg = {**DEFAULT_PRICING, **(pricing or {})}
    if kind == "network":
        return max(1, int(cfg.get("network_scan_credits", 5)))
    if mode == "advanced":
        min_m = int(cfg.get("min_advanced_minutes", 7))
        max_m = int(cfg.get("max_advanced_minutes", 30))
        mins = max(min_m, min(max_m, int(duration_minutes or min_m)))
        base_c = int(cfg.get("advanced_base_credits", 4))
        per_m = int(cfg.get("advanced_credits_per_min", 3))
        return max(1, base_c + mins * per_m)
    return max(1, int(cfg.get("standard_scan_credits", 10)))


def estimate_duration_seconds(
    kind: str,
    num_addresses: int = 1,
    top_ports: int = DEFAULT_TOP_PORTS,
    mode: str = "standard",
    duration_minutes: Optional[int] = None,
) -> int:
    """Baseline duration estimate in seconds for scan ETA calculations."""
    if kind == "network":
        if num_addresses <= 1:
            return 35 if top_ports <= 200 else 65
        factor = 0.8 if top_ports <= 200 else 1.6
        return min(360, max(45, 30 + int(num_addresses * factor)))
    if mode == "advanced":
        mins = max(7, min(30, int(duration_minutes or 7)))
        return mins * 60
    return 240


def build_plan(
    kind: str,
    num_addresses: int,
    scope_class: str,
    ai: Optional[dict] = None,
    mode: str = "standard",
    duration_minutes: Optional[int] = None,
    pricing: Optional[dict] = None,
    extra_options: Optional[dict] = None,
) -> dict:
    scan_mode = "advanced" if (kind == "web" and mode == "advanced") else "standard"
    dur_mins = max(7, min(30, int(duration_minutes or 7))) if scan_mode == "advanced" else (4 if kind == "web" else 1)
    if kind == "network":
        ids = (["net_discovery"] if num_addresses > 1 else []) + ["net_services", "net_classify"]
    elif kind == "web":
        ids = ["web_http", "web_tls"]
    else:
        raise ValueError("unknown scan kind")
    top_ports = 100 if scope_class == "public" else DEFAULT_TOP_PORTS
    source, note = "rules", ""
    if ai and ai.get("top_ports") in ALLOWED_TOP_PORTS and kind == "network":
        top_ports, source = ai["top_ports"], "ai"
        note = str(ai.get("note", ""))[:200]
    est_seconds = estimate_duration_seconds(kind, num_addresses, top_ports, scan_mode, dur_mins if scan_mode == "advanced" else None)
    credits_cost = calculate_scan_credits(kind, scan_mode, dur_mins if scan_mode == "advanced" else None, pricing)
    steps = [{"id": i, "tool": CATALOG[i]["tool"], "title": CATALOG[i]["title"],
              "description": CATALOG[i]["description"]} for i in ids]
    opts = {
        "top_ports": top_ports,
        "mode": scan_mode,
        "duration_minutes": dur_mins,
        "estimated_seconds": est_seconds,
        "credits_cost": credits_cost,
        **(extra_options or {}),
    }
    return {
        "steps": steps,
        "options": opts,
        "source": source,
        "note": note,
    }


def validated_steps(plan: dict, kind: str) -> list[str]:
    """What the worker will actually run: only catalog ids that belong to this scan kind."""
    out = []
    for s in (plan or {}).get("steps", []):
        sid = s.get("id") if isinstance(s, dict) else None
        if sid in CATALOG and CATALOG[sid]["kind"] == kind and sid not in out:
            out.append(sid)
    return out


def validated_top_ports(plan: dict) -> int:
    value = ((plan or {}).get("options") or {}).get("top_ports")
    return value if value in ALLOWED_TOP_PORTS else DEFAULT_TOP_PORTS
