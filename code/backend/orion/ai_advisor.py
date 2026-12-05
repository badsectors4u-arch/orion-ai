"""Optional AI advisor. It can only pick the port-scan depth from a fixed menu. It never sees IP addresses,
hostnames or results, never runs anything, and its answer is ignored unless it validates."""
import json
import logging
import os
import re
from typing import Optional

from orion.plan import ALLOWED_TOP_PORTS

log = logging.getLogger("orion.ai")


def provider() -> str:
    p = os.environ.get("AI_PROVIDER", "none").lower()
    if p == "groq" and os.environ.get("GROQ_API_KEY"):
        return "groq"
    if p == "ollama" and os.environ.get("OLLAMA_BASE_URL"):
        return "ollama"
    return "none"


def status() -> dict:
    return {"provider": provider(), "configured": provider() != "none"}


def _endpoint() -> tuple[str, dict]:
    if provider() == "groq":
        return "https://api.groq.com/openai/v1", {"Authorization": "Bearer " + os.environ["GROQ_API_KEY"]}
    return os.environ["OLLAMA_BASE_URL"].rstrip("/"), {}


def parse_reply(text: str) -> Optional[dict]:
    """Accepts only {"top_ports": 100|200|1000, "note": str}; anything else -> None."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or data.get("top_ports") not in ALLOWED_TOP_PORTS:
        return None
    note = re.sub(r"[^\x20-\x7E]", " ", str(data.get("note", "")))[:200].strip()
    return {"top_ports": data["top_ports"], "note": note}


def advise(kind: str, scope_class: str, num_addresses: int) -> Optional[dict]:
    if provider() == "none" or kind != "network":
        return None
    import httpx  # imported lazily so the pure parts of this module need no network library
    base, headers = _endpoint()
    prompt = (f"Network scan of {num_addresses} addresses on a {scope_class} network. "
              f"Choose how many of the most common TCP ports to scan: one of {list(ALLOWED_TOP_PORTS)}. "
              'Reply with JSON only: {"top_ports": <number>, "note": "<one short sentence why>"}')
    try:
        r = httpx.post(base + "/chat/completions", headers=headers, timeout=8, json={
            "model": os.environ.get("AI_MODEL", "llama-3.3-70b-versatile"), "temperature": 0, "max_tokens": 120,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": "You help plan network security scans. Output JSON only."},
                         {"role": "user", "content": prompt}]})
        r.raise_for_status()
        return parse_reply(r.json()["choices"][0]["message"]["content"])
    except Exception:  # any failure -> fall back to the rule-based plan
        log.warning("AI advisor unavailable; using rule-based plan", exc_info=True)
        return None
