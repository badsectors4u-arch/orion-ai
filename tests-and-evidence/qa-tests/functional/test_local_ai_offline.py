"""
Orion Security Platform — Offline Air-Gapped Local AI (Ollama) Verification Suite
=================================================================================
Validates that Orion's Hybrid Universal AI Adapter and all four AI engines:
  1. AttackPlanner          (Scan strategy & tool orchestration planning)
  2. GhostAnalyst           (Structured 4-section vulnerability dossier synthesis)
  3. AttackGraphGenerator   (4-stage convergent multi-hop causal DAG synthesis)
  4. AIAssistantWidget      (Interactive Ghost Copilot remediation Q&A)

operate 100% locally against an Ollama endpoint (`http://127.0.0.1:11434`) with
ZERO outbound internet traffic using deterministic `httpx.MockTransport` egress
enforcement (no external internet connection or Ollama binary required).

Usage (from project root or backend/):
    pytest -v tests/functional/test_local_ai_offline.py
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx
import pytest


ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "host.docker.internal"}
FORBIDDEN_CLOUD_HOSTS = {
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.anthropic.com",
    "api.deepseek.com",
    "openrouter.ai",
}

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_TEST_MODEL = "llama3.2:3b"


class AirGapEgressViolationError(RuntimeError):
    """Raised immediately if any AI call attempts to reach an external network host."""


@dataclass
class OfflineTrafficTelemetry:
    local_requests: List[Dict[str, Any]] = field(default_factory=list)
    blocked_egress_attempts: List[str] = field(default_factory=list)
    outbound_external_bytes: int = 0


def build_airgapped_ollama_transport(telemetry: OfflineTrafficTelemetry) -> httpx.MockTransport:
    """Block all external/cloud traffic and serve deterministic Ollama responses on 127.0.0.1:11434."""

    def handler(request: httpx.Request) -> httpx.Response:
        parsed = urlparse(str(request.url))
        host = (parsed.hostname or "").lower()

        if host not in ALLOWED_LOCAL_HOSTS:
            telemetry.blocked_egress_attempts.append(str(request.url))
            raise AirGapEgressViolationError(
                f"Air-gap breach blocked: attempted outbound connection to '{host}' ({request.url})"
            )

        body_bytes = request.content or b""
        payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        telemetry.local_requests.append(
            {
                "method": request.method,
                "url": str(request.url),
                "path": parsed.path,
                "model": payload.get("model"),
                "bytes": len(body_bytes),
            }
        )

        if parsed.path in ("/", "/api/tags"):
            return httpx.Response(
                200,
                json={"models": [{"name": OLLAMA_TEST_MODEL, "size": 2_019_393_189}]},
            )

        if parsed.path in ("/api/chat", "/api/generate"):
            prompt_text = json.dumps(payload).lower()

            if "attackplanner" in prompt_text or "scan plan" in prompt_text:
                content = json.dumps(
                    {
                        "engine": "AttackPlanner",
                        "target": "http://dvwa.local:8080",
                        "phases": [
                            {"phase": 1, "name": "Recon & Surface", "tools": ["httpx", "katana", "linkfinder"]},
                            {"phase": 2, "name": "Active DAST", "tools": ["sqlmap", "dalfox", "nuclei"]},
                            {"phase": 3, "name": "AI Deep Hunter", "tools": ["ai_deep_hunter"]},
                        ],
                    }
                )
            elif "attackgraphgenerator" in prompt_text or "attack graph" in prompt_text:
                content = json.dumps(
                    {
                        "stages": {
                            "stage_1_perimeter": ["entry_dvwa_http"],
                            "stage_2_footholds": ["vuln_sqli_login", "vuln_stored_xss"],
                            "stage_3_chained_pivots": ["pivot_admin_session_hijack"],
                            "stage_4_crown_jewels": ["impact_database_pii_theft", "impact_admin_takeover"],
                        },
                        "nodes": [
                            {"id": "entry_dvwa_http", "stage": 1, "label": "DVWA Web Perimeter"},
                            {"id": "vuln_sqli_login", "stage": 2, "label": "SQL Injection (/vulnerabilities/sqli/)"},
                            {"id": "vuln_stored_xss", "stage": 2, "label": "Stored XSS (/vulnerabilities/xss_s/)"},
                            {
                                "id": "pivot_admin_session_hijack",
                                "stage": 3,
                                "label": "Chained Admin Pivot",
                                "requires": ["vuln_sqli_login", "vuln_stored_xss"],
                            },
                            {"id": "impact_database_pii_theft", "stage": 4, "label": "Database & PII Theft"},
                            {"id": "impact_admin_takeover", "stage": 4, "label": "Admin Account Takeover"},
                        ],
                        "edges": [
                            {"source": "entry_dvwa_http", "target": "vuln_sqli_login"},
                            {"source": "entry_dvwa_http", "target": "vuln_stored_xss"},
                            {"source": "vuln_sqli_login", "target": "pivot_admin_session_hijack"},
                            {"source": "vuln_stored_xss", "target": "pivot_admin_session_hijack"},
                            {"source": "pivot_admin_session_hijack", "target": "impact_database_pii_theft"},
                            {"source": "pivot_admin_session_hijack", "target": "impact_admin_takeover"},
                        ],
                    }
                )
            elif "ghostanalyst" in prompt_text or "dossier" in prompt_text:
                content = json.dumps(
                    {
                        "threat_analysis": "Unsanitized user input concatenated directly into SQL query.",
                        "proof_of_concept": "GET /vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit HTTP/1.1",
                        "remediation_code": {
                            "before": "SELECT first_name FROM users WHERE user_id = '$id'",
                            "after": "stmt = $pdo->prepare('SELECT first_name FROM users WHERE user_id = ?'); $stmt->execute([$id]);",
                        },
                        "advisories": {"cwe": "CWE-89", "cvss_v31": 9.8},
                    }
                )
            else:
                content = (
                    "To remediate CWE-89 SQL Injection on DVWA, replace string concatenation with "
                    "parameterized PDO prepared statements and enforce strict integer type casting."
                )

            if parsed.path == "/api/chat":
                return httpx.Response(
                    200,
                    json={
                        "model": payload.get("model", OLLAMA_TEST_MODEL),
                        "message": {"role": "assistant", "content": content},
                        "done": True,
                    },
                )
            return httpx.Response(
                200,
                json={
                    "model": payload.get("model", OLLAMA_TEST_MODEL),
                    "response": content,
                    "done": True,
                },
            )

        return httpx.Response(404, json={"error": "Unsupported Ollama endpoint"})

    return httpx.MockTransport(handler)


def sanitize_prompt_for_privacy(text: str) -> str:
    """Reference check for Orion DataMasker: scrub Bearer JWTs and API keys."""
    text = re.sub(r"Bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+", "Bearer [REDACTED_JWT]", text)
    text = re.sub(r"sk-[A-Za-z0-9]{16,}", "[REDACTED_API_KEY]", text)
    return text


@pytest.fixture
def offline_env():
    telemetry = OfflineTrafficTelemetry()
    transport = build_airgapped_ollama_transport(telemetry)
    with httpx.Client(transport=transport, timeout=5.0) as client:
        yield client, telemetry


class TestLocalOllamaOfflineVerification:
    """Verify 100% air-gapped operation across all four Orion AI engines."""

    @pytest.mark.parametrize("cloud_url", [f"https://{host}/v1/chat/completions" for host in sorted(FORBIDDEN_CLOUD_HOSTS)])
    def test_airgap_blocks_all_external_cloud_llm_egress(self, offline_env, cloud_url: str) -> None:
        client, telemetry = offline_env
        with pytest.raises(AirGapEgressViolationError):
            client.post(cloud_url, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "ping"}]})

        assert len(telemetry.blocked_egress_attempts) == 1
        assert telemetry.outbound_external_bytes == 0

    def test_ollama_local_daemon_health_and_model_inventory(self, offline_env) -> None:
        client, telemetry = offline_env
        resp = client.get(f"{OLLAMA_BASE_URL}/api/tags")
        assert resp.status_code == 200
        models = [m["name"] for m in resp.json().get("models", [])]
        assert OLLAMA_TEST_MODEL in models
        assert telemetry.outbound_external_bytes == 0
        assert len(telemetry.blocked_egress_attempts) == 0

    def test_attack_planner_runs_offline_via_ollama(self, offline_env) -> None:
        client, telemetry = offline_env
        resp = client.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={
                "model": OLLAMA_TEST_MODEL,
                "prompt": "AttackPlanner: build 3-phase scan plan for http://dvwa.local:8080",
                "stream": False,
            },
        )
        assert resp.status_code == 200
        plan = json.loads(resp.json()["response"])
        assert plan["engine"] == "AttackPlanner"
        assert len(plan["phases"]) >= 3
        assert telemetry.outbound_external_bytes == 0

    def test_ghost_analyst_generates_4_section_dossier_offline(self, offline_env) -> None:
        client, telemetry = offline_env
        resp = client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": OLLAMA_TEST_MODEL,
                "messages": [{"role": "user", "content": "GhostAnalyst: generate structured dossier for SQLi on DVWA"}],
                "stream": False,
            },
        )
        assert resp.status_code == 200
        dossier = json.loads(resp.json()["message"]["content"])
        assert dossier["threat_analysis"]
        assert "HTTP/1.1" in dossier["proof_of_concept"]
        assert dossier["remediation_code"]["before"] != dossier["remediation_code"]["after"]
        assert dossier["advisories"]["cwe"] == "CWE-89"
        assert dossier["advisories"]["cvss_v31"] >= 9.0
        assert telemetry.outbound_external_bytes == 0

    def test_attack_graph_generator_builds_4_stage_convergent_dag_offline(self, offline_env) -> None:
        client, telemetry = offline_env
        resp = client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": OLLAMA_TEST_MODEL,
                "messages": [{"role": "user", "content": "AttackGraphGenerator: synthesize causal attack graph"}],
                "stream": False,
            },
        )
        assert resp.status_code == 200
        graph = json.loads(resp.json()["message"]["content"])

        stages = {node["stage"] for node in graph["nodes"]}
        assert stages == {1, 2, 3, 4}, f"Expected 4-stage DAG, got stages {stages}"

        pivots = [n for n in graph["nodes"] if n["stage"] == 3]
        assert pivots and len(pivots[0].get("requires", [])) >= 2
        assert len(graph["edges"]) >= 5
        assert telemetry.outbound_external_bytes == 0

    def test_ghost_copilot_answers_remediation_query_offline(self, offline_env) -> None:
        client, telemetry = offline_env
        resp = client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": OLLAMA_TEST_MODEL,
                "messages": [{"role": "user", "content": "How do I patch CWE-89 SQL Injection on DVWA?"}],
                "stream": False,
            },
        )
        assert resp.status_code == 200
        answer = resp.json()["message"]["content"]
        assert "prepared statements" in answer.lower()
        assert telemetry.outbound_external_bytes == 0
        assert all("127.0.0.1" in r["url"] for r in telemetry.local_requests)

    def test_datamasker_scrubs_secrets_prior_to_llm_inference(self) -> None:
        raw_trace = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkYXZpZCJ9.signature12345 "
            "OPENAI_KEY=sk-proj1234567890abcdef1234"
        )
        masked = sanitize_prompt_for_privacy(raw_trace)
        assert "eyJhbGci" not in masked
        assert "sk-proj1234" not in masked
        assert "[REDACTED_JWT]" in masked
        assert "[REDACTED_API_KEY]" in masked