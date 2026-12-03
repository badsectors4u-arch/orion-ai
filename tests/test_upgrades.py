"""Regression tests for scan ETA, completion emails, expanded dashboard analytics,
SPA soft-404 filtering, JS endpoint extraction, SQLi/XSS/IDOR detection, and AI Deep Hunter timeout preservation.
"""
import asyncio
import base64
import json

import httpx
import pytest

from orion import engine
from orion.ai.deep_hunter import AIDeepHunter
from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.core.schemas import DiscoveryResult, ReconResult, SanitizedTarget, VulnerabilityItem
from orion.core.tools.discovery.linkfinder_scanner import LinkFinderScanner
from orion.core.tools.sqlmap_scanner import SqlmapScanner
from orion.core.tools.vuln_scanners.dalfox_scanner import DalfoxScanner
from orion.core.tools.vuln_scanners.ffuf_scanner import FfufScanner
from orion.core.tools.vuln_scanners.idor_checker import IdorChecker
from orion.core.tools.vuln_scanners.jwt_scanner import JwtScanner
from orion.db import SessionLocal
from orion.models import Organization, User
from orion.security import create_access_token, hash_password
from orion.services import email_service

XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <address addr="98:DA:C4:11:22:33" addrtype="mac" vendor="TP-Link Technologies"/>
    <hostnames><hostname name="gw.lan"/></hostnames>
    <ports>
      <port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="BusyBox telnetd"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
  <host><status state="up"/>
    <address addr="192.168.1.30" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis" version="7.0"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
    </ports>
  </host>
</nmaprun>
"""


def _hdr(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def otp_env(client, monkeypatch):
    captured_otp = {}

    def fake_verify_email(to_email, code, username=""):
        captured_otp[to_email] = code
        return True

    monkeypatch.setattr("orion.services.email_service.send_verification_email_sync", fake_verify_email)
    monkeypatch.setattr("orion.api.routes.auth.send_verification_email_sync", fake_verify_email)
    monkeypatch.setattr("orion.api.routes.scans.enqueue_scan", lambda scan_id: None)
    monkeypatch.setattr(engine, "run_cmd", lambda *a, **k: XML)

    setup_res = client.post(
        "/api/setup",
        json={
            "setup_token": "test-setup-token-1234567890",
            "organization": "Acme Security",
            "email": "admin@acme.test",
            "username": "acmeadmin",
            "password": "Adm1n!Passphrase#1",
        },
    )
    assert setup_res.status_code in (200, 201), setup_res.text

    login_res = client.post(
        "/api/auth/login",
        json={"email": "admin@acme.test", "password": "Adm1n!Passphrase#1"},
    ).json()
    assert login_res.get("mfa_required") and "email_otp" in login_res.get("methods", [])
    otp_code = captured_otp["admin@acme.test"]
    tok = client.post(
        "/api/auth/mfa/email-otp",
        headers=_hdr(login_res["mfa_token"]),
        json={"code": otp_code},
    ).json()["access_token"]
    return {"c": client, "tok": tok, "email": "admin@acme.test"}


def test_advanced_mode_eta_and_kind_guard(otp_env):
    c, tok = otp_env["c"], otp_env["tok"]
    tgt = c.post(
        "/api/targets",
        headers=_hdr(tok),
        json={"kind": "web", "value": "example.com", "i_am_authorized": True, "note": "Authorized QA scope verification"},
    )
    assert tgt.status_code in (200, 201), tgt.text

    bad_kind = c.post("/api/scans", headers=_hdr(tok), json={"kind": "advanced", "value": "https://example.com"})
    assert bad_kind.status_code == 400

    std = c.post("/api/scans", headers=_hdr(tok), json={"kind": "web", "value": "https://example.com"})
    assert std.status_code == 201
    assert std.json()["mode"] == "standard"
    assert std.json()["estimated_seconds"] == 240
    assert std.json()["credits_cost"] == 10

    adv = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://example.com", "mode": "advanced", "name": "Deep SPA Audit"},
    )
    assert adv.status_code == 201
    assert adv.json()["kind"] == "web"
    assert adv.json()["mode"] == "advanced"
    assert adv.json()["duration_minutes"] == 7
    assert adv.json()["estimated_seconds"] == 420
    assert adv.json()["credits_cost"] == 25

    adv20 = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={
            "kind": "web",
            "value": "https://example.com",
            "mode": "advanced",
            "duration_minutes": 20,
            "name": "Aggressive 20m Audit",
        },
    )
    assert adv20.status_code == 201
    assert adv20.json()["duration_minutes"] == 20
    assert adv20.json()["estimated_seconds"] == 1200
    assert adv20.json()["credits_cost"] == 64

    too_short = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://example.com", "mode": "advanced", "duration_minutes": 6},
    )
    assert too_short.status_code == 422

    too_long = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://example.com", "mode": "advanced", "duration_minutes": 31},
    )
    assert too_long.status_code == 422


def test_dashboard_expanded_telemetry_and_completion_email(otp_env, monkeypatch):
    c, tok = otp_env["c"], otp_env["tok"]
    sent = []

    def fake_complete_email(**kwargs):
        sent.append(kwargs)
        return True

    monkeypatch.setattr("orion.services.email_service.send_scan_complete_email_sync", fake_complete_email)

    tgt = c.post(
        "/api/targets",
        headers=_hdr(tok),
        json={"kind": "network", "value": "192.168.1.0/24", "i_am_authorized": True},
    )
    assert tgt.status_code in (200, 201), tgt.text

    created = c.post("/api/scans", headers=_hdr(tok), json={"kind": "network", "value": "192.168.1.0/24"}).json()
    c.post(f"/api/scans/{created['id']}/approve", headers=_hdr(tok))
    engine.execute_scan(created["id"])

    done = c.get(f"/api/scans/{created['id']}", headers=_hdr(tok)).json()
    assert done["status"] == "success"
    assert done["elapsed_seconds"] is not None

    assert len(sent) == 1
    assert sent[0]["to_email"] == "admin@acme.test"
    assert sent[0]["status"] == "success"
    assert sent[0]["scan_id"] == created["id"]

    dash = c.get("/api/dashboard", headers=_hdr(tok)).json()
    assert dash["findings_by_status"]["open"] >= 2
    assert dash["remediation_rate"] == 0
    assert dash["scan_stats"]["total"] == 1
    assert dash["scan_stats"]["success"] == 1
    assert dash["assets_summary"]["total_assets"] == 2
    assert dash["assets_summary"]["authorized_targets"] == 1
    assert len(dash["top_risky_assets"]) >= 1
    assert len(dash["recent_findings"]) >= 2
    assert len(dash["tool_coverage"]) >= 1
    assert len(dash["scan_volume"]) == 14


def test_completion_email_template_escapes_html_and_links_report(monkeypatch):
    captured = {}

    def fake_send_sync(to_email, subject, html_content, text_content=""):
        captured["to"] = to_email
        captured["subject"] = subject
        captured["html"] = html_content
        captured["text"] = text_content
        return True

    monkeypatch.setattr(email_service, "_send_sync", fake_send_sync)
    ok = email_service.send_scan_complete_email_sync(
        to_email="user@acme.test",
        username="<script>bad</script>",
        target="https://app.example.com/<xss>",
        scan_kind="web",
        status="success",
        finding_counts={"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 0},
        score=72,
        duration_seconds=135,
        scan_id="scan-abc-123",
    )
    assert ok is True
    assert "<script>bad</script>" not in captured["html"]
    assert "&lt;script&gt;bad&lt;/script&gt;" in captured["html"]
    assert "#/findings/scan-abc-123" in captured["html"]
    assert "2m 15s" in captured["html"]


def test_spa_soft404_filters_bogus_paths_and_finds_sqli_xss_idor(monkeypatch):
    spa_html = "<!doctype html><html><body><app-root>Loading SPA...</app-root></body></html>"
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.signature123456"

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in ("/dump.sql", "/.env", "/orion_soft404_baseline_91827", "/orion_diag_baseline_88123"):
            return httpx.Response(200, text=spa_html, headers={"Content-Type": "text/html"})
        if path == "/ftp/":
            return httpx.Response(200, text="<html><title>listing directory /ftp</title><body><a href='package.json.bak'>package.json.bak</a></body></html>", headers={"Content-Type": "text/html"})
        if path == "/ftp/package.json.bak":
            return httpx.Response(403, text="Only .md and .pdf files are allowed!")
        if path in ("/ftp/package.json.bak%2500.md", "/ftp/package.json.bak%00.md"):
            return httpx.Response(200, text='{"name":"demo","version":"1.0.0","dependencies":{}}', headers={"Content-Type": "application/json"})
        if path == "/main.js":
            js = """
            const a = `${this.hostServer}/rest/products/search?q=${q}`;
            const b = 'rest/user/login';
            const c = `/rest/basket/${this.bid}`;
            const ext = '//api.ipinfodb.com/v3/ip-city/?key=demo';
            """
            return httpx.Response(200, text=js, headers={"Content-Type": "application/javascript"})
        if path == "/rest/products/search":
            q = request.url.params.get("q", "")
            if "'" in q:
                return httpx.Response(500, json={"error": {"message": "SQLITE_ERROR: near \"'\": syntax error"}})
            if "<svg/onload=orionxss773>" in q or "<img src=x onerror=orionxss773>" in q:
                return httpx.Response(200, json={"status": "success", "data": [{"name": q}]})
            if "1=1" in q:
                return httpx.Response(200, json={"status": "success", "data": [{"id": i, "name": "Item"} for i in range(25)]})
            return httpx.Response(200, json={"status": "success", "data": []})
        if path == "/rest/user/login" and request.method == "POST":
            body = json.loads(request.content.decode() or "{}")
            if "OR 1=1" in str(body.get("email", "")):
                return httpx.Response(200, json={"authentication": {"token": fake_jwt, "bid": 1}})
            return httpx.Response(401, json={"error": "Invalid email or password."})
        if path.startswith("/rest/basket/"):
            bid = path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                json={"status": "success", "data": {"id": int(bid), "UserId": int(bid), "email": f"user{bid}@juice.sh", "Products": []}},
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    class PatchedClient(real_async_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", PatchedClient)
    monkeypatch.setattr("orion.core.ssrf_guard.resolve_ips", lambda host: ["93.184.216.34"])

    target = SanitizedTarget(
        original="https://spa.example.test/#/",
        scheme="https",
        hostname="spa.example.test",
        port=None,
        resolved_ip="93.184.216.34",
        path="/",
        url="https://spa.example.test/",
    )

    async def _run_all():
        ffuf_vulns = await FfufScanner()._fallback_fuzz(target)
        assert any("/ftp" in v.title for v in ffuf_vulns)
        assert any("Null Byte" in v.title and v.cve_id == "CWE-158" for v in ffuf_vulns)
        assert any("package.json.bak" in v.title for v in ffuf_vulns)
        assert not any(".env" in v.title or "dump.sql" in v.title or "backup.sql" in v.title for v in ffuf_vulns)

        js_eps = await LinkFinderScanner().extract_endpoints(["https://spa.example.test/main.js"])
        assert any("rest/products/search?q=" in ep for ep in js_eps)
        assert "rest/user/login" in js_eps
        assert any("rest/basket/1" in ep for ep in js_eps)
        assert not any("ipinfodb.com" in ep for ep in js_eps)

        leaked_payload = base64.urlsafe_b64encode(
            json.dumps({"id": 1, "password": "md5hashvalue", "totpSecret": "JBSWY3DPEHPK3PXP", "exp": 9999999999}).encode()
        ).rstrip(b"=").decode()
        leaked_jwt = f"eyJhbGciOiJSUzI1NiJ9.{leaked_payload}.sig"
        jwt_vulns = await JwtScanner().audit_jwt(leaked_jwt, target)
        assert any(v.cve_id == "CWE-200" and "JWT Payload" in v.title for v in jwt_vulns)

        sql = SqlmapScanner()
        sqli_vulns = await sql._native_sqli_scan(
            target,
            {"urls": ["https://spa.example.test/rest/products/search?q=test", "https://spa.example.test/rest/user/login"], "scan_mode": "advanced"},
        )
        assert any("SQL Injection" in v.title for v in sqli_vulns)
        assert sql.discovered_jwt == fake_jwt

        xss_vulns = await DalfoxScanner()._native_xss_test(
            ["https://spa.example.test/rest/products/search?q=test"], [], target, scan_mode="advanced"
        )
        assert any("XSS" in v.title or "Scripting" in v.title for v in xss_vulns)

        idor_vulns = await IdorChecker().check_idor(
            ["https://spa.example.test/rest/basket/1"], target, auth_token=fake_jwt
        )
        assert any("IDOR" in v.title for v in idor_vulns)

    asyncio.run(_run_all())


def test_ai_deep_hunter_preserves_findings_on_timeout(monkeypatch):
    adapter = UniversalAIAdapter({"provider": "custom", "api_key": ""})
    hunter = AIDeepHunter(adapter)
    sample = VulnerabilityItem(
        id="v1", title="[AI-Hunter] Confirmed Before Timeout", severity="high",
        service="https", port=443, description="desc", remediation_steps=["fix"],
    )

    async def slow_routine(*args, **kwargs):
        shared = kwargs["shared_findings"]
        shared.append(sample)
        await asyncio.sleep(5)
        return shared

    monkeypatch.setattr(hunter, "_run_hunting_routine", slow_routine)
    target = SanitizedTarget(
        original="https://example.com", scheme="https", hostname="example.com",
        port=None, resolved_ip="93.184.216.34", path="/", url="https://example.com/",
    )
    out = asyncio.run(hunter.hunt(target, ReconResult(), DiscoveryResult(), [], max_duration_seconds=0.05))
    assert len(out) == 1 and out[0].title == sample.title


def _make_superadmin_token() -> str:
    with SessionLocal() as db:
        sa = db.query(User).filter(User.username == "adminbadsectors4u").first()
        if not sa:
            org = Organization(name="Platform Ops", slug="platform-ops")
            db.add(org)
            db.flush()
            sa = User(
                org_id=org.id,
                email="superadmin@orion.local",
                username="adminbadsectors4u",
                password_hash=hash_password("Sup3r!Adm1n#Pass99"),
                role="admin",
                plan="enterprise",
                is_active=True,
            )
            db.add(sa)
            db.commit()
            db.refresh(sa)
        return create_access_token(sa, amr="pwd+totp")


def test_credit_quota_deduction_and_bonus_unlock(otp_env):
    c, tok = otp_env["c"], otp_env["tok"]

    sub0 = c.get("/api/platform/my-subscription", headers=_hdr(tok)).json()
    assert sub0["credits_limit"] == 100
    assert sub0["credits_used"] == 0
    assert sub0["credits_remaining"] == 100

    for dom in ("c1.example.com", "c2.example.com", "c3.example.com"):
        r = c.post(
            "/api/targets",
            headers=_hdr(tok),
            json={"kind": "web", "value": dom, "i_am_authorized": True, "note": "Credit quota QA"},
        )
        assert r.status_code in (200, 201), r.text

    s1 = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://c1.example.com", "mode": "advanced", "duration_minutes": 15},
    )
    assert s1.status_code == 201 and s1.json()["credits_cost"] == 49
    assert c.post(f"/api/scans/{s1.json()['id']}/approve", headers=_hdr(tok)).status_code == 200

    s2 = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://c2.example.com", "mode": "advanced", "duration_minutes": 15},
    )
    assert s2.status_code == 201 and s2.json()["credits_cost"] == 49
    assert c.post(f"/api/scans/{s2.json()['id']}/approve", headers=_hdr(tok)).status_code == 200

    sub1 = c.get("/api/platform/my-subscription", headers=_hdr(tok)).json()
    assert sub1["credits_used"] == 98
    assert sub1["credits_remaining"] == 2

    blocked = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://c3.example.com", "mode": "standard"},
    )
    assert blocked.status_code == 402
    assert "Insufficient scan credits" in blocked.text

    sa_tok = _make_superadmin_token()
    members = c.get("/api/platform/members", headers=_hdr(sa_tok)).json()
    acme_member = next(m for m in members if m["username"] == "acmeadmin")
    assert acme_member["credits_used"] == 98
    assert acme_member["credits_remaining"] == 2

    grant = c.post(
        f"/api/platform/members/{acme_member['id']}/bonus-credits",
        headers=_hdr(sa_tok),
        json={"amount": 50},
    )
    assert grant.status_code == 200
    assert grant.json()["new_bonus_credits"] == 50

    unblocked = c.post(
        "/api/scans",
        headers=_hdr(tok),
        json={"kind": "web", "value": "https://c3.example.com", "mode": "standard"},
    )
    assert unblocked.status_code == 201
    assert unblocked.json()["credits_cost"] == 10


def test_platform_settings_policy_ssrf_and_audit_logs(otp_env):
    c, tok = otp_env["c"], otp_env["tok"]
    sa_tok = _make_superadmin_token()

    pub = c.get("/api/platform/public-policy").json()
    assert pub["allow_public_registration"] is True

    # Regular member cannot modify platform settings
    deny = c.put("/api/platform/settings", headers=_hdr(tok), json={"maintenance_mode": True})
    assert deny.status_code == 403

    # Update platform settings as SuperAdmin
    upd = c.put(
        "/api/platform/settings",
        headers=_hdr(sa_tok),
        json={
            "allow_public_registration": False,
            "maintenance_mode": True,
            "min_advanced_minutes": 8,
            "max_advanced_minutes": 25,
        },
    )
    assert upd.status_code == 200
    assert upd.json()["settings"]["allow_public_registration"] is False

    # Registration closed when policy is disabled
    reg = c.post(
        "/api/auth/register",
        json={
            "email": "new@acme.test",
            "username": "newuser1",
            "password": "Strong!Password#2026",
            "organization": "Acme Two",
        },
    )
    assert reg.status_code == 403

    # Scans paused cleanly during maintenance mode
    c.post(
        "/api/targets",
        headers=_hdr(tok),
        json={"kind": "web", "value": "maint.example.com", "i_am_authorized": True},
    )
    maint = c.post("/api/scans", headers=_hdr(tok), json={"kind": "web", "value": "https://maint.example.com"})
    assert maint.status_code == 503

    # SSRF block on loopback/metadata webhook test
    ssrf = c.post(
        "/api/platform/settings/test-webhook",
        headers=_hdr(sa_tok),
        json={"webhook_url": "https://127.0.0.1/hook"},
    )
    assert ssrf.status_code == 422

    # Audit log captures settings update
    logs = c.get("/api/platform/audit-logs", headers=_hdr(sa_tok)).json()
    assert any(row["action"] == "platform.settings_updated" for row in logs)


def test_structured_html_report_formats_legacy_markdown():
    from orion import report

    raw_finding = {
        "severity": "medium",
        "status": "open",
        "asset": "juice-shop.herokuapp.com",
        "port": 443,
        "title": "Missing Security Header: strict-transport-security",
        "tool": "https",
        "cve": "CWE-319",
        "description": (
            "### Vulnerability Location\n"
            "- **Target URL / Endpoint**: `/`\n"
            "- **Vulnerable Component / Parameter**: `HTTP Response Header: Strict-Transport-Security`\n"
            "### Exploitation Proof & Payload\n"
            "- **Tested Payload / Indicator**: `Missing HTTP Header: HSTS`\n"
            "- **CVSS v3.1 Vector String**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`\n"
            "### Technical Analysis & Vulnerability Mechanics\n"
            "Missing HTTP Strict Transport Security (HSTS).\n"
            "### Threat Severity & CVSS v3.1 Scoring\n"
            "- **CVSS v3.1 Unified Base Score**: **5.4 (Medium)**\n"
            "- **Authoritative Taxonomy**: **CWE-319**\n"
        ),
        "evidence": "- **Tested Payload / Indicator**: `Missing HSTS`\n- **Verification Vector**: TLS Transport Audit",
        "remediation": "Enable `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    }
    html_out = report.render_html({
        "org_name": "BadSectors4u",
        "generated_at": "2026-11-28",
        "findings": [raw_finding],
        "hosts": [],
        "scan": {"target": "https://juice-shop.herokuapp.com", "kind": "web", "status": "success", "score": 84, "plan": {"steps": []}},
        "authorization": {"value": "juice-shop.herokuapp.com", "attested_by": "adminbadsectors4u"},
    })
    assert "### Vulnerability Location" not in html_out
    assert "**Target URL" not in html_out
    assert "1. Location &amp; Endpoint Surface" in html_out
    assert "Strict-Transport-Security" in html_out
    assert "fcard" in html_out


def test_jwt_rs256_key_confusion_and_ai_graphql_mass_assignment(monkeypatch):
    import hashlib
    import hmac

    pub_pem = "-----BEGIN PUBLIC KEY-----\nTESTORIONPUBLICKEY123456\n-----END PUBLIC KEY-----"

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/encryptionkeys/jwt.pub":
            return httpx.Response(200, text=pub_pem, headers={"Content-Type": "text/plain"})
        if path == "/rest/user/whoami":
            auth = request.headers.get("Authorization", "")
            token = auth.replace("Bearer ", "").strip()
            parts = token.split(".")
            if len(parts) == 3:
                hdr_json = json.loads(base64.urlsafe_b64decode(parts[0] + "==").decode())
                if hdr_json.get("alg") == "HS256":
                    expected = base64.urlsafe_b64encode(
                        hmac.new(pub_pem.encode("utf-8"), f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
                    ).rstrip(b"=").decode("ascii")
                    if hmac.compare_digest(parts[2], expected):
                        return httpx.Response(200, json={"user": {"id": 1, "email": "admin@juice-sh.op"}})
            return httpx.Response(401, text="Unauthorized")
        if path == "/graphql" and request.method == "POST":
            return httpx.Response(200, json={"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}})
        if path == "/rest/user/register" and request.method == "POST":
            body = json.loads(request.content.decode() or "{}")
            return httpx.Response(201, json={"status": "success", "data": {"id": 99, "email": body.get("email"), "role": body.get("role")}})
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    class PatchedClient(real_async_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", PatchedClient)
    monkeypatch.setattr("orion.core.ssrf_guard.resolve_ips", lambda host: ["93.184.216.34"])

    target = SanitizedTarget(
        original="https://spa.example.test/#/",
        scheme="https",
        hostname="spa.example.test",
        port=None,
        resolved_ip="93.184.216.34",
        path="/",
        url="https://spa.example.test/",
    )

    rs_hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    rs_pay = base64.urlsafe_b64encode(json.dumps({"id": 1, "exp": 9999999999}).encode()).rstrip(b"=").decode()
    rs_jwt = f"{rs_hdr}.{rs_pay}.rsasigbytes"

    async def _run():
        jwt_vulns = await JwtScanner().audit_jwt(rs_jwt, target, probe_urls=["https://spa.example.test/rest/user/whoami"])
        assert any("Key Confusion" in v.title and v.cve_id == "CWE-347" for v in jwt_vulns)

        hunter = AIDeepHunter(UniversalAIAdapter({"provider": "custom", "api_key": ""}))
        async with httpx.AsyncClient() as c_mock:
            ai_vulns = await hunter._audit_graphql_and_mass_assignment(
                c_mock,
                target,
                ["https://spa.example.test/graphql", "https://spa.example.test/rest/user/register"],
            )
        assert any(v.cve_id == "CWE-200" and "GraphQL" in v.title for v in ai_vulns)
        assert any(v.cve_id == "CWE-915" and "Mass Assignment" in v.title for v in ai_vulns)

    asyncio.run(_run())


def test_convergent_multi_hop_attack_graph():
    from orion.ai.attack_graph_generator import AttackGraphGenerator

    gen = AttackGraphGenerator(UniversalAIAdapter({"provider": "custom", "api_key": ""}))
    vulns = [
        VulnerabilityItem(
            title="Exposed RSA Public Key (/encryptionkeys/jwt.pub)",
            severity="high",
            service="https",
            cve_id="CWE-200",
            description="RSA public key exposed over HTTP allowing HS256 JWT signature forgery checks.",
        ),
        VulnerabilityItem(
            title="JWT RS256-to-HS256 Key Confusion Forgery",
            severity="critical",
            service="https",
            cve_id="CWE-347",
            description="Server accepts forged HS256 JWT tokens signed with its public PEM.",
        ),
        VulnerabilityItem(
            title="DOM XSS via DomSanitizer Bypass",
            severity="high",
            service="https",
            cve_id="CWE-79",
            description="Angular template bypasses sanitization enabling script execution.",
        ),
        VulnerabilityItem(
            title="Permissive CORS Origin Reflection",
            severity="medium",
            service="https",
            cve_id="CWE-942",
            description="Reflects arbitrary Origin headers with credentials enabled.",
        ),
        VulnerabilityItem(
            title="SQL Injection on /rest/products/search",
            severity="critical",
            service="https",
            cve_id="CWE-89",
            description="Boolean and error-based SQL injection on search query parameter.",
        ),
    ]

    graph = asyncio.run(gen.generate(vulns, "https://juice-shop.example.com/"))
    stages = {n.id: n.stage for n in graph.nodes}
    assert any(st == "entry" for st in stages.values())
    assert sum(1 for st in stages.values() if st == "foothold") >= 4
    pivots = [n for n in graph.nodes if n.stage == "pivot"]
    assert len(pivots) >= 2
    impacts = [n for n in graph.nodes if n.stage == "impact"]
    assert len(impacts) >= 2  # Distinct Data Exfiltration, Account Takeover, and/or Root Access!

    # Confirm at least one pivot has >= 2 incoming convergent edges from footholds
    inbound_counts = {}
    for e in graph.edges:
        inbound_counts[e.target] = inbound_counts.get(e.target, 0) + 1
    assert any(inbound_counts.get(p.id, 0) >= 2 for p in pivots), f"Expected convergent pivot edges, got {inbound_counts}"


def test_persistent_sliding_session_refresh(otp_env):
    c, tok = otp_env["c"], otp_env["tok"]

    # Default session timeout should be 7 days (10080 minutes)
    unauth = c.post("/api/auth/refresh", json={})
    assert unauth.status_code == 401

    refreshed = c.post("/api/auth/refresh", headers=_hdr(tok), json={})
    assert refreshed.status_code == 200, refreshed.text
    body = refreshed.json()
    assert body["access_token"]
    assert body["token_type"] == "bearer"
    assert body["expires_in_minutes"] == 10080

    # Newly issued token must work seamlessly against /api/auth/me
    me = c.get("/api/auth/me", headers=_hdr(body["access_token"]))
    assert me.status_code == 200
    assert me.json()["email"] == "admin@acme.test"


def test_target_technology_fingerprinting():
    from orion.core.tools.recon.httpx_scanner import _detect_stack

    headers = {
        "server": "nginx/1.24.0",
        "cf-ray": "88abcd-CAI",
        "x-powered-by": "Express",
        "set-cookie": "connect.sid=abc; laravel_session=xyz",
    }
    html = """
    <html>
      <head>
        <meta name="generator" content="WordPress 6.5" />
        <script src="/_next/static/chunks/main.js"></script>
        <link rel="stylesheet" href="/assets/bootstrap.min.css" />
        <script src="https://js.stripe.com/v3/"></script>
      </head>
      <body><div id="root">wp-content woocommerce</div></body>
    </html>
    """
    techs, cdn = _detect_stack(headers, html, headers["server"])
    assert cdn == "Cloudflare"
    low = {t.lower() for t in techs}
    for expected in ("nginx", "express", "wordpress", "woocommerce", "next.js", "react", "bootstrap", "stripe", "laravel", "cloudflare"):
        assert expected in low, f"Missing {expected} in {techs}"



