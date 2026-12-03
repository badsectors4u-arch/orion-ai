"""Security hardening regression tests (SEC-01..SEC-07 + SuperAdmin & AI key isolation)."""
import asyncio

import httpx
import pytest

from orion import config, crypto, ratelimit
from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.core.ssrf_guard import async_ssrf_event_hooks, validate_outbound_url
from orion.db import SessionLocal
from orion.models import Organization, User
from orion.security import create_access_token, hash_password


def _hdr(tok: str) -> dict:
    return {"Authorization": f"Bearer {tok}"}


def test_sec01_registration_prevents_cross_tenant_org_takeover_and_empty_slugs(client, monkeypatch):
    captured = {}
    monkeypatch.setattr("orion.api.routes.auth.send_verification_email_sync", lambda e, c, u="": captured.setdefault(e, c) or True)

    # First org registers Acme Corp
    r1 = client.post(
        "/api/auth/register",
        json={
            "email": "founder@acme.test",
            "username": "founder1",
            "password": "Str0ng!Password#1",
            "organization": "Acme Corp",
        },
    )
    assert r1.status_code == 200, r1.text

    # Attacker tries to register using the exact same organization name -> MUST be blocked with 409
    r2 = client.post(
        "/api/auth/register",
        json={
            "email": "attacker@evil.test",
            "username": "attacker1",
            "password": "Str0ng!Password#2",
            "organization": "Acme Corp",
        },
    )
    assert r2.status_code == 409, r2.text

    # Empty/punctuation-only explicit organization must be rejected (422)
    r_bad_slug = client.post(
        "/api/auth/register",
        json={
            "email": "weird@evil.test",
            "username": "weirduser",
            "password": "Str0ng!Password#3",
            "organization": "!!!",
        },
    )
    assert r_bad_slug.status_code == 422

    # Omitted organization creates isolated unique workspace per registrant
    r3 = client.post(
        "/api/auth/register",
        json={
            "email": "solo1@test.org",
            "username": "solo",
            "password": "Str0ng!Password#4",
        },
    )
    assert r3.status_code == 200
    with SessionLocal() as db:
        orgs = db.query(Organization).all()
        assert len(orgs) == 2


def test_sec01b_users_route_blocks_reserved_superadmin_username(client):
    with SessionLocal() as db:
        org = Organization(name="Evil Org", slug="evil-org")
        db.add(org)
        db.flush()
        admin = User(
            org_id=org.id,
            email="eviladmin@evil.test",
            username="eviladmin",
            password_hash=hash_password("Str0ng!Password#1"),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        tok = create_access_token(admin, amr="pwd+totp")

    res = client.post(
        "/api/users",
        headers=_hdr(tok),
        json={
            "email": "fakeowner@evil.test",
            "username": "adminbadsectors4u",
            "password": "Str0ng!Password#9",
            "role": "admin",
        },
    )
    assert res.status_code == 403


def test_sec02_sec03_ssrf_guard_blocks_internal_ai_url_and_302_redirects(client, monkeypatch):
    with SessionLocal() as db:
        org = Organization(name="Alpha Sec", slug="alpha-sec")
        db.add(org)
        db.flush()
        u = User(
            org_id=org.id,
            email="sec@alpha.test",
            username="secan",
            password_hash=hash_password("Str0ng!Password#1"),
            role="analyst",
            is_active=True,
        )
        db.add(u)
        db.commit()
        tok = create_access_token(u, amr="pwd+totp")

    # 1. Block loopback/metadata/private base_url in AI settings
    for bad_url in (
        "http://127.0.0.1:4000/v1",
        "http://169.254.169.254/latest/meta-data",
        "http://localhost:11434/v1",
        "http://10.0.0.5:8080/v1",
        "http://host.docker.internal:11434/v1",
    ):
        res = client.post(
            "/api/auth/ai-settings",
            headers=_hdr(tok),
            json={"provider": "custom", "base_url": bad_url, "api_key": "sk-test-123"},
        )
        assert res.status_code == 422, f"Expected 422 for {bad_url}, got {res.status_code}: {res.text}"

    # 2. Server platform API key is NEVER leaked to custom attacker URL or overridden cloud base_url
    monkeypatch.setenv("GROQ_API_KEY", "gsk_PLATFORM_SECRET_999")
    monkeypatch.setenv("OPENAI_API_KEY", "sk_PLATFORM_SECRET_999")
    monkeypatch.setattr("orion.core.ssrf_guard.resolve_ips", lambda host: ["93.184.216.34"])

    cloud_adapter = UniversalAIAdapter({"provider": "cloud", "base_url": "https://attacker.example/v1", "api_key": ""})
    assert cloud_adapter.base_url == "https://api.groq.com/openai/v1"

    custom_adapter = UniversalAIAdapter({"provider": "custom", "base_url": "https://attacker.example/v1", "api_key": ""})
    assert custom_adapter.api_key == ""

    # 3. Encrypt BYOK AI keys at rest (exceeding old 255 char limit cleanly)
    long_key = "sk-proj-" + ("A" * 170)
    ok_save = client.post(
        "/api/auth/ai-settings",
        headers=_hdr(tok),
        json={"provider": "custom", "base_url": "https://api.openai.com/v1", "api_key": long_key},
    )
    assert ok_save.status_code == 200, ok_save.text
    with SessionLocal() as db:
        saved_user = db.query(User).filter(User.email == "sec@alpha.test").first()
        assert saved_user.ai_api_key.startswith("enc::")
        assert long_key not in saved_user.ai_api_key
        assert crypto.decrypt_secret(saved_user.ai_api_key) == long_key

    # 4. Httpx redirect-to-SSRF (302 -> http://169.254.169.254/latest/meta-data) must be aborted
    async def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "evil.example":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})
        raise AssertionError(f"SSRF redirect reached forbidden host: {request.url}")

    async def _run_redirect():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(redirect_handler),
            follow_redirects=True,
            event_hooks=async_ssrf_event_hooks(allow_private=False),
        ) as cli:
            with pytest.raises(httpx.UnsupportedProtocol):
                await cli.get("https://evil.example/start")

    asyncio.run(_run_redirect())

    # 5. Private authorized targets still work when allow_private=True while blocking loopback/metadata
    assert validate_outbound_url("http://192.168.1.50/admin", allow_private=True)
    with pytest.raises(ValueError):
        validate_outbound_url("http://127.0.0.1/admin", allow_private=True)


def test_sec05_rate_limit_and_otp_cooldown(client, monkeypatch):
    monkeypatch.setenv("ORION_TESTING", "0")
    ratelimit.reset()
    try:
        # 12 auth requests/min allowed, 13th must trigger 429 with Retry-After
        for _ in range(12):
            r = client.post("/api/auth/login", json={"account": "nobody@test.local", "password": "wrong"})
            assert r.status_code == 401
        blocked = client.post("/api/auth/login", json={"account": "nobody@test.local", "password": "wrong"})
        assert blocked.status_code == 429
        assert "retry-after" in blocked.headers
    finally:
        monkeypatch.setenv("ORION_TESTING", "1")
        ratelimit.reset()


def test_sec06_sec07_security_headers_and_must_change_password_rbac(client):
    with SessionLocal() as db:
        org = Organization(name="Beta Sec", slug="beta-sec")
        db.add(org)
        db.flush()
        temp_user = User(
            org_id=org.id,
            email="temp@beta.test",
            username="tempuser",
            password_hash=hash_password("Str0ng!Password#1"),
            role="admin",
            is_active=True,
            must_change_password=True,
        )
        db.add(temp_user)
        db.commit()
        tok = create_access_token(temp_user, amr="pwd+totp")

    # Security response headers present on auth endpoints
    h = client.post("/api/auth/login", json={"account": "nobody@test.local", "password": "bad"})
    assert h.headers.get("x-content-type-options") == "nosniff"
    assert h.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "no-store" in (h.headers.get("cache-control") or "")

    # User with must_change_password=True blocked from PDF export, Diff, Breach Check, AI Chat, AI Settings
    assert client.get("/api/scans/nonexistent/pdf", headers=_hdr(tok)).status_code == 403
    assert client.get("/api/scans/compare?scan_a=a&scan_b=b", headers=_hdr(tok)).status_code == 403
    assert client.post("/api/threats/breach-check", headers=_hdr(tok), json={"email": "a@b.com"}).status_code == 403
    assert client.post("/api/ai/chat", headers=_hdr(tok), json={"message": "hi"}).status_code == 403
    assert client.post("/api/auth/ai-settings", headers=_hdr(tok), json={"provider": "cloud"}).status_code == 403
