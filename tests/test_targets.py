from datetime import timedelta

from sqlalchemy import select

from helpers import Api, hdr

NOTE = "Signed pentest contract #4471 with the owner"


def mk(c, tok, kind, value, note=NOTE, **kw):
    body = {"kind": kind, "value": value, "i_am_authorized": True, "note": note, **kw}
    return c.post("/api/targets", headers=hdr(tok), json=body)


def check(c, tok, kind, value):
    r = c.post("/api/targets/check-scope", headers=hdr(tok), json={"kind": kind, "value": value})
    assert r.status_code == 200, r.text
    return r.json()


def team(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    return api, adm, api.full_login(adm, "analyst", "alice"), api.full_login(adm, "viewer", "victor")


def test_roles(client, clock):
    api, adm, analyst, viewer = team(client, clock)
    assert client.get("/api/targets", headers=hdr(viewer)).status_code == 200          # viewer can look
    assert mk(client, viewer, "network", "10.1.0.0/24").status_code == 403             # but not create
    pub = mk(client, analyst, "web", "example.com").json()
    assert client.post(f"/api/targets/{pub['id']}/approve", headers=hdr(analyst), json={}).status_code == 403
    assert client.post(f"/api/targets/{pub['id']}/approve", headers=hdr(viewer), json={}).status_code == 403
    assert client.get("/api/targets").status_code == 401


def test_attestation_is_required(client, clock):
    api, adm, analyst, _ = team(client, clock)
    r = client.post("/api/targets", headers=hdr(analyst),
                    json={"kind": "network", "value": "10.1.0.0/24", "i_am_authorized": False})
    assert r.status_code == 422
    assert mk(client, analyst, "web", "example.com", note="").status_code == 422        # public needs a reason
    assert mk(client, analyst, "web", "example.com", note="short").status_code == 422
    assert mk(client, analyst, "network", "10.1.0.0/24", note="").status_code == 201    # internal: attestation is enough


def test_private_target_auto_approved_and_scope_enforced(client, clock):
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "network", "192.168.1.0/24", note="").json()
    assert t["status"] == "approved" and t["approval_basis"] == "auto_private" and t["expires_at"]
    assert check(client, analyst, "network", "192.168.1.15")["allowed"] is True
    assert check(client, analyst, "network", "192.168.1.0/25")["allowed"] is True
    assert check(client, analyst, "network", "192.168.2.5")["allowed"] is False
    assert check(client, analyst, "network", "192.168.0.0/16")["allowed"] is False
    assert check(client, analyst, "web", "http://192.168.1.9:8080")["allowed"] is True
    assert "not registered" in check(client, analyst, "network", "172.16.0.5")["reason"]


def test_forbidden_ranges_cannot_be_registered(client, clock):
    api, adm, analyst, _ = team(client, clock)
    for value in ("127.0.0.1", "169.254.169.254", "0.0.0.0/0", "224.0.0.1", "10.0.0.0/8", "8.8.0.0/16", "::1"):
        assert mk(client, adm, "network", value).status_code == 422, value
    for value in ("http://localhost", "http://169.254.169.254", "ftp://example.com", "*.example.com"):
        assert mk(client, adm, "web", value).status_code == 422, value


def test_public_target_needs_admin_approval(client, clock):
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "web", "example.com").json()
    assert t["status"] == "pending" and t["scope_class"] == "public"
    d = check(client, analyst, "web", "https://example.com/login")
    assert d["allowed"] is False and "Admin" in d["reason"]
    ok = client.post(f"/api/targets/{t['id']}/approve", headers=hdr(adm), json={"valid_days": 30})
    assert ok.status_code == 200 and ok.json()["status"] == "approved"
    assert check(client, analyst, "web", "https://example.com/login")["allowed"] is True
    assert client.post(f"/api/targets/{t['id']}/approve", headers=hdr(adm), json={}).status_code == 409


def test_admin_created_public_target_is_approved_immediately(client, clock):
    api, adm, *_ = team(client, clock)
    t = mk(client, adm, "web", "example.org").json()
    assert t["status"] == "approved" and t["approval_basis"] == "admin"


def test_duplicate_target_rejected(client, clock):
    api, adm, analyst, _ = team(client, clock)
    assert mk(client, analyst, "network", "10.1.0.0/24").status_code == 201
    assert mk(client, analyst, "network", "10.1.0.0/24").status_code == 409
    assert mk(client, analyst, "network", "10.1.0.99/24").status_code == 409            # same range, written differently


def test_subdomain_rules_cannot_be_tricked(client, clock):
    api, adm, *_ = team(client, clock)
    mk(client, adm, "web", "example.com", include_subdomains=True)
    assert check(client, adm, "web", "https://api.example.com")["allowed"] is True
    assert check(client, adm, "web", "https://evil-example.com")["allowed"] is False
    assert check(client, adm, "web", "https://example.com.evil.net")["allowed"] is False


def test_revoke_blocks_and_only_admin_can_restore(client, clock):
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "network", "10.1.0.0/24", note="").json()
    assert client.post(f"/api/targets/{t['id']}/revoke", headers=hdr(analyst), json={"reason": "x" * 5}).status_code == 403
    r = client.post(f"/api/targets/{t['id']}/revoke", headers=hdr(adm), json={"reason": "Engagement ended"})
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    d = check(client, analyst, "network", "10.1.0.5")
    assert d["allowed"] is False and "revoked" in d["reason"]
    again = {"i_am_authorized": True, "note": ""}
    assert client.post(f"/api/targets/{t['id']}/reauthorize", headers=hdr(analyst), json=again).status_code == 403
    assert client.post(f"/api/targets/{t['id']}/reauthorize", headers=hdr(adm), json=again).json()["status"] == "approved"
    assert check(client, analyst, "network", "10.1.0.5")["allowed"] is True


def test_reject_flow(client, clock):
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "web", "example.com").json()
    r = client.post(f"/api/targets/{t['id']}/reject", headers=hdr(adm), json={"reason": "Not our client"})
    assert r.json()["status"] == "rejected"
    assert "rejected" in check(client, analyst, "web", "example.com")["reason"]
    assert client.post(f"/api/targets/{t['id']}/reauthorize", headers=hdr(analyst),
                       json={"i_am_authorized": True, "note": NOTE}).status_code == 403


def test_authorization_expires(client, clock):
    from orion.db import SessionLocal
    from orion.models import Target, utcnow
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "network", "10.1.0.0/24", note="").json()
    with SessionLocal() as s:
        row = s.scalars(select(Target)).first()
        row.expires_at = utcnow() - timedelta(days=1)
        s.commit()
    d = check(client, analyst, "network", "10.1.0.5")
    assert d["allowed"] is False and "expired" in d["reason"]
    assert client.get(f"/api/targets/{t['id']}", headers=hdr(analyst)).json()["status"] == "expired"
    r = client.post(f"/api/targets/{t['id']}/reauthorize", headers=hdr(analyst),
                    json={"i_am_authorized": True, "note": ""})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert check(client, analyst, "network", "10.1.0.5")["allowed"] is True


def test_cannot_reauthorize_active_target(client, clock):
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "network", "10.1.0.0/24", note="").json()
    r = client.post(f"/api/targets/{t['id']}/reauthorize", headers=hdr(analyst),
                    json={"i_am_authorized": True, "note": ""})
    assert r.status_code == 409


def test_target_events_are_audited(client, clock):
    api, adm, analyst, _ = team(client, clock)
    t = mk(client, analyst, "web", "example.com").json()
    client.post(f"/api/targets/{t['id']}/approve", headers=hdr(adm), json={})
    client.post(f"/api/targets/{t['id']}/revoke", headers=hdr(adm), json={"reason": "done"})
    actions = {e["action"] for e in client.get("/api/audit", headers=hdr(adm)).json()}
    assert {"target.created", "target.approved", "target.revoked"} <= actions
