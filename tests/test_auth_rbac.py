from helpers import ADMIN, MASTER_ADMIN, NEW_PW, ORG, SETUP_TOKEN, Api, hdr
from orion import totp


# ---- setup ----
def test_setup_flow(client, clock):
    api = Api(client, clock)
    assert client.get("/api/setup/status").json() == {"initialized": False}
    bad = client.post("/api/setup", json={"setup_token": "wrong", "organization": ORG, **ADMIN})
    assert bad.status_code == 403
    assert api.setup().status_code == 201
    assert client.get("/api/setup/status").json() == {"initialized": True}
    assert api.setup().status_code == 409  # works exactly once


def test_setup_rejects_weak_password(client):
    r = client.post("/api/setup", json={"setup_token": SETUP_TOKEN, "organization": ORG,
                                        "email": "a@b.co", "username": "root", "password": "weak"})
    assert r.status_code == 422


# ---- password step ----
def test_password_step_gives_no_session(client, clock):
    api = Api(client, clock)
    api.setup()
    r = api.password_stage(ADMIN["email"], ADMIN["username"], ADMIN["password"])
    body = r.json()
    assert r.status_code == 200 and body["mfa_required"] is True and "email_otp" in body["methods"]
    assert "access_token" not in body
    # a password-only token must NOT work as a session
    assert client.get("/api/auth/me", headers=hdr(body["mfa_token"])).status_code == 401
    assert client.get("/api/audit", headers=hdr(body["mfa_token"])).status_code == 401


def test_master_admin_password_step_requires_enrollment(client, clock):
    api = Api(client, clock)
    api.setup(MASTER_ADMIN)
    r = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])
    body = r.json()
    assert r.status_code == 200 and body["mfa_enrollment_required"] is True
    assert "access_token" not in body
    assert client.get("/api/auth/me", headers=hdr(body["enroll_token"])).status_code == 401
    assert client.get("/api/audit", headers=hdr(body["enroll_token"])).status_code == 401


def test_password_failures(client, clock):
    api = Api(client, clock)
    api.setup()
    bad_pw = api.password_stage(ADMIN["email"], ADMIN["username"], "Wrong!Passphrase#1")
    assert bad_pw.status_code == 401
    assert api.password_stage(ADMIN["email"], ADMIN["username"], ADMIN["password"], org="Nope").status_code == 401
    assert api.password_stage(ADMIN["email"], "someoneelse", ADMIN["password"]).status_code == 401


def test_lockout_after_five_wrong_passwords(client, clock):
    api = Api(client, clock)
    api.setup()
    for _ in range(5):
        assert api.password_stage(ADMIN["email"], ADMIN["username"], "Wrong!Passphrase#1").status_code == 401
    assert api.password_stage(ADMIN["email"], ADMIN["username"], ADMIN["password"]).status_code == 401


# ---- 2FA ----
def test_enrollment_then_two_step_login(client, clock):
    api = Api(client, clock)
    api.setup(MASTER_ADMIN)
    tok = api.login(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])   # enrolls
    assert len(api.recovery[MASTER_ADMIN["email"]]) == 8
    assert client.get("/api/auth/me", headers=hdr(tok)).json()["role"] == "admin"
    # next login: password step now demands the code
    r = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()
    assert r["mfa_required"] is True and "totp" in r["methods"]
    assert "access_token" not in r
    assert client.get("/api/auth/me", headers=hdr(r["mfa_token"])).status_code == 401  # mfa token != session
    wrong = client.post("/api/auth/mfa/totp", headers=hdr(r["mfa_token"]), json={"code": "000000"})
    assert wrong.status_code == 401
    assert api.login(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])  # correct code works


def test_totp_code_cannot_be_replayed(client, clock):
    api = Api(client, clock)
    api.setup(MASTER_ADMIN)
    api.login(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])
    code = api.code(MASTER_ADMIN["email"])
    first = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()["mfa_token"]
    assert client.post("/api/auth/mfa/totp", headers=hdr(first), json={"code": code}).status_code == 200
    second = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()["mfa_token"]
    assert client.post("/api/auth/mfa/totp", headers=hdr(second), json={"code": code}).status_code == 401


def test_totp_brute_force_locks_account(client, clock):
    api = Api(client, clock)
    api.setup(MASTER_ADMIN)
    api.login(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])
    mfa = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()["mfa_token"]
    for _ in range(5):
        assert client.post("/api/auth/mfa/totp", headers=hdr(mfa), json={"code": "000000"}).status_code == 401
    good = api.code(MASTER_ADMIN["email"])
    assert client.post("/api/auth/mfa/totp", headers=hdr(mfa), json={"code": good}).status_code == 401  # locked


def test_recovery_code_works_once(client, clock):
    api = Api(client, clock)
    api.setup(MASTER_ADMIN)
    api.login(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])
    code = api.recovery[MASTER_ADMIN["email"]][0]
    mfa = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()["mfa_token"]
    ok = client.post("/api/auth/mfa/recovery", headers=hdr(mfa), json={"code": code})
    assert ok.status_code == 200 and ok.json()["recovery_codes_left"] == 7
    mfa2 = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()["mfa_token"]
    assert client.post("/api/auth/mfa/recovery", headers=hdr(mfa2), json={"code": code}).status_code == 401


def test_admin_can_reset_lost_device(client, clock):
    api = Api(client, clock)
    api.setup(MASTER_ADMIN)
    adm = api.login(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"])
    adm_uid = client.get("/api/auth/me", headers=hdr(adm)).json()["id"]
    alice = api.full_login(adm, "analyst", "alice")
    uid = client.get("/api/auth/me", headers=hdr(alice)).json()["id"]
    assert client.post(f"/api/users/{uid}/reset-mfa", headers=hdr(adm)).status_code == 200
    assert client.get("/api/auth/me", headers=hdr(alice)).status_code == 401   # old session dead
    r = api.password_stage("alice@acme.com", "alice", NEW_PW).json()
    assert r["mfa_required"] is True and "email_otp" in r["methods"] and "access_token" not in r

    assert client.post(f"/api/users/{adm_uid}/reset-mfa", headers=hdr(adm)).status_code == 200
    assert client.get("/api/auth/me", headers=hdr(adm)).status_code == 401
    r_master = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()
    assert r_master["mfa_enrollment_required"] is True                           # must enroll again


def test_webauthn_endpoints_are_protected_and_issue_challenges(client, clock):
    api = Api(client, clock)
    assert client.post("/api/mfa/webauthn/register/begin").status_code == 401
    api.setup(MASTER_ADMIN)
    tok = api.password_stage(MASTER_ADMIN["email"], MASTER_ADMIN["username"], MASTER_ADMIN["password"]).json()["enroll_token"]
    r = client.post("/api/mfa/webauthn/register/begin", headers=hdr(tok))
    assert r.status_code == 200
    opts = r.json()
    assert opts["rp"]["id"] == "localhost" and opts["challenge"]
    assert opts["authenticatorSelection"]["userVerification"] == "required"   # biometric/PIN is mandatory


# ---- RBAC ----
def test_rbac_matrix(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    analyst = api.full_login(adm, "analyst", "alice")
    viewer = api.full_login(adm, "viewer", "victor")
    assert client.get("/api/users", headers=hdr(adm)).status_code == 200
    assert client.get("/api/users", headers=hdr(analyst)).status_code == 403
    assert client.get("/api/users", headers=hdr(viewer)).status_code == 403
    assert client.get("/api/audit", headers=hdr(viewer)).status_code == 200
    assert client.post("/api/users", headers=hdr(viewer), json={
        "email": "x@acme.com", "username": "xxx", "password": "Str0ng!Passphrase#9",
        "role": "viewer"}).status_code == 403


def test_forced_password_change(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    temp = api.make_user(adm, "viewer", "vera")
    t = api.login("vera@acme.com", "vera", temp)
    assert client.get("/api/audit", headers=hdr(t)).status_code == 403     # blocked until changed
    assert client.get("/api/auth/me", headers=hdr(t)).status_code == 200


def test_last_admin_protected(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    me = client.get("/api/auth/me", headers=hdr(adm)).json()
    assert client.patch(f"/api/users/{me['id']}", headers=hdr(adm), json={"role": "viewer"}).status_code == 400
    assert client.patch(f"/api/users/{me['id']}", headers=hdr(adm), json={"is_active": False}).status_code == 400


def test_deactivation_revokes_session_immediately(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    tok = api.full_login(adm, "analyst", "alice")
    uid = client.get("/api/auth/me", headers=hdr(tok)).json()["id"]
    assert client.patch(f"/api/users/{uid}", headers=hdr(adm), json={"is_active": False}).status_code == 200
    assert client.get("/api/auth/me", headers=hdr(tok)).status_code == 401


def test_role_change_takes_effect_immediately(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    tok = api.full_login(adm, "analyst", "alice")
    uid = client.get("/api/auth/me", headers=hdr(tok)).json()["id"]
    client.patch(f"/api/users/{uid}", headers=hdr(adm), json={"role": "viewer"})
    assert client.get("/api/auth/me", headers=hdr(tok)).status_code == 401


def test_audit_trail_records_events(client, clock):
    api = Api(client, clock)
    adm = api.admin_token()
    api.password_stage(ADMIN["email"], ADMIN["username"], "Wrong!Passphrase#1")
    actions = {e["action"] for e in client.get("/api/audit", headers=hdr(adm)).json()}
    assert {"setup.completed", "login.password_ok", "login.success", "login.failed"} <= actions
