from sqlalchemy import func, select

from orion import challenges, totp
from orion.db import SessionLocal
from orion.models import User

ORG = "Acme Corp"
TEMP_PW = "Temp!Passphrase#9382"   # must not contain any test username (policy forbids it)
NEW_PW = "New!Passphrase#4219"
SETUP_TOKEN = "test-setup-token-1234567890"
ADMIN = {"email": "root@acme.com", "username": "root", "password": "Adm1n!Passphrase#1"}
MASTER_ADMIN = {"email": "master@acme.com", "username": "adminbadsectors4u", "password": "Adm1n!Passphrase#1"}


def hdr(token):
    return {"Authorization": f"Bearer {token}"}


class Api:
    def __init__(self, client, clock):
        self.c, self.clock = client, clock
        self.secrets: dict = {}    # email -> TOTP secret
        self.recovery: dict = {}   # email -> recovery codes

    def setup(self, admin=None):
        return self.c.post("/api/setup", json={"setup_token": SETUP_TOKEN, "organization": ORG, **(admin or ADMIN)})

    def password_stage(self, email, username, password, org=ORG):
        return self.c.post("/api/auth/login", json={"organization": org, "email": email,
                                                    "username": username, "password": password})

    def code(self, email):
        self.clock.advance()
        return totp.code_at(self.secrets[email], self.clock.t)

    def _email_otp(self, email: str) -> str:
        with SessionLocal() as db:
            user = db.scalar(select(User).where(func.lower(User.email) == email.strip().lower()))
            assert user is not None, f"User not found for {email}"
            raw = challenges.get_valid(db, user.id, "email_otp")
            assert raw is not None, f"No active email_otp challenge for {email}"
            return raw.decode("utf-8").strip()

    def login(self, email, username, password):
        """Full two-step login (supports TOTP enrollment/verification and Email OTP). Returns an access token."""
        r = self.password_stage(email, username, password).json()
        if r.get("mfa_enrollment_required"):
            tok = r["enroll_token"]
            self.secrets[email] = self.c.post("/api/mfa/totp/begin", headers=hdr(tok)).json()["secret"]
            done = self.c.post("/api/mfa/totp/confirm", headers=hdr(tok),
                               json={"code": self.code(email)}).json()
            self.recovery[email] = done["recovery_codes"]
            return done["access_token"]
        assert r.get("mfa_required"), r
        methods = r.get("methods", [])
        if "totp" in methods and email in self.secrets:
            ok = self.c.post("/api/auth/mfa/totp", headers=hdr(r["mfa_token"]), json={"code": self.code(email)})
        elif "email_otp" in methods:
            ok = self.c.post("/api/auth/mfa/email-otp", headers=hdr(r["mfa_token"]), json={"code": self._email_otp(email)})
        else:
            raise AssertionError(f"Unsupported MFA methods: {methods}")
        assert ok.status_code == 200, ok.text
        return ok.json()["access_token"]

    def admin_token(self):
        self.setup()
        return self.login(ADMIN["email"], ADMIN["username"], ADMIN["password"])

    def make_user(self, adm, role, name):
        pw = TEMP_PW
        r = self.c.post("/api/users", headers=hdr(adm), json={
            "email": f"{name}@acme.com", "username": name, "password": pw, "role": role})
        assert r.status_code == 201, r.text
        return pw

    def full_login(self, adm, role, name):
        """Create user, 2FA enroll, forced password change. Returns a normal working token."""
        temp = self.make_user(adm, role, name)
        tok = self.login(f"{name}@acme.com", name, temp)
        new_pw = NEW_PW
        r = self.c.post("/api/auth/change-password", headers=hdr(tok),
                        json={"current_password": temp, "new_password": new_pw})
        assert r.status_code == 200, r.text
        return r.json()["access_token"]
