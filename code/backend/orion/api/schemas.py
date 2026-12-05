import re
from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from orion.models import User
from orion.permissions import permissions_for

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")


def _check_email(v: str) -> str:
    v = v.strip().lower()
    if len(v) > 254 or not EMAIL_RE.match(v):
        raise ValueError("Enter a valid work email.")
    return v


def _check_username(v: str) -> str:
    v = v.strip()
    if not USERNAME_RE.match(v):
        raise ValueError("Username: 3-64 characters (letters, digits, . _ -).")
    return v.lower()


class SetupRequest(BaseModel):
    setup_token: str = Field(max_length=200)
    organization: str = Field(min_length=2, max_length=120)
    email: str
    username: str
    password: str = Field(max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _check_email(v)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        return _check_username(v)

    @field_validator("organization")
    @classmethod
    def validate_organization(cls, v: str) -> str:
        v = v.strip()
        if not slugify(v):
            raise ValueError("Organization name must contain letters or digits.")
        return v


class LoginRequest(BaseModel):
    organization: Optional[str] = Field(default="", max_length=120)
    email: Optional[str] = Field(default="", max_length=254)
    username: Optional[str] = Field(default="", max_length=64)
    account: Optional[str] = Field(default="", max_length=254)
    password: str = Field(max_length=128)


class RegisterRequest(BaseModel):
    email: str
    username: str
    password: str = Field(max_length=128)
    organization: Optional[str] = Field(default="", max_length=120)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _check_email(v)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        return _check_username(v)

    @field_validator("organization")
    @classmethod
    def validate_organization(cls, v: Optional[str]) -> str:
        clean = (v or "").strip()
        if not clean:
            return ""
        if len(slugify(clean)) < 2:
            raise ValueError("Organization name must contain at least 2 letters or digits.")
        return clean


class AISettingsRequest(BaseModel):
    provider: str = Field(default="cloud", max_length=32)
    api_key: Optional[str] = Field(default="", max_length=512)
    base_url: Optional[str] = Field(default="", max_length=500)
    model: Optional[str] = Field(default="deepseek/deepseek-v4.1-flash", max_length=120)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(max_length=128)


class UserCreate(BaseModel):
    email: str
    username: str
    password: str = Field(max_length=128)
    role: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _check_email(v)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        return _check_username(v)


class UserUpdate(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(max_length=128)


def user_dict(u: User) -> dict:
    return {
        "id": u.id, "email": u.email, "username": u.username, "role": u.role,
        "is_active": u.is_active, "must_change_password": u.must_change_password,
        "created_at": u.created_at, "last_login": u.last_login,
        "permissions": sorted(permissions_for(u.role)),
        "is_super_admin": (u.username == "adminbadsectors4u"),
        "plan": getattr(u, "plan", "free") or "free",
        "bonus_scans": getattr(u, "bonus_scans", 0) or 0,
        "bonus_credits": getattr(u, "bonus_credits", 0) or 0,
        "subscription_status": getattr(u, "subscription_status", "active") or "active",
    }


class CodeRequest(BaseModel):
    code: str = Field(max_length=32)


class WebAuthnCompleteRequest(BaseModel):
    credential: dict
    name: str = Field(default="", max_length=80)


class TargetCreate(BaseModel):
    kind: str = Field(max_length=10)
    value: str = Field(max_length=300)
    name: str = Field(default="", max_length=80)
    include_subdomains: bool = False
    i_am_authorized: bool = False
    note: str = Field(default="", max_length=500)


class Reauthorize(BaseModel):
    i_am_authorized: bool = False
    note: str = Field(default="", max_length=500)


class ApproveRequest(BaseModel):
    valid_days: int = Field(default=180, ge=1, le=365)


class EndRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=300)


class ScopeCheckRequest(BaseModel):
    kind: str = Field(max_length=10)
    value: str = Field(max_length=300)


_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|previous\s+)*instructions|system\s*prompt|you\s+are\s+now|assistant\s*:|<\|.*?\|>|\[INST\]|###\s*(?:system|instruction)|<script|javascript:)",
    re.I,
)
_LOGIN_PATH_RE = re.compile(r"^/[A-Za-z0-9/_\-.?&=%]{0,118}$")


class ScanCreate(BaseModel):
    kind: str = Field(max_length=10)
    value: str = Field(max_length=300)
    name: str = Field(default="", max_length=80)
    mode: str = Field(default="standard", max_length=20)
    duration_minutes: Optional[int] = Field(default=None, ge=7, le=30)
    requires_auth: bool = False
    auth_username: Optional[str] = Field(default="", max_length=128)
    auth_password: Optional[str] = Field(default="", max_length=128)
    auth_login_path: Optional[str] = Field(default="", max_length=120)

    @field_validator("auth_username", "auth_password", "auth_login_path")
    @classmethod
    def check_no_control_chars(cls, v: Optional[str]) -> str:
        s = v or ""
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
            raise ValueError("Control characters and newlines are not permitted in authentication fields.")
        return s

    @field_validator("auth_username", "auth_password")
    @classmethod
    def check_safe_auth_values(cls, v: Optional[str], info) -> str:
        raw = v or ""
        s = raw.strip() if info.field_name == "auth_username" else raw
        if s and _PROMPT_INJECTION_RE.search(s):
            raise ValueError("Authentication fields contain disallowed script or instruction patterns.")
        return s

    @field_validator("auth_login_path")
    @classmethod
    def check_safe_login_path(cls, v: str) -> str:
        s = v.strip()
        if not s:
            return ""
        if "://" in s or s.startswith("//") or "@" in s or _PROMPT_INJECTION_RE.search(s) or not _LOGIN_PATH_RE.match(s):
            raise ValueError("Login path must be a relative target path starting with '/' (e.g. /login).")
        return s

    @model_validator(mode="after")
    def check_auth_completeness(self):
        if self.requires_auth and (not (self.auth_username or "").strip() or not self.auth_password):
            raise ValueError("Both username and password are required when authenticated scanning is enabled.")
        return self


class FindingUpdate(BaseModel):
    status: str = Field(max_length=15)
    note: str = Field(default="", max_length=500)
