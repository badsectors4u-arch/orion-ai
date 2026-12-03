import re
from typing import Optional

from pydantic import BaseModel, Field, field_validator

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


class ScanCreate(BaseModel):
    kind: str = Field(max_length=10)
    value: str = Field(max_length=300)
    name: str = Field(default="", max_length=80)
    mode: str = Field(default="standard", max_length=20)
    duration_minutes: Optional[int] = Field(default=None, ge=7, le=30)


class FindingUpdate(BaseModel):
    status: str = Field(max_length=15)
    note: str = Field(default="", max_length=500)
