import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt

from orion import config

ALGORITHM = "HS256"


def _prep(password: str) -> bytes:
    # SHA-256 first so bcrypt's 72-byte limit never silently truncates a long password
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prep(password), bcrypt.gensalt(rounds=config.bcrypt_rounds())).decode("ascii")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(_prep(password), hashed.encode("ascii"))
    except ValueError:
        return False


# Verified against when the account doesn't exist, so timing doesn't reveal valid accounts
DUMMY_HASH = hash_password("orion-dummy-password-for-timing")


def create_token(user, typ: str, minutes: int, **extra) -> str:
    """typ: access (full session) | mfa (password ok, 2FA pending) | enroll (password ok, must enroll 2FA)."""
    now = datetime.now(timezone.utc)
    payload = {
        "typ": typ, "sub": user.id, "org": user.org_id, "tv": user.token_version,
        "iat": now, "exp": now + timedelta(minutes=minutes), **extra,
    }
    return jwt.encode(payload, config.get_secret_key(), algorithm=ALGORITHM)


def create_access_token(user, amr: str = "", minutes: Optional[int] = None) -> str:
    ttl = max(5, int(minutes)) if minutes is not None else config.token_minutes()
    return create_token(user, "access", ttl, amr=amr)


def create_mfa_token(user) -> str:
    return create_token(user, "mfa", 5)


def create_enroll_token(user) -> str:
    return create_token(user, "enroll", 15)


def decode_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, config.get_secret_key(), algorithms=[ALGORITHM],
                          options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        return None


def decode_access_token(token: str) -> Optional[dict]:
    return decode_token(token)
