"""RFC 6238 TOTP (SHA-1, 6 digits, 30 s) using only the standard library."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

STEP = 30


def _now() -> float:  # replaced by a fake clock in tests
    return time.time()


def generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


def code_at(secret: str, timestamp: float, digits: int = 6) -> str:
    return _hotp(secret, int(timestamp // STEP), digits)


def verify(secret: str, code: str, *, last_step: int = 0, window: int = 1) -> Optional[int]:
    """Returns the matched time step, or None. Steps <= last_step are rejected (no replay)."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != 6:
        return None
    current = int(_now() // STEP)
    for step in range(current - window, current + window + 1):
        if step > last_step and hmac.compare_digest(_hotp(secret, step), code):
            return step
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "Orion") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period={STEP}")
