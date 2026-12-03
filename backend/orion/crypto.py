"""Encrypts secrets stored in the database (TOTP seeds). Key is derived from SECRET_KEY,
so rotating SECRET_KEY invalidates enrolled authenticator apps (users re-enroll)."""
import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

from orion import config


def _fernet() -> Fernet:
    key = hashlib.sha256(b"orion-mfa-v1|" + config.get_secret_key().encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt(plain: str) -> str:
    return _fernet().encrypt(plain.encode()).decode("ascii")


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise ValueError("Cannot decrypt stored secret (SECRET_KEY changed?).")


def encrypt_secret(plain: str) -> str:
    """Encrypts optional user API secrets with a versioned prefix."""
    clean = (plain or "").strip()
    if not clean:
        return ""
    if clean.startswith("enc::"):
        return clean
    return "enc::" + encrypt(clean)


def decrypt_secret(stored: str | None) -> str:
    """Decrypts 'enc::' prefixed secrets transparently while keeping legacy compatibility."""
    if not stored:
        return ""
    if stored.startswith("enc::"):
        try:
            return decrypt(stored[5:])
        except ValueError:
            return ""
    return stored


def hash_recovery_code(code: str) -> str:
    norm = "".join(ch for ch in code.lower() if ch.isalnum())
    return hmac.new(config.get_secret_key().encode(), norm.encode(), hashlib.sha256).hexdigest()
