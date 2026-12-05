from typing import Optional
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from orion import config
from orion.db import get_db
from orion.models import User
from orion.permissions import has_permission
from orion.security import decode_token

bearer = HTTPBearer(auto_error=False)


def _unauthorized() -> HTTPException:
    return HTTPException(401, "Not authenticated.", headers={"WWW-Authenticate": "Bearer"})


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    # Only trust proxy-injected X-Real-IP when arriving via Nginx / trusted reverse proxy
    if peer in config.trusted_proxy_ips() or peer == "testclient":
        hdr = (request.headers.get("x-real-ip") or "").strip()
        if hdr:
            return hdr
    return peer


def _user_from_token(creds, db: Session, allowed: tuple):
    if creds is None:
        raise _unauthorized()
    payload = decode_token(creds.credentials)
    if not payload or payload.get("typ") not in allowed:
        raise _unauthorized()
    user = db.get(User, payload["sub"])
    if (user is None or not user.is_active
            or user.token_version != payload.get("tv") or user.org_id != payload.get("org")):
        raise _unauthorized()
    return user, payload["typ"]


def get_current_user(creds: HTTPAuthorizationCredentials = Depends(bearer),
                     db: Session = Depends(get_db)) -> User:
    """Full session only: a password-only token is NOT enough to use the API."""
    return _user_from_token(creds, db, ("access",))[0]


def require_active_user(user: User = Depends(get_current_user)) -> User:
    """Authenticated full user who has completed any required temporary password change."""
    if user.must_change_password:
        raise HTTPException(403, "Password change required.")
    return user


def get_current_user_optional(creds: HTTPAuthorizationCredentials = Depends(bearer),
                             db: Session = Depends(get_db)) -> Optional[User]:
    """Returns the authenticated user if token is valid, otherwise None."""
    if creds is None:
        return None
    try:
        user, _ = _user_from_token(creds, db, ("access",))
        return user
    except Exception:
        return None


def get_mfa_user(creds: HTTPAuthorizationCredentials = Depends(bearer),
                 db: Session = Depends(get_db)) -> User:
    return _user_from_token(creds, db, ("mfa",))[0]


def get_enrolling_user(creds: HTTPAuthorizationCredentials = Depends(bearer),
                       db: Session = Depends(get_db)):
    """(user, token_type) for 2FA enrollment: first-time enrollees use an 'enroll' token."""
    return _user_from_token(creds, db, ("enroll", "access"))


def require_permission(permission: str):
    """Backend enforcement: hiding a button in the UI is never the only protection."""
    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.must_change_password:
            raise HTTPException(403, "Password change required.")
        if not has_permission(user.role, permission):
            raise HTTPException(403, "You do not have permission to do this.")
        return user
    return dependency
