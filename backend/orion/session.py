from sqlalchemy.orm import Session

from orion import auditing, lockout
from orion.api.schemas import user_dict
from orion.models import Organization, User, utcnow
from orion.security import create_access_token


def complete_login(db: Session, user: User, ip: str, method: str) -> dict:
    """Called only after BOTH factors passed: issues the real session token."""
    from orion.api.routes.platform import get_platform_settings

    lockout.clear(user)
    user.last_login = utcnow()
    auditing.record(db, "login.success", org_id=user.org_id, user_id=user.id, detail=f"2fa:{method}", ip=ip)
    db.commit()
    org = db.get(Organization, user.org_id)
    session_mins = int(get_platform_settings(db).get("session_timeout_minutes", 10080))
    return {
        "access_token": create_access_token(user, amr=f"pwd+{method}", minutes=session_mins),
        "token_type": "bearer",
        "organization": org.name if org else "",
        "must_change_password": user.must_change_password,
        "user": user_dict(user),
    }
