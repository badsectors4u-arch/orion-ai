from sqlalchemy.orm import Session

from orion.models import AuditLog


def record(db: Session, action: str, *, org_id=None, user_id=None, detail: str = "", ip: str = "") -> None:
    """Adds an audit entry to the current transaction (caller commits). Never pass secrets in detail."""
    db.add(AuditLog(org_id=org_id, user_id=user_id, action=action, detail=detail[:500], ip=ip[:64]))
