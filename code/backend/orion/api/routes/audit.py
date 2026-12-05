from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from orion.api.deps import require_permission
from orion.db import get_db
from orion.models import AuditLog, User

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def list_audit(limit: int = Query(100, ge=1, le=500),
               user: User = Depends(require_permission("audit:read")), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditLog).where(AuditLog.org_id == user.org_id)
                      .order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [{"id": r.id, "action": r.action, "user_id": r.user_id, "detail": r.detail,
             "ip": r.ip, "created_at": r.created_at} for r in rows]
