from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from orion.api.deps import require_permission
from orion.db import get_db
from orion.models import Asset, User

router = APIRouter(prefix="/api/assets", tags=["assets"])


@router.get("")
def list_assets(q: str = "", device_type: str = "", limit: int = Query(500, ge=1, le=2000),
                user: User = Depends(require_permission("assets:read")), db: Session = Depends(get_db)):
    query = select(Asset).where(Asset.org_id == user.org_id)
    if device_type:
        query = query.where(Asset.device_type == device_type)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.where(or_(Asset.ip.ilike(like), Asset.hostname.ilike(like), Asset.vendor.ilike(like)))
    rows = db.scalars(query.order_by(Asset.last_seen.desc()).limit(limit)).all()
    return [{"id": a.id, "ip": a.ip, "hostname": a.hostname, "device_type": a.device_type, "os": a.os,
             "vendor": a.vendor, "mac": a.mac, "open_ports": a.open_ports, "first_seen": a.first_seen,
             "last_seen": a.last_seen, "target_id": a.target_id} for a in rows]
