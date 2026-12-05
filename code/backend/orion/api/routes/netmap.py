from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from orion import netmap
from orion.api.deps import require_permission
from orion.api.routes.scans import get_scan
from orion.db import get_db
from orion.models import Finding, Scan, User
from orion.scoring import SEVERITIES

router = APIRouter(prefix="/api/network-map", tags=["network-map"])


@router.get("")
def list_networks(user: User = Depends(require_permission("network:read")), db: Session = Depends(get_db)):
    """One square per scanned network: the most recent successful network scan of each target."""
    rows = db.scalars(select(Scan).where(Scan.org_id == user.org_id, Scan.kind == "network", Scan.status == "success")
                      .order_by(Scan.finished_at.desc()).limit(300)).all()
    seen, out = set(), []
    for s in rows:
        if s.target in seen:
            continue
        seen.add(s.target)
        out.append({"scan_id": s.id, "target": s.target, "name": s.name, "finished_at": s.finished_at,
                    "host_count": s.host_count, "finding_counts": s.finding_counts or {}, "score": s.score})
    return out


@router.get("/{scan_id}")
def get_map(scan_id: str, user: User = Depends(require_permission("network:read")), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id, user.org_id)
    if scan.kind != "network":
        raise HTTPException(404, "Only network scans have a map.")
    graph = netmap.build_map(scan.hosts or [], scan.target)
    ips = [n["ip"] for n in graph["nodes"] if n["ip"]]
    worst, counts = {}, {}
    if ips:
        for f in db.scalars(select(Finding).where(Finding.org_id == user.org_id, Finding.status == "open",
                                                  Finding.asset.in_(ips))).all():
            counts[f.asset] = counts.get(f.asset, 0) + 1
            if f.asset not in worst or SEVERITIES.index(f.severity) < SEVERITIES.index(worst[f.asset]):
                worst[f.asset] = f.severity
    for n in graph["nodes"]:
        n["worst_severity"], n["open_findings"] = worst.get(n["ip"]), counts.get(n["ip"], 0)
    return {**graph, "scan": {"id": scan.id, "target": scan.target, "name": scan.name,
                              "finished_at": scan.finished_at, "score": scan.score}}
