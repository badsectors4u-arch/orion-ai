from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from orion import auditing
from orion.api.deps import client_ip, require_permission
from orion.api.schemas import FindingUpdate
from orion.db import get_db
from orion.models import Finding, FindingSighting, Scan, Target, User, utcnow
from orion.scoring import SEVERITIES, empty_counts
from orion.services.nvd_service import get_intel_for_finding, lookup_cve, run_coro_sync, search_cves
from orion.services.poc_screenshots import capture_finding_screenshots

router = APIRouter(prefix="/api/findings", tags=["findings"])
STATUSES = ("open", "solved", "accepted", "false_positive")


def severity_sort(rows):
    return sorted(rows, key=lambda f: (SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9,
                                       -(f.last_seen.timestamp() if f.last_seen else 0)))


def finding_dict(f: Finding) -> dict:
    return {"id": f.id, "target_id": f.target_id, "asset": f.asset, "port": f.port, "severity": f.severity,
            "title": f.title, "description": f.description, "evidence": f.evidence, "remediation": f.remediation,
            "tool": f.tool, "cve": f.cve, "status": f.status, "status_note": f.status_note,
            "status_at": f.status_at, "first_seen": f.first_seen, "last_seen": f.last_seen,
            "last_scan_id": f.last_scan_id}


@router.get("/targets")
def targets_with_counts(user: User = Depends(require_permission("findings:read")), db: Session = Depends(get_db)):
    """The Findings page: every registered target with its open findings by severity."""
    rows = db.execute(select(Finding.target_id, Finding.severity, func.count())
                      .where(Finding.org_id == user.org_id, Finding.status == "open")
                      .group_by(Finding.target_id, Finding.severity)).all()
    counts: dict = {}
    for tid, sev, n in rows:
        counts.setdefault(tid, empty_counts())[sev] = n
    last = dict(db.execute(select(Scan.target_id, func.max(Scan.finished_at))
                           .where(Scan.org_id == user.org_id, Scan.status == "success")
                           .group_by(Scan.target_id)).all())
    out = []
    for t in db.scalars(select(Target).where(Target.org_id == user.org_id).order_by(Target.created_at.desc())).all():
        c = counts.get(t.id, empty_counts())
        out.append({"id": t.id, "kind": t.kind, "value": t.value, "name": t.name, "counts": c,
                    "open_total": sum(c.values()), "last_scan": last.get(t.id)})
    return out


@router.get("")
def list_findings(target_id: str = "", severity: str = "", status: str = "", q: str = "",
                  limit: int = Query(500, ge=1, le=2000),
                  user: User = Depends(require_permission("findings:read")), db: Session = Depends(get_db)):
    query = select(Finding).where(Finding.org_id == user.org_id)
    if target_id:
        query = query.where(Finding.target_id == target_id)
    if severity:
        query = query.where(Finding.severity == severity)
    if status:
        query = query.where(Finding.status == status)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.where(or_(Finding.title.ilike(like), Finding.asset.ilike(like)))
    return [finding_dict(f) for f in severity_sort(db.scalars(query.limit(limit)).all())]


@router.get("/nvd/lookup")
def nvd_cve_lookup(
    cve_id: str = "",
    q: str = "",
    limit: int = Query(6, ge=1, le=12),
    user: User = Depends(require_permission("findings:read")),
):
    """Live lookup against NIST NVD API v2.0, CISA KEV, and FIRST EPSS."""
    cid = (cve_id or "").strip().upper()
    kw = (q or "").strip()
    if cid:
        import re
        if not re.match(r"^CVE-\d{4}-\d{4,7}$", cid):
            raise HTTPException(422, "Invalid CVE identifier format (expected CVE-YYYY-NNNN).")
        item = run_coro_sync(lookup_cve(cid))
        return {"query": cid, "found": bool(item), "item": item, "items": [item] if item else []}
    if kw:
        items = run_coro_sync(search_cves(kw, limit=limit))
        return {"query": kw, "found": len(items) > 0, "item": items[0] if items else None, "items": items}
    raise HTTPException(422, "Provide either cve_id or q parameter.")


@router.get("/{finding_id}")
def get_finding(finding_id: str, user: User = Depends(require_permission("findings:read")),
                db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if f is None or f.org_id != user.org_id:
        raise HTTPException(404, "Finding not found.")
    scans = db.execute(select(Scan.id, Scan.target, Scan.finished_at)
                       .join(FindingSighting, FindingSighting.scan_id == Scan.id)
                       .where(FindingSighting.finding_id == f.id).order_by(Scan.finished_at.desc())).all()
    nvd_intel = run_coro_sync(get_intel_for_finding(f.cve, f.title, f.description))
    return {
        **finding_dict(f),
        "nvd_intel": nvd_intel,
        "seen_in": [{"scan_id": s, "target": t, "finished_at": d} for s, t, d in scans],
    }


@router.get("/{finding_id}/screenshots")
def get_finding_screenshots(
    finding_id: str,
    user: User = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
):
    """Returns 3 visual Proof-of-Concept screenshots captured for this finding."""
    f = db.get(Finding, finding_id)
    if f is None or f.org_id != user.org_id:
        raise HTTPException(404, "Finding not found.")
    shots = run_coro_sync(capture_finding_screenshots(finding_dict(f)))
    return {"finding_id": f.id, "screenshots": shots}


@router.patch("/{finding_id}")
def update_finding(finding_id: str, payload: FindingUpdate, request: Request,
                   user: User = Depends(require_permission("findings:triage")), db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if f is None or f.org_id != user.org_id:
        raise HTTPException(404, "Finding not found.")
    if payload.status not in STATUSES:
        raise HTTPException(422, f"Status must be one of: {', '.join(STATUSES)}.")
    note = payload.note.strip()
    if payload.status in ("accepted", "false_positive") and len(note) < 5:
        raise HTTPException(422, "Add a short note explaining why (at least 5 characters).")
    old = f.status
    f.status, f.status_note, f.status_by, f.status_at = payload.status, note, user.id, utcnow()
    auditing.record(db, "finding.status", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"{f.title} on {f.asset}: {old} -> {payload.status}")
    db.commit()
    return finding_dict(f)
