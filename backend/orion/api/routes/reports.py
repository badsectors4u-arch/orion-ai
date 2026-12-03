from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from orion import auditing, report
from orion.api.deps import client_ip, require_permission
from orion.api.routes.findings import finding_dict, severity_sort
from orion.api.routes.scans import TERMINAL, get_scan, usernames
from orion.db import get_db
from orion.models import Finding, FindingSighting, Organization, Target, User, utcnow

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _context(db: Session, user: User, scan_id: str) -> dict:
    scan = get_scan(db, scan_id, user.org_id)
    if scan.status not in TERMINAL:
        raise HTTPException(409, "The scan has not finished yet.")
    names = usernames(db, user.org_id)
    rows = db.scalars(select(Finding).join(FindingSighting, FindingSighting.finding_id == Finding.id)
                      .where(FindingSighting.scan_id == scan.id)).all()
    target = db.get(Target, scan.target_id) if scan.target_id else None
    org = db.get(Organization, user.org_id)
    return {
        "org_name": org.name if org else "", "generated_at": utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "findings": [finding_dict(f) for f in severity_sort(rows)], "hosts": scan.hosts or [],
        "scan": {"id": scan.id, "target": scan.target, "kind": scan.kind, "status": scan.status, "score": scan.score,
                 "started_at": scan.started_at, "finished_at": scan.finished_at, "plan": scan.plan,
                 "created_by": names.get(scan.created_by, ""), "approved_by": names.get(scan.approved_by or "", "")},
        "authorization": None if target is None else {
            "value": target.value, "attested_by": names.get(target.attested_by, ""), "attested_at": target.attested_at,
            "approval_basis": target.approval_basis, "attestation_note": target.attestation_note},
    }


@router.get("/{scan_id}/html")
def report_html(scan_id: str, request: Request, user: User = Depends(require_permission("reports:read")),
                db: Session = Depends(get_db)):
    ctx = _context(db, user, scan_id)
    auditing.record(db, "report.generated", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"html {ctx['scan']['target']}")
    db.commit()
    return HTMLResponse(report.render_html(ctx), headers={
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'", "X-Content-Type-Options": "nosniff"})


@router.get("/{scan_id}/csv")
def report_csv(scan_id: str, request: Request, user: User = Depends(require_permission("reports:read")),
               db: Session = Depends(get_db)):
    ctx = _context(db, user, scan_id)
    auditing.record(db, "report.generated", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"csv {ctx['scan']['target']}")
    db.commit()
    return Response(report.render_csv(ctx["findings"]), media_type="text/csv", headers={
        "Content-Disposition": f'attachment; filename="orion-findings-{scan_id[:8]}.csv"'})
