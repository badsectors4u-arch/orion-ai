"""
Orion Security Platform — Scan Comparison (Diff) Route.

Endpoint:
  GET /api/scans/compare?scan_a={id}&scan_b={id}
  Calculates resolved, new, and persistent vulnerabilities between two historical scans
  and produces a quantitative security score improvement metric.
"""
from __future__ import annotations

from typing import Dict, List, Tuple
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from orion.api.deps import require_permission
from orion.models.database import Finding, FindingSighting, Scan, User, Vulnerability, get_db
from orion.models.schemas import ScanDiffResult, VulnerabilityItem

router = APIRouter(prefix="/api/scans", tags=["Scan Comparison"])


def _load_scan_vulns(db: Session, scan: Scan) -> List[VulnerabilityItem]:
    if scan.vulnerabilities:
        return [
            VulnerabilityItem(
                id=str(v.id),
                title=v.title,
                severity=v.severity,  # type: ignore
                service=v.service or "http",
                port=v.port,
                cve_id=v.cve_id,
                cvss_score=v.cvss_score,
                description=v.description or "",
                remediation_steps=v.remediation_steps or [],
            )
            for v in scan.vulnerabilities
        ]
    findings = (
        db.query(Finding)
        .join(FindingSighting, FindingSighting.finding_id == Finding.id)
        .filter(FindingSighting.scan_id == scan.id)
        .all()
    )
    return [
        VulnerabilityItem(
            id=str(f.id),
            title=f.title,
            severity=f.severity,  # type: ignore
            service=f.tool or "orion",
            port=f.port,
            cve_id=f.cve,
            cvss_score=None,
            description=f.description or "",
            remediation_steps=[s for s in (f.remediation or "").splitlines() if s.strip()],
        )
        for f in findings
    ]


def _item_key(v: VulnerabilityItem) -> Tuple[str, int, str]:
    """Generates a stable comparison fingerprint for a finding/vulnerability."""
    return (
        v.title.strip().lower(),
        v.port or 0,
        (v.service or "http").strip().lower(),
    )


@router.get("/compare", response_model=ScanDiffResult)
def compare_scans(
    scan_a: str = Query(..., description="Baseline historical scan ID (Scan A)"),
    scan_b: str = Query(..., description="Target or follow-up scan ID (Scan B)"),
    current_user: User = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
):
    """
    Compares two completed scans against the same target:
    - Resolved: Vulnerabilities present in Scan A but remediated in Scan B.
    - New: Vulnerabilities introduced in Scan B not present in Scan A.
    - Persistent: Vulnerabilities still open across both scans.
    - Improvement Score: Net percentage change in security posture.
    """
    if scan_a == scan_b:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot compare a scan with itself. Please select two distinct scans.",
        )

    # 1. Fetch both scans and verify ownership
    scan_1 = (
        db.query(Scan)
        .filter(Scan.id == scan_a, Scan.org_id == current_user.org_id)
        .first()
    )
    scan_2 = (
        db.query(Scan)
        .filter(Scan.id == scan_b, Scan.org_id == current_user.org_id)
        .first()
    )

    if not scan_1:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Baseline scan '{scan_a}' not found or access denied.",
        )
    if not scan_2:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Comparison scan '{scan_b}' not found or access denied.",
        )

    # 2. Both scans should be completed
    if scan_1.status not in ("completed", "success") or scan_2.status not in ("completed", "success"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Both scans must be in 'completed' or 'success' status to perform a diff comparison.",
        )

    # 3. Both scans should target the same host
    if scan_1.target_url.strip().lower() != scan_2.target_url.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot compare scans of different targets ('{scan_1.target_url}' vs '{scan_2.target_url}').",
        )

    # 4. Map vulnerabilities/findings by composite key
    items_a = _load_scan_vulns(db, scan_1)
    items_b = _load_scan_vulns(db, scan_2)
    map_a: Dict[Tuple[str, int, str], VulnerabilityItem] = {_item_key(v): v for v in items_a}
    map_b: Dict[Tuple[str, int, str], VulnerabilityItem] = {_item_key(v): v for v in items_b}

    resolved_keys = set(map_a.keys()) - set(map_b.keys())
    new_keys = set(map_b.keys()) - set(map_a.keys())
    persistent_keys = set(map_a.keys()) & set(map_b.keys())

    resolved_items = [map_a[k] for k in resolved_keys]
    new_items = [map_b[k] for k in new_keys]
    persistent_items = [map_b[k] for k in persistent_keys]

    # 5. Security score improvement formula:
    # ((resolved - new) / max(all_a, 1)) * 100
    total_a = len(items_a)
    denominator = max(total_a, 1)
    net_improvement = ((len(resolved_items) - len(new_items)) / denominator) * 100.0
    # Round to 1 decimal place
    security_score_improvement = round(net_improvement, 1)

    return ScanDiffResult(
        scan_a_id=str(scan_1.id),
        scan_b_id=str(scan_2.id),
        target_url=scan_1.target_url,
        resolved_vulnerabilities=resolved_items,
        new_vulnerabilities=new_items,
        persistent_vulnerabilities=persistent_items,
        security_score_improvement=security_score_improvement,
    )

