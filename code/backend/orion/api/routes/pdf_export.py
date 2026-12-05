"""
Orion Security Platform — Executive PDF Export Route.

Endpoint:
  GET /api/scans/{scan_id}/pdf
  Generates and streams an executive-ready security penetration test assessment report
  complete with branded color coding, risk metrics, and 4-section vulnerability dossiers.
"""
from __future__ import annotations

import io
import logging
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from orion.api.deps import require_permission
from orion.models.database import Scan, User, get_db
from orion.services.pdf_generator import generate_pdf_report

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scans", tags=["Report Export"])


@router.get("/{scan_id}/pdf")
async def export_scan_pdf(
    scan_id: str,
    current_user: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
):
    """
    Exports a completed or running scan as a high-fidelity executive PDF assessment report.
    Includes CVSS scores, remediation code, attack chains, and executive risk metrics.
    """
    scan = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.org_id == current_user.org_id)
        .first()
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan session '{scan_id}' not found or access denied.",
        )

    # Format findings dictionary for Member 3's PDF engine
    vuln_list = []
    vulns = getattr(scan, "vulnerabilities", [])
    if not vulns:
        from orion.models import Finding, FindingSighting
        findings = db.query(Finding).join(FindingSighting, FindingSighting.finding_id == Finding.id).filter(FindingSighting.scan_id == scan.id).all()
        for f in findings:
            vuln_list.append({
                "id": str(f.id),
                "title": f.title,
                "severity": f.severity,
                "service": "http",
                "port": f.port,
                "cve_id": f.cve,
                "cvss_score": None,
                "description": f.description,
                "remediation_steps": [f.remediation] if f.remediation else [],
            })
    else:
        for v in vulns:
            vuln_list.append({
                "id": str(v.id),
                "title": v.title,
                "severity": v.severity,
                "service": getattr(v, "service", "http"),
                "port": getattr(v, "port", None),
                "cve_id": getattr(v, "cve_id", None),
                "cvss_score": getattr(v, "cvss_score", None),
                "description": getattr(v, "description", ""),
                "remediation_steps": getattr(v, "remediation_steps", []) or [],
            })

    raw_res = scan.raw_results if isinstance(scan.raw_results, dict) else {}
    tools_used = raw_res.get("tools_used") or [st.get("tool", "orion") for st in (scan.plan or {}).get("steps", [])] or ["Nmap", "Katana", "Nuclei", "SQLMap", "AI Deep Hunter"]
    ai_dict = scan.ai_analysis if isinstance(scan.ai_analysis, dict) else {}
    risk_val = scan.risk_score if scan.risk_score is not None else max(0.0, float(100 - (scan.score or 100)))

    scan_dict: Dict[str, Any] = {
        "id": str(scan.id),
        "target_url": scan.target,
        "status": scan.status,
        "scan_type": scan.kind,
        "plan": scan.plan,
        "tools_used": list(dict.fromkeys(tools_used)),
        "risk_score": risk_val,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "completed_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "ai_analysis": ai_dict,
        "vulnerabilities": vuln_list,
        "attack_graph": scan.attack_graph or {},
    }

    try:
        pdf_bytes = await generate_pdf_report(scan_dict, scan.target)
        filename = f"orion_report_{str(scan.id)[:8]}.pdf"

        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(len(pdf_bytes)),
            },
        )
    except Exception as exc:
        logger.error("Error generating PDF report for scan %s: %s", scan_id, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to generate assessment PDF report.",
        )

