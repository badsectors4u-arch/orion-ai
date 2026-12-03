"""
Orion Security Platform — AI Security Copilot & Chatbot Route.

Endpoint:
  POST /api/ai/chat
  Interactive AI Security Analyst answering vulnerability inquiries, remediation strategies,
  and attack vectors grounded in real-time scan context.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from orion.ai.analyst import chat, get_sanitizer
from orion.ai.universal_ai_adapter import UniversalAIAdapter
from orion.api.deps import require_permission
from orion.models.database import Scan, User, get_db
from orion.models.schemas import ChatRequest, ChatResponse
from orion.ratelimit import rate_limit_dep

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/ai", tags=["AI Security Copilot"])


def _build_scan_context(scan: Scan, db: Optional[Session] = None) -> Dict[str, Any]:
    """Serializes scan findings and targets into an LLM-digestible context window."""
    vulns_summary = []
    vulns = getattr(scan, "vulnerabilities", [])
    if not vulns and db:
        from orion.models import Finding, FindingSighting
        findings = db.query(Finding).join(FindingSighting, FindingSighting.finding_id == Finding.id).filter(FindingSighting.scan_id == scan.id).all()
        for f in findings[:15]:
            vulns_summary.append({
                "title": f.title,
                "severity": f.severity,
                "service": "http",
                "port": f.port,
                "cve_id": f.cve,
                "cvss_score": None,
            })
        total_vulns = len(findings)
    else:
        for v in vulns[:15]:
            vulns_summary.append({
                "title": v.title,
                "severity": v.severity,
                "service": getattr(v, "service", "http"),
                "port": getattr(v, "port", None),
                "cve_id": getattr(v, "cve_id", None),
                "cvss_score": getattr(v, "cvss_score", None),
            })
        total_vulns = len(vulns)

    return {
        "target": getattr(scan, "target", getattr(scan, "target_url", "")),
        "scan_id": str(scan.id),
        "scan_type": getattr(scan, "kind", getattr(scan, "scan_type", "full")),
        "risk_score": getattr(scan, "risk_score", None),
        "total_vulnerabilities": total_vulns,
        "vulnerabilities": vulns_summary,
    }


@router.post("/chat", response_model=ChatResponse, dependencies=[Depends(rate_limit_dep("ai_chat", limit=25, window_seconds=60))])
async def security_copilot_chat(
    payload: ChatRequest,
    current_user: User = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
):
    """
    Submits a user inquiry to the Orion AI Security Copilot.
    - Grounded in active scan findings when scan_id is provided.
    - Uses user-configured AI provider (BYOK / OpenRouter / Ollama) or default system adapter.
    - Provides structured remediation advice, bullet takeaways, and authoritative references.
    """
    scan_context: Dict[str, Any] = {}
    scan_id_key = payload.scan_id or "default"

    if payload.scan_id:
        scan = (
            db.query(Scan)
            .filter(Scan.id == payload.scan_id, Scan.org_id == current_user.org_id)
            .first()
        )
        if not scan:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Scan session '{payload.scan_id}' not found or access denied.",
            )
        scan_context = _build_scan_context(scan, db)

    # Prepare user-specific AI adapter if custom settings configured
    adapter: Optional[UniversalAIAdapter] = None
    if current_user.ai_provider:
        adapter = UniversalAIAdapter({
            "provider": current_user.ai_provider,
            "api_key": current_user.ai_api_key,
            "base_url": current_user.ai_base_url,
            "model": current_user.ai_model,
        })

    sanitizer = get_sanitizer(scan_id_key)

    try:
        reply = await chat(
            user_message=payload.message,
            scan_context=scan_context,
            sanitizer=sanitizer,
            history=payload.history,
            ai_adapter=adapter,
        )

        return ChatResponse(
            answer=reply.answer,
            key_points=reply.key_points,
            severity=reply.severity,
            suggestions=reply.suggestions,
            references=reply.references,
        )
    except Exception as exc:
        logger.error("Error executing AI security copilot chat: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="AI Copilot could not process your request right now. Please try again.",
        )

