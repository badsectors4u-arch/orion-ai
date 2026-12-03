"""The authorization gate. Every scan request (now and in the scan engine later) must pass
`authorize_scan` before anything touches the network. There is no other way to get permission."""
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from orion.gate_logic import (ATTESTATION_TEXT, DEFAULT_VALID_DAYS, MIN_PUBLIC_NOTE, Decision,  # noqa: F401
                              aware, decide, effective_status, initial_status)
from orion.models import Target, utcnow


def grant(t: Target, user_id: str, basis: str, valid_days: int = DEFAULT_VALID_DAYS) -> None:
    now = utcnow()
    t.status = "approved"
    t.approved_by = user_id
    t.approved_at = now
    t.approval_basis = basis
    t.expires_at = now + timedelta(days=valid_days)
    t.ended_by = None
    t.ended_at = None
    t.ended_reason = ""


def authorize_scan(db: Session, org_id: str, kind: str, raw: str, now: Optional[datetime] = None) -> Decision:
    targets = db.scalars(select(Target).where(Target.org_id == org_id)).all()
    return decide(targets, kind, raw, now)
