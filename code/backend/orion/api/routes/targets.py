from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from orion import auditing, gate, scope
from orion.api.deps import client_ip, require_permission
from orion.api.routes.scans import usernames
from orion.api.schemas import ApproveRequest, EndRequest, Reauthorize, ScopeCheckRequest, TargetCreate
from orion.db import get_db
from orion.models import Target, User, utcnow
from orion.permissions import has_permission

router = APIRouter(prefix="/api/targets", tags=["targets"])
can_read = require_permission("targets:read")
can_manage = require_permission("targets:manage")
can_approve = require_permission("targets:approve")


def target_dict(t: Target, names: dict = None) -> dict:
    names = names or {}
    return {
        "id": t.id, "kind": t.kind, "value": t.value, "name": t.name,
        "include_subdomains": t.include_subdomains, "scope_class": t.scope_class,
        "status": gate.effective_status(t), "approval_basis": t.approval_basis,
        "attested_by": t.attested_by, "attested_by_name": names.get(t.attested_by, ""), "attested_at": t.attested_at,
        "attestation_note": t.attestation_note, "approved_by": t.approved_by,
        "approved_by_name": names.get(t.approved_by or "", ""),
        "approved_at": t.approved_at, "expires_at": t.expires_at,
        "ended_reason": t.ended_reason, "created_at": t.created_at,
    }


def _get(db: Session, target_id: str, org_id: str) -> Target:
    t = db.get(Target, target_id)
    if t is None or t.org_id != org_id:
        raise HTTPException(404, "Target not found.")
    return t


def _check_attestation(confirmed: bool, note: str, scope_class: str) -> str:
    if not confirmed:
        raise HTTPException(422, "You must confirm that you are authorized to test this target.")
    note = note.strip()
    if scope_class == "public" and len(note) < gate.MIN_PUBLIC_NOTE:
        raise HTTPException(422, f"For a public target, explain how you are authorized "
                                 f"(at least {gate.MIN_PUBLIC_NOTE} characters, e.g. contract or ticket reference).")
    return note


def _attest(t: Target, user: User, note: str) -> None:
    t.attested_by = user.id
    t.attested_at = utcnow()
    t.attestation_text = gate.ATTESTATION_TEXT
    t.attestation_note = note
    status, basis = gate.initial_status(t.scope_class, user.role)
    if status == "approved":
        gate.grant(t, user.id, basis)
    else:
        t.status = "pending"
        t.approved_by = t.approved_at = t.approval_basis = t.expires_at = None
        t.ended_by = t.ended_at = None
        t.ended_reason = ""


@router.get("")
def list_targets(user: User = Depends(can_read), db: Session = Depends(get_db)):
    rows = db.scalars(select(Target).where(Target.org_id == user.org_id).order_by(Target.created_at.desc())).all()
    names = usernames(db, user.org_id)
    return [target_dict(t, names) for t in rows]


@router.post("/check-scope")
def check_scope(payload: ScopeCheckRequest, user: User = Depends(can_read), db: Session = Depends(get_db)):
    """Used by the New Scan window before enabling the Start button."""
    return gate.authorize_scan(db, user.org_id, payload.kind, payload.value).as_dict()


@router.get("/{target_id}")
def get_target(target_id: str, user: User = Depends(can_read), db: Session = Depends(get_db)):
    return target_dict(_get(db, target_id, user.org_id), usernames(db, user.org_id))


@router.post("", status_code=201)
def create_target(payload: TargetCreate, request: Request,
                  user: User = Depends(can_manage), db: Session = Depends(get_db)):
    try:
        parsed = scope.parse_target(payload.kind, payload.value, payload.include_subdomains)
    except scope.ScopeError as exc:
        raise HTTPException(422, str(exc))
    note = _check_attestation(payload.i_am_authorized, payload.note, parsed.scope_class)

    existing = db.scalar(select(Target).where(
        Target.org_id == user.org_id, Target.kind == parsed.kind, Target.value == parsed.value))
    if existing is not None:
        raise HTTPException(409, f"This target is already registered (status: {gate.effective_status(existing)}). "
                                 "Use re-authorize if it expired or was revoked.")
    t = Target(org_id=user.org_id, kind=parsed.kind, value=parsed.value,
               name=payload.name.strip(), include_subdomains=parsed.include_subdomains,
               scope_class=parsed.scope_class, status="pending",
               attested_by=user.id, attestation_text=gate.ATTESTATION_TEXT, attestation_note=note)
    _attest(t, user, note)
    db.add(t)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This target is already registered.")
    auditing.record(db, "target.created", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"{t.kind}:{t.value} [{t.scope_class}] -> {t.status} ({t.approval_basis or 'awaiting admin'})")
    db.commit()
    return target_dict(t, usernames(db, user.org_id))


@router.post("/{target_id}/reauthorize")
def reauthorize(target_id: str, payload: Reauthorize, request: Request,
                user: User = Depends(can_manage), db: Session = Depends(get_db)):
    t = _get(db, target_id, user.org_id)
    state = gate.effective_status(t)
    if state in ("pending", "approved"):
        raise HTTPException(409, f"This target is already {state}.")
    if state in ("revoked", "rejected") and not has_permission(user.role, "targets:approve"):
        raise HTTPException(403, f"Only an Admin can re-authorize a {state} target.")
    note = _check_attestation(payload.i_am_authorized, payload.note, t.scope_class)
    _attest(t, user, note)
    auditing.record(db, "target.reauthorized", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"{t.kind}:{t.value} was {state} -> {t.status}")
    db.commit()
    return target_dict(t, usernames(db, user.org_id))


@router.post("/{target_id}/approve")
def approve(target_id: str, payload: ApproveRequest, request: Request,
            admin: User = Depends(can_approve), db: Session = Depends(get_db)):
    t = _get(db, target_id, admin.org_id)
    if gate.effective_status(t) != "pending":
        raise HTTPException(409, "Only a pending target can be approved.")
    gate.grant(t, admin.id, "admin", payload.valid_days)
    auditing.record(db, "target.approved", org_id=admin.org_id, user_id=admin.id, ip=client_ip(request),
                    detail=f"{t.kind}:{t.value} for {payload.valid_days} days")
    db.commit()
    return target_dict(t, usernames(db, admin.org_id))


def _end(t: Target, admin: User, status: str, reason: str) -> None:
    t.status = status
    t.ended_by = admin.id
    t.ended_at = utcnow()
    t.ended_reason = reason.strip()


@router.post("/{target_id}/reject")
def reject(target_id: str, payload: EndRequest, request: Request,
           admin: User = Depends(can_approve), db: Session = Depends(get_db)):
    t = _get(db, target_id, admin.org_id)
    if gate.effective_status(t) != "pending":
        raise HTTPException(409, "Only a pending target can be rejected.")
    _end(t, admin, "rejected", payload.reason)
    auditing.record(db, "target.rejected", org_id=admin.org_id, user_id=admin.id, ip=client_ip(request),
                    detail=f"{t.kind}:{t.value}: {t.ended_reason}")
    db.commit()
    return target_dict(t, usernames(db, admin.org_id))


@router.post("/{target_id}/revoke")
def revoke(target_id: str, payload: EndRequest, request: Request,
           admin: User = Depends(can_approve), db: Session = Depends(get_db)):
    t = _get(db, target_id, admin.org_id)
    if gate.effective_status(t) != "approved":
        raise HTTPException(409, "Only an approved target can be revoked.")
    _end(t, admin, "revoked", payload.reason)
    auditing.record(db, "target.revoked", org_id=admin.org_id, user_id=admin.id, ip=client_ip(request),
                    detail=f"{t.kind}:{t.value}: {t.ended_reason}")
    db.commit()
    return target_dict(t, usernames(db, admin.org_id))
