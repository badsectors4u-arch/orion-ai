from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from orion import auditing
from orion.api.deps import client_ip, require_permission
from orion.api.schemas import ResetPasswordRequest, UserCreate, UserUpdate, user_dict
from orion.db import get_db
from orion.models import MfaChallenge, MfaTotp, RecoveryCode, User, WebAuthnCredential
from orion.password_policy import validate_password
from orion.permissions import VALID_ROLES
from orion.security import hash_password

router = APIRouter(prefix="/api/users", tags=["users"])
admin_only = require_permission("users:manage")


def _active_admins(db: Session, org_id: str) -> int:
    return db.scalar(select(func.count()).select_from(User).where(
        User.org_id == org_id, User.role == "admin", User.is_active.is_(True))) or 0


def _get_in_org(db: Session, user_id: str, org_id: str) -> User:
    target = db.get(User, user_id)
    if target is None or target.org_id != org_id:
        raise HTTPException(404, "User not found.")
    return target


@router.get("")
def list_users(admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    rows = db.scalars(select(User).where(User.org_id == admin.org_id).order_by(User.created_at)).all()
    return [user_dict(u) for u in rows]


@router.post("", status_code=201)
def create_user(payload: UserCreate, request: Request,
                admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    if payload.username.strip().lower() == "adminbadsectors4u":
        raise HTTPException(403, "This username is reserved by the platform.")
    if payload.role not in VALID_ROLES:
        raise HTTPException(422, f"Role must be one of: {', '.join(sorted(VALID_ROLES))}.")
    problems = validate_password(payload.password, email=payload.email, username=payload.username)
    if problems:
        raise HTTPException(422, {"password": problems})
    user = User(org_id=admin.org_id, email=payload.email, username=payload.username,
                password_hash=hash_password(payload.password), role=payload.role,
                must_change_password=True)  # temporary password: the user must replace it
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A user with this email or username already exists.")
    auditing.record(db, "user.created", org_id=admin.org_id, user_id=admin.id,
                    detail=f"{user.username} as {user.role}", ip=client_ip(request))
    db.commit()
    return user_dict(user)


@router.patch("/{user_id}")
def update_user(user_id: str, payload: UserUpdate, request: Request,
                admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    target = _get_in_org(db, user_id, admin.org_id)
    if payload.role is not None and payload.role not in VALID_ROLES:
        raise HTTPException(422, f"Role must be one of: {', '.join(sorted(VALID_ROLES))}.")
    new_role = payload.role if payload.role is not None else target.role
    new_active = payload.is_active if payload.is_active is not None else target.is_active

    if target.id == admin.id and not new_active:
        raise HTTPException(400, "You cannot deactivate your own account.")
    if target.role == "admin" and target.is_active and (new_role != "admin" or not new_active):
        if _active_admins(db, admin.org_id) <= 1:
            raise HTTPException(400, "At least one active Admin is required.")

    changes = []
    if new_role != target.role:
        changes.append(f"role {target.role}->{new_role}")
        target.role = new_role
    if new_active != target.is_active:
        changes.append("activated" if new_active else "deactivated")
        target.is_active = new_active
    if changes:
        target.token_version += 1  # takes effect immediately: old tokens stop working
        auditing.record(db, "user.updated", org_id=admin.org_id, user_id=admin.id,
                        detail=f"{target.username}: {', '.join(changes)}", ip=client_ip(request))
        db.commit()
    return user_dict(target)


@router.post("/{user_id}/reset-password")
def reset_password(user_id: str, payload: ResetPasswordRequest, request: Request,
                   admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    target = _get_in_org(db, user_id, admin.org_id)
    problems = validate_password(payload.new_password, email=target.email, username=target.username)
    if problems:
        raise HTTPException(422, {"password": problems})
    target.password_hash = hash_password(payload.new_password)
    target.must_change_password = True
    target.failed_attempts = 0
    target.locked_until = None
    target.token_version += 1
    auditing.record(db, "user.password_reset", org_id=admin.org_id, user_id=admin.id,
                    detail=target.username, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/{user_id}/reset-mfa")
def reset_mfa(user_id: str, request: Request,
              admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    """Lost phone / device: removes every second factor. The user must enroll again at next login."""
    target = _get_in_org(db, user_id, admin.org_id)
    for model in (MfaTotp, WebAuthnCredential, RecoveryCode):
        db.execute(delete(model).where(model.user_id == target.id))
    db.execute(delete(MfaChallenge).where(MfaChallenge.user_id == target.id))
    target.token_version += 1
    auditing.record(db, "user.mfa_reset", org_id=admin.org_id, user_id=admin.id,
                    detail=target.username, ip=client_ip(request))
    db.commit()
    return {"ok": True}
