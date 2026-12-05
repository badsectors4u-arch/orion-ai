import json
import logging
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from webauthn import generate_registration_options, options_to_json, verify_registration_response
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from orion import auditing, challenges, config, crypto, session, totp
from orion.api.deps import client_ip, get_current_user, get_enrolling_user, require_active_user
from orion.api.schemas import CodeRequest, WebAuthnCompleteRequest
from orion.api_b64 import b64d, b64e
from orion.db import get_db
from orion.models import MfaTotp, RecoveryCode, User, WebAuthnCredential

log = logging.getLogger("orion.mfa")
router = APIRouter(prefix="/api/mfa", tags=["2fa"])


def _new_recovery_codes(db: Session, user: User) -> list[str]:
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = []
    for _ in range(8):
        raw = secrets.token_hex(5)
        codes.append(f"{raw[:5]}-{raw[5:]}")
        db.add(RecoveryCode(user_id=user.id, code_hash=crypto.hash_recovery_code(raw)))
    return codes


def _finish(db: Session, user: User, typ: str, ip: str, method: str) -> dict:
    """First factor enrolled with an 'enroll' token -> issue the real session + recovery codes (shown once)."""
    out: dict = {"ok": True}
    if typ == "enroll":
        out["recovery_codes"] = _new_recovery_codes(db, user)
        out.update(session.complete_login(db, user, ip, method))
    else:
        auditing.record(db, "mfa.factor_added", org_id=user.org_id, user_id=user.id, detail=method, ip=ip)
        db.commit()
    return out


@router.get("/status")
def status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    t = db.scalar(select(MfaTotp).where(MfaTotp.user_id == user.id, MfaTotp.confirmed.is_(True)))
    creds = db.scalars(select(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)).all()
    left = db.scalars(select(RecoveryCode.id).where(RecoveryCode.user_id == user.id,
                                                    RecoveryCode.used_at.is_(None))).all()
    return {"totp": t is not None,
            "webauthn": [{"id": c.id, "name": c.name, "created_at": c.created_at, "last_used": c.last_used}
                         for c in creds],
            "recovery_codes_left": len(left)}


# ---- authenticator app (TOTP) ----
@router.post("/totp/begin")
def totp_begin(ctx=Depends(get_enrolling_user), db: Session = Depends(get_db)):
    user, _ = ctx
    rec = db.scalar(select(MfaTotp).where(MfaTotp.user_id == user.id))
    if rec is not None and rec.confirmed:
        raise HTTPException(409, "An authenticator app is already set up.")
    secret = totp.generate_secret()
    if rec is None:
        db.add(MfaTotp(user_id=user.id, secret_enc=crypto.encrypt(secret)))
    else:
        rec.secret_enc = crypto.encrypt(secret)
    db.commit()
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, user.email)}


@router.post("/totp/confirm")
def totp_confirm(payload: CodeRequest, request: Request,
                 ctx=Depends(get_enrolling_user), db: Session = Depends(get_db)):
    user, typ = ctx
    rec = db.scalar(select(MfaTotp).where(MfaTotp.user_id == user.id))
    if rec is None or rec.confirmed:
        raise HTTPException(400, "Start authenticator setup first.")
    step = totp.verify(crypto.decrypt(rec.secret_enc), payload.code)
    if step is None:
        raise HTTPException(400, "Invalid code. Check the time on your phone and try again.")
    rec.confirmed = True
    rec.last_used_step = step
    return _finish(db, user, typ, client_ip(request), "totp")


# ---- FaceID / Windows Hello / security key (WebAuthn) ----
@router.post("/webauthn/register/begin")
def webauthn_register_begin(ctx=Depends(get_enrolling_user), db: Session = Depends(get_db)):
    user, _ = ctx
    existing = db.scalars(select(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)).all()
    options = generate_registration_options(
        rp_id=config.webauthn_rp_id(),
        rp_name=config.webauthn_rp_name(),
        user_id=user.id.encode(),
        user_name=user.email,
        user_display_name=user.username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.REQUIRED,  # must unlock with face/fingerprint/PIN
            resident_key=ResidentKeyRequirement.PREFERRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=b64d(c.credential_id)) for c in existing],
    )
    challenges.store(db, user.id, "register", options.challenge)
    db.commit()
    return json.loads(options_to_json(options))


@router.post("/webauthn/register/complete")
def webauthn_register_complete(payload: WebAuthnCompleteRequest, request: Request,
                               ctx=Depends(get_enrolling_user), db: Session = Depends(get_db)):
    user, typ = ctx
    challenge = challenges.consume(db, user.id, "register")
    if challenge is None:
        db.commit()
        raise HTTPException(400, "Registration expired. Start again.")
    try:
        result = verify_registration_response(
            credential=payload.credential,
            expected_challenge=challenge,
            expected_rp_id=config.webauthn_rp_id(),
            expected_origin=config.webauthn_origins(),
            require_user_verification=True,
        )
    except Exception:
        log.warning("webauthn registration verification failed", exc_info=True)
        db.commit()
        raise HTTPException(400, "Could not verify this device. Try again.")
    db.add(WebAuthnCredential(user_id=user.id, credential_id=b64e(result.credential_id),
                              public_key=b64e(result.credential_public_key),
                              sign_count=result.sign_count, name=(payload.name.strip() or "FaceID / device")))
    return _finish(db, user, typ, client_ip(request), "webauthn")


@router.delete("/webauthn/{cred_id}")
def webauthn_delete(cred_id: str, request: Request,
                    user: User = Depends(require_active_user), db: Session = Depends(get_db)):
    cred = db.get(WebAuthnCredential, cred_id)
    if cred is None or cred.user_id != user.id:
        raise HTTPException(404, "Device not found.")
    has_totp = db.scalar(select(MfaTotp.id).where(MfaTotp.user_id == user.id, MfaTotp.confirmed.is_(True)))
    others = db.scalars(select(WebAuthnCredential.id).where(
        WebAuthnCredential.user_id == user.id, WebAuthnCredential.id != cred.id)).all()
    if not has_totp and not others:
        raise HTTPException(400, "You must keep at least one second factor.")
    db.delete(cred)
    auditing.record(db, "mfa.device_removed", org_id=user.org_id, user_id=user.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}
