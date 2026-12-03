import json
import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn import (generate_authentication_options, options_to_json, verify_authentication_response)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from orion import challenges, config, crypto, lockout, session, totp
from orion.api.deps import client_ip, get_mfa_user
from orion.api.schemas import CodeRequest, WebAuthnCompleteRequest
from orion.api_b64 import b64d
from orion.db import get_db
from orion.models import MfaTotp, RecoveryCode, User, WebAuthnCredential, utcnow
from orion import auditing

log = logging.getLogger("orion.mfa")
router = APIRouter(prefix="/api/auth/mfa", tags=["2fa"])
BAD_CODE = "Invalid code."


def _guard(user: User) -> None:
    if lockout.is_locked(user):
        raise HTTPException(401, BAD_CODE)


def _fail(db: Session, user: User, ip: str, action: str) -> None:
    from orion.api.routes.platform import get_platform_settings
    max_f = int(get_platform_settings(db).get("max_failed_logins", 5))
    lockout.register_failure(db, user, ip, max_failed=max_f)
    auditing.record(db, action, org_id=user.org_id, user_id=user.id, ip=ip)
    db.commit()
    raise HTTPException(401, BAD_CODE)


@router.post("/email-otp")
def verify_email_otp(payload: CodeRequest, request: Request,
                     user: User = Depends(get_mfa_user), db: Session = Depends(get_db)):
    ip = client_ip(request)
    _guard(user)
    stored = challenges.get_valid(db, user.id, "email_otp")
    if stored is None or stored.decode("utf-8").strip() != payload.code.strip():
        _fail(db, user, ip, "mfa.email_otp_failed")
    challenges.delete_all(db, user.id, "email_otp")
    return session.complete_login(db, user, ip, "email_otp")


@router.post("/email-otp/resend")
def resend_email_otp(background_tasks: BackgroundTasks, user: User = Depends(get_mfa_user), db: Session = Depends(get_db)):
    import secrets
    from orion import ratelimit
    from orion.services.email_service import send_verification_email_sync

    _guard(user)
    retry = ratelimit.check_otp_resend_allowed(f"resend:{user.id}", cooldown_seconds=30)
    if retry is not None:
        raise HTTPException(
            429,
            "Please wait 30 seconds before requesting another verification code.",
            headers={"Retry-After": str(retry)},
        )
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    challenges.store(db, user.id, "email_otp", otp_code.encode("utf-8"))
    db.commit()

    background_tasks.add_task(send_verification_email_sync, user.email, otp_code, user.username)
    return {"status": "ok", "message": "Verification code resent."}


@router.post("/totp")
def verify_totp(payload: CodeRequest, request: Request,
                user: User = Depends(get_mfa_user), db: Session = Depends(get_db)):
    ip = client_ip(request)
    _guard(user)
    rec = db.scalar(select(MfaTotp).where(MfaTotp.user_id == user.id, MfaTotp.confirmed.is_(True)))
    if rec is None:
        raise HTTPException(400, "Authenticator app is not set up for this account.")
    step = totp.verify(crypto.decrypt(rec.secret_enc), payload.code, last_step=rec.last_used_step)
    if step is None:
        _fail(db, user, ip, "mfa.totp_failed")
    rec.last_used_step = step
    return session.complete_login(db, user, ip, "totp")


@router.post("/recovery")
def verify_recovery(payload: CodeRequest, request: Request,
                    user: User = Depends(get_mfa_user), db: Session = Depends(get_db)):
    ip = client_ip(request)
    _guard(user)
    code_hash = crypto.hash_recovery_code(payload.code)
    row = db.scalar(select(RecoveryCode).where(
        RecoveryCode.user_id == user.id, RecoveryCode.code_hash == code_hash, RecoveryCode.used_at.is_(None)))
    if row is None:
        _fail(db, user, ip, "mfa.recovery_failed")
    row.used_at = utcnow()
    auditing.record(db, "mfa.recovery_used", org_id=user.org_id, user_id=user.id, ip=ip)
    result = session.complete_login(db, user, ip, "recovery")
    result["recovery_codes_left"] = len(db.scalars(select(RecoveryCode.id).where(
        RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))).all())
    return result


@router.post("/webauthn/begin")
def webauthn_begin(user: User = Depends(get_mfa_user), db: Session = Depends(get_db)):
    creds = db.scalars(select(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)).all()
    if not creds:
        raise HTTPException(400, "No FaceID / security key is registered for this account.")
    options = generate_authentication_options(
        rp_id=config.webauthn_rp_id(),
        allow_credentials=[PublicKeyCredentialDescriptor(id=b64d(c.credential_id)) for c in creds],
        user_verification=UserVerificationRequirement.REQUIRED,  # biometric or device PIN is mandatory
    )
    challenges.store(db, user.id, "login", options.challenge)
    db.commit()
    return json.loads(options_to_json(options))


@router.post("/webauthn/complete")
def webauthn_complete(payload: WebAuthnCompleteRequest, request: Request,
                      user: User = Depends(get_mfa_user), db: Session = Depends(get_db)):
    ip = client_ip(request)
    _guard(user)
    challenge = challenges.consume(db, user.id, "login")
    cred = db.scalar(select(WebAuthnCredential).where(
        WebAuthnCredential.user_id == user.id,
        WebAuthnCredential.credential_id == str(payload.credential.get("id", ""))))
    if challenge is None or cred is None:
        db.commit()
        _fail(db, user, ip, "mfa.webauthn_failed")
    try:
        result = verify_authentication_response(
            credential=payload.credential,
            expected_challenge=challenge,
            expected_rp_id=config.webauthn_rp_id(),
            expected_origin=config.webauthn_origins(),
            credential_public_key=b64d(cred.public_key),
            credential_current_sign_count=cred.sign_count,
            require_user_verification=True,
        )
    except Exception:  # any verification problem = failure; details go to the log, not the client
        log.warning("webauthn login verification failed", exc_info=True)
        _fail(db, user, ip, "mfa.webauthn_failed")
    cred.sign_count = result.new_sign_count
    cred.last_used = utcnow()
    return session.complete_login(db, user, ip, "webauthn")
