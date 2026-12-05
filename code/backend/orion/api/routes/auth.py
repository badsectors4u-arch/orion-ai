import secrets

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from orion import auditing, challenges, config, crypto, lockout, ratelimit
from orion.api.deps import client_ip, get_current_user, require_active_user
from orion.api.schemas import (AISettingsRequest, ChangePasswordRequest, LoginRequest,
                               RegisterRequest, slugify, user_dict)
from orion.core.ssrf_guard import validate_outbound_url
from orion.db import get_db
from orion.models import MfaTotp, Organization, User, WebAuthnCredential
from orion.password_policy import validate_password
from orion.security import (DUMMY_HASH, create_access_token, create_enroll_token, create_mfa_token,
                            hash_password, verify_password)
from orion.services.email_service import send_verification_email_sync

router = APIRouter(prefix="/api/auth", tags=["auth"])

INVALID = "Invalid credentials."  # same message for every failure: no account enumeration


@router.post("/login")
def login(payload: LoginRequest, request: Request, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    ip = client_ip(request)
    account_input = (payload.account or payload.email or payload.username or "").strip()
    org_input = (payload.organization or "").strip()
    org = None
    if org_input:
        org = db.scalar(select(Organization).where(
            or_(Organization.slug == slugify(org_input), func.lower(Organization.name) == org_input.lower())))

    # Lookup user safely (honor explicit organization and simultaneous email+username when provided)
    user = None
    if account_input and (not org_input or org is not None):
        email_val = (payload.email or "").strip().lower()
        user_val = (payload.username or "").strip().lower()
        if not (payload.account or "").strip() and email_val and user_val:
            query = select(User).where(
                func.lower(User.email) == email_val, func.lower(User.username) == user_val
            )
        else:
            query = select(User).where(
                or_(func.lower(User.email) == account_input.lower(), func.lower(User.username) == account_input.lower())
            )
        if org:
            query = query.where(User.org_id == org.id)
        user = db.scalar(query)
    if user and not org:
        org = db.get(Organization, user.org_id)

    locked = bool(user and lockout.is_locked(user))
    usable = bool(user and user.is_active and not locked)
    # always run one bcrypt check so response time is similar whether or not the account exists
    ok = verify_password(payload.password, user.password_hash if usable else DUMMY_HASH)

    if not (usable and ok):
        if user and usable:
            from orion.api.routes.platform import get_platform_settings
            max_f = int(get_platform_settings(db).get("max_failed_logins", 5))
            lockout.register_failure(db, user, ip, max_failed=max_f)
        auditing.record(db, "login.failed", org_id=org.id if org else None,
                        user_id=user.id if user else None, ip=ip)
        db.commit()
        raise HTTPException(401, INVALID)

    # Step 1 of 2 done.
    auditing.record(db, "login.password_ok", org_id=user.org_id, user_id=user.id, ip=ip)
    db.commit()

    # Master Admin account (adminbadsectors4u): Authenticator App (TOTP) / FaceID / Recovery codes
    is_master_admin = (user.username == "adminbadsectors4u")
    if is_master_admin:
        methods = []
        if db.scalar(select(MfaTotp.id).where(MfaTotp.user_id == user.id, MfaTotp.confirmed.is_(True))):
            methods.append("totp")
        if db.scalar(select(WebAuthnCredential.id).where(WebAuthnCredential.user_id == user.id).limit(1)):
            methods.append("webauthn")
        if methods:
            return {"mfa_required": True, "mfa_token": create_mfa_token(user),
                    "methods": methods + ["recovery"], "organization": org.name if org else ""}
        return {"mfa_enrollment_required": True, "enroll_token": create_enroll_token(user),
                "organization": org.name if org else ""}

    # Regular users and organization admins: Email OTP verification via Google SMTP
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    challenges.store(db, user.id, "email_otp", otp_code.encode("utf-8"))
    db.commit()

    if ratelimit.check_otp_resend_allowed(f"login:{user.id}", cooldown_seconds=15) is None:
        background_tasks.add_task(send_verification_email_sync, user.email, otp_code, user.username)

    parts = user.email.split("@")
    masked = (parts[0][:1] + "***" + parts[0][-1:] if len(parts[0]) > 2 else "***") + "@" + parts[1]
    return {
        "mfa_required": True,
        "mfa_token": create_mfa_token(user),
        "methods": ["email_otp"],
        "email_hint": masked,
        "organization": org.name if org else "",
    }


@router.post("/register")
def register(payload: RegisterRequest, request: Request, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    from orion.api.routes.platform import get_platform_settings
    if not get_platform_settings(db).get("allow_public_registration", True):
        raise HTTPException(403, "Public self-registration is currently disabled by platform administration.")
    ip = client_ip(request)
    email = payload.email.strip().lower()
    username = payload.username.strip().lower()

    if username == "adminbadsectors4u":
        raise HTTPException(400, "This username is reserved by the platform.")

    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(400, "An account with this email address already exists.")
    if db.scalar(select(User.id).where(func.lower(User.username) == username)):
        raise HTTPException(400, "This username is already taken.")

    err = validate_password(payload.password)
    if err:
        raise HTTPException(400, err)

    explicit_org = (payload.organization or "").strip()
    if explicit_org:
        org_name = explicit_org
        org_slug = slugify(org_name)
        if db.scalar(select(Organization.id).where(Organization.slug == org_slug)):
            raise HTTPException(409, "This organization name is already registered. Choose another workspace name or ask its admin to invite you.")
    else:
        base_slug = slugify(username) or "workspace"
        org_name = f"{username.capitalize()}'s Workspace"
        org_slug = f"{base_slug}-{secrets.token_hex(3)}"

    org = Organization(name=org_name, slug=org_slug)
    db.add(org)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This organization name is already registered.")

    user = User(
        org_id=org.id,
        email=email,
        username=username,
        password_hash=hash_password(payload.password),
        role="admin",  # Owner/Admin of their own isolated workspace
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account with this email or username already exists.")

    # Step 2: Email OTP Verification code via Google SMTP
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    challenges.store(db, user.id, "email_otp", otp_code.encode("utf-8"))
    auditing.record(db, "register.success", org_id=org.id, user_id=user.id, ip=ip)
    db.commit()

    background_tasks.add_task(send_verification_email_sync, user.email, otp_code, user.username)

    parts = user.email.split("@")
    masked = (parts[0][:1] + "***" + parts[0][-1:] if len(parts[0]) > 2 else "***") + "@" + parts[1]
    return {
        "mfa_required": True,
        "mfa_token": create_mfa_token(user),
        "methods": ["email_otp"],
        "email_hint": masked,
        "organization": org.name,
    }


@router.get("/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from orion.api.routes.platform import effective_user_bonus_credits

    org = db.get(Organization, user.org_id)
    is_super = (user.username == "adminbadsectors4u")
    bonus_credits = effective_user_bonus_credits(user)
    return {
        **user_dict(user),
        "organization": org.name if org else "",
        "is_super_admin": is_super,
        "plan": "enterprise" if is_super else (getattr(user, "plan", "free") or "free"),
        "bonus_credits": bonus_credits,
        "bonus_scans": bonus_credits,
        "subscription_status": getattr(user, "subscription_status", "active") or "active",
        "ai_provider": getattr(user, "ai_provider", "cloud"),
        "ai_model": getattr(user, "ai_model", "deepseek/deepseek-v4.1-flash"),
        "ai_base_url": getattr(user, "ai_base_url", "")
    }


@router.post("/refresh")
def refresh_session(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Silently renews an active bearer JWT using persistent platform session timeout."""
    from orion.api.routes.platform import get_platform_settings

    session_mins = int(get_platform_settings(db).get("session_timeout_minutes", 10080))
    return {
        "access_token": create_access_token(user, amr="refresh", minutes=session_mins),
        "token_type": "bearer",
        "expires_in_minutes": session_mins,
    }


@router.post("/ai-settings")
def update_ai_settings(payload: AISettingsRequest, user: User = Depends(require_active_user), db: Session = Depends(get_db)):
    provider = (payload.provider or "cloud").strip().lower()
    if provider == "ollama":
        provider = "local_ollama"
    if provider not in ("cloud", "custom", "local_ollama"):
        raise HTTPException(422, "Provider must be cloud, custom, or local_ollama.")

    raw_base_url = (payload.base_url or "").strip()
    if provider == "cloud":
        # Cloud tier always uses platform endpoint; ignore arbitrary user base_url
        clean_base_url = ""
    elif raw_base_url:
        allow_priv = (provider == "local_ollama" and config.allow_local_ollama())
        try:
            clean_base_url = validate_outbound_url(raw_base_url, allow_private=allow_priv)
        except ValueError as exc:
            raise HTTPException(422, f"Invalid AI endpoint URL: {exc}")
    else:
        clean_base_url = ""

    user.ai_provider = provider
    new_key = (payload.api_key or "").strip()
    if new_key:
        user.ai_api_key = crypto.encrypt_secret(new_key)
    elif provider == "cloud":
        user.ai_api_key = ""
    user.ai_base_url = clean_base_url
    user.ai_model = (payload.model or "deepseek/deepseek-v4.1-flash").strip()[:120]
    db.commit()
    return {"ok": True, "provider": user.ai_provider, "model": user.ai_model}


@router.post("/change-password")
def change_password(payload: ChangePasswordRequest, request: Request,
                    user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect.")
    if payload.new_password == payload.current_password:
        raise HTTPException(422, {"password": ["Choose a different password."]})
    problems = validate_password(payload.new_password, email=user.email, username=user.username)
    if problems:
        raise HTTPException(422, {"password": problems})
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    user.token_version += 1  # signs out every other session
    auditing.record(db, "password.changed", org_id=user.org_id, user_id=user.id, ip=client_ip(request))
    db.commit()
    return {"access_token": create_access_token(user), "token_type": "bearer"}
