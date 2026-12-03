import html
import json
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from orion import auditing, ratelimit, scope
from orion.api.deps import client_ip, get_current_user, require_active_user
from orion.core.ssrf_guard import sync_ssrf_event_hooks, validate_outbound_url
from orion.db import get_db
from orion.models import (
    AuditLog,
    FindingSighting,
    MfaTotp,
    Organization,
    PlatformSetting,
    RecoveryCode,
    Scan,
    SubscriptionPlan,
    User,
    Vulnerability,
    WebAuthnCredential,
    utcnow,
)

router = APIRouter(prefix="/api/platform", tags=["platform"])

SUPER_ADMIN_USERNAME = "adminbadsectors4u"

DEFAULT_PLATFORM_SETTINGS: Dict[str, Any] = {
    "network_scan_credits": 5,
    "standard_scan_credits": 10,
    "advanced_base_credits": 4,
    "advanced_credits_per_min": 3,
    "min_advanced_minutes": 7,
    "max_advanced_minutes": 30,
    "allow_public_registration": True,
    "require_target_approval_public": True,
    "session_timeout_minutes": 10080,
    "max_failed_logins": 5,
    "global_rate_limit_rps": 25,
    "max_concurrent_scans": 4,
    "enable_playwright_dom_xss": True,
    "enable_ai_deep_hunter": True,
    "maintenance_mode": False,
    "email_notifications_enabled": True,
    "smtp_sender_name": "Orion Security",
    "webhook_url": "",
}

PUBLIC_SETTINGS_KEYS = {
    "network_scan_credits",
    "standard_scan_credits",
    "advanced_base_credits",
    "advanced_credits_per_min",
    "min_advanced_minutes",
    "max_advanced_minutes",
    "allow_public_registration",
    "enable_playwright_dom_xss",
    "enable_ai_deep_hunter",
    "maintenance_mode",
}

DEFAULT_PLANS = [
    {
        "id": "free",
        "name": "Free Starter",
        "price_monthly": 0.0,
        "price_yearly": 0.0,
        "credits_limit": 100,
        "scan_limit": 10,
        "description": "Essential web vulnerability, network recon, and asset assessment with monthly credit allowance.",
        "features": {
            "engines": ["nmap", "headers", "ssl", "katana", "playwright_dom"],
            "deep_hunter": False,
            "attack_graph": True,
            "ai_copilot": False,
            "export_pdf": True,
            "export_csv": False,
            "max_concurrent": 1,
            "max_advanced_minutes": 7,
        },
    },
    {
        "id": "starter",
        "name": "Pro Pentester",
        "price_monthly": 49.0,
        "price_yearly": 490.0,
        "credits_limit": 500,
        "scan_limit": 50,
        "description": "Full vulnerability scanning toolkit with universal AI reasoning, headless DOM XSS, and attack trees.",
        "features": {
            "engines": ["nmap", "katana", "nuclei", "cve", "headers", "ssl", "zap", "trufflehog", "playwright_dom"],
            "deep_hunter": True,
            "attack_graph": True,
            "ai_copilot": True,
            "export_pdf": True,
            "export_csv": True,
            "max_concurrent": 2,
            "max_advanced_minutes": 15,
        },
    },
    {
        "id": "pro",
        "name": "Security Team",
        "price_monthly": 149.0,
        "price_yearly": 1490.0,
        "credits_limit": 2000,
        "scan_limit": 200,
        "description": "Team-scale autonomous defense pipeline loaded with all specialized security and AI deep-hunt engines.",
        "features": {
            "engines": ["all"],
            "deep_hunter": True,
            "attack_graph": True,
            "ai_copilot": True,
            "export_pdf": True,
            "export_csv": True,
            "priority_queue": True,
            "max_concurrent": 5,
            "max_advanced_minutes": 30,
        },
    },
    {
        "id": "enterprise",
        "name": "Enterprise Autonomous",
        "price_monthly": 499.0,
        "price_yearly": 4990.0,
        "credits_limit": 999999,
        "scan_limit": 999999,
        "description": "Unlimited monthly credits, prolonged 30-minute deep audits, dark web breach intel, and dedicated SLAs.",
        "features": {
            "engines": ["all"],
            "deep_hunter": True,
            "attack_graph": True,
            "ai_copilot": True,
            "export_pdf": True,
            "export_csv": True,
            "dark_web_monitor": True,
            "priority_queue": True,
            "max_concurrent": 10,
            "max_advanced_minutes": 30,
        },
    },
]


def _month_start():
    return utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def effective_user_bonus_credits(u: User) -> int:
    bc = int(getattr(u, "bonus_credits", 0) or 0)
    if bc == 0:
        legacy = int(getattr(u, "bonus_scans", 0) or 0)
        if legacy > 0:
            bc = legacy * 10
    return max(0, bc)


def _scan_credit_cost(s: Scan) -> int:
    explicit = int(getattr(s, "credits_used", 0) or 0)
    if explicit > 0:
        return explicit
    opts = (s.plan or {}).get("options") or {}
    opt_cost = int(opts.get("credits_cost") or 0)
    if opt_cost > 0:
        return opt_cost
    return 5 if s.kind == "network" else 10


def org_monthly_credits_used(db: Session, org_id: str) -> int:
    scans = db.scalars(
        select(Scan).where(
            Scan.org_id == org_id,
            Scan.created_at >= _month_start(),
            Scan.status.in_(("queued", "running", "success")),
        )
    ).all()
    return sum(_scan_credit_cost(s) for s in scans)


def get_platform_settings(db: Session) -> Dict[str, Any]:
    merged = dict(DEFAULT_PLATFORM_SETTINGS)
    try:
        rows = db.scalars(select(PlatformSetting)).all()
    except Exception:
        return merged
    for row in rows:
        if row.key not in merged and row.key.startswith("_"):
            continue
        try:
            merged[row.key] = json.loads(row.value)
        except Exception:
            merged[row.key] = row.value
    return merged


def ensure_seed_plans(db: Session) -> None:
    """Ensure credit-based subscription plans exist and legacy scan plans migrate cleanly once."""
    migrated_marker = None
    try:
        migrated_marker = db.get(PlatformSetting, "_plans_credits_v1")
    except Exception:
        migrated_marker = None

    changed = False
    for p in DEFAULT_PLANS:
        plan = db.get(SubscriptionPlan, p["id"])
        if not plan:
            db.add(
                SubscriptionPlan(
                    id=p["id"],
                    name=p["name"],
                    price_monthly=p["price_monthly"],
                    price_yearly=p["price_yearly"],
                    scan_limit=p["scan_limit"],
                    credits_limit=p["credits_limit"],
                    description=p["description"],
                    features=p["features"],
                    is_active=True,
                )
            )
            changed = True
        elif not migrated_marker:
            curr_credits = getattr(plan, "credits_limit", 100) or 100
            if p["id"] in ("starter", "pro", "enterprise") and curr_credits <= 100:
                plan.credits_limit = p["credits_limit"]
                plan.scan_limit = p["scan_limit"]
                plan.description = p["description"]
                changed = True

    if not migrated_marker:
        try:
            db.add(PlatformSetting(key="_plans_credits_v1", value="true", updated_at=utcnow()))
            changed = True
        except Exception:
            pass

    if changed:
        db.commit()


def require_superadmin(user: User = Depends(require_active_user)) -> User:
    if user.username != SUPER_ADMIN_USERNAME:
        raise HTTPException(403, "Access denied. Platform Super-Administrator privileges required.")
    return user


# Schemas
class BonusCreditsRequest(BaseModel):
    amount: int = Field(ge=1, le=50000, description="Number of bonus credits to grant")


class UpdatePlanRequest(BaseModel):
    plan_id: str = Field(description="Plan ID e.g. free, starter, pro, enterprise")
    subscription_status: Optional[str] = Field(default=None, description="active | expired | suspended")


class MemberStatusRequest(BaseModel):
    is_active: bool


class PlanEditRequest(BaseModel):
    name: str = Field(max_length=100)
    price_monthly: float = Field(ge=0)
    price_yearly: float = Field(ge=0)
    credits_limit: Optional[int] = Field(default=None, ge=1)
    scan_limit: Optional[int] = Field(default=None, ge=1)
    description: str = Field(default="")
    features: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class PlatformSettingsUpdate(BaseModel):
    network_scan_credits: Optional[int] = Field(default=None, ge=1, le=500)
    standard_scan_credits: Optional[int] = Field(default=None, ge=1, le=500)
    advanced_base_credits: Optional[int] = Field(default=None, ge=0, le=500)
    advanced_credits_per_min: Optional[int] = Field(default=None, ge=1, le=200)
    min_advanced_minutes: Optional[int] = Field(default=None, ge=5, le=30)
    max_advanced_minutes: Optional[int] = Field(default=None, ge=7, le=60)
    allow_public_registration: Optional[bool] = None
    require_target_approval_public: Optional[bool] = None
    session_timeout_minutes: Optional[int] = Field(default=None, ge=5, le=43200)
    max_failed_logins: Optional[int] = Field(default=None, ge=3, le=20)
    global_rate_limit_rps: Optional[int] = Field(default=None, ge=1, le=500)
    max_concurrent_scans: Optional[int] = Field(default=None, ge=1, le=50)
    enable_playwright_dom_xss: Optional[bool] = None
    enable_ai_deep_hunter: Optional[bool] = None
    maintenance_mode: Optional[bool] = None
    email_notifications_enabled: Optional[bool] = None
    smtp_sender_name: Optional[str] = Field(default=None, max_length=120)
    webhook_url: Optional[str] = Field(default=None, max_length=500)


class TestEmailRequest(BaseModel):
    to_email: Optional[str] = Field(default=None, max_length=254)


class TestWebhookRequest(BaseModel):
    webhook_url: Optional[str] = Field(default=None, max_length=500)


# --- Public / Authenticated Endpoints ---

@router.get("/public-policy")
def get_public_policy(db: Session = Depends(get_db)):
    """Public registration and maintenance status checked by login/registration views."""
    s = get_platform_settings(db)
    return {
        "allow_public_registration": bool(s.get("allow_public_registration", True)),
        "maintenance_mode": bool(s.get("maintenance_mode", False)),
    }


@router.get("/settings")
def read_platform_settings(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Returns full control-plane settings to SuperAdmin, and public credit/scan rates to regular members."""
    full = get_platform_settings(db)
    is_super = (user.username == SUPER_ADMIN_USERNAME)
    if is_super:
        return {"is_super_admin": True, **full}
    return {k: full[k] for k in PUBLIC_SETTINGS_KEYS if k in full}


@router.get("/my-subscription")
def get_my_subscription(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Returns the caller's active subscription plan, credit wallet, monthly usage, and live pricing."""
    ensure_seed_plans(db)
    settings = get_platform_settings(db)

    is_super = (user.username == SUPER_ADMIN_USERNAME)
    plan_id = getattr(user, "plan", "free") or "free"
    plan = db.get(SubscriptionPlan, plan_id) or db.get(SubscriptionPlan, "free")

    month_start = _month_start()
    month_scans = db.scalars(
        select(Scan).where(
            Scan.org_id == user.org_id,
            Scan.created_at >= month_start,
            Scan.status.in_(("queued", "running", "success")),
        )
    ).all()
    scans_count = len(month_scans)
    credits_used = sum(_scan_credit_cost(s) for s in month_scans)

    base_credits = getattr(plan, "credits_limit", 100) if plan else 100
    bonus = effective_user_bonus_credits(user)
    unlimited = is_super or base_credits >= 999999
    total_credits = 999999 if unlimited else (base_credits + bonus)
    credits_remaining = 999999 if unlimited else max(0, total_credits - credits_used)

    pricing = {
        "network_scan_credits": int(settings.get("network_scan_credits", 5)),
        "standard_scan_credits": int(settings.get("standard_scan_credits", 10)),
        "advanced_base_credits": int(settings.get("advanced_base_credits", 4)),
        "advanced_credits_per_min": int(settings.get("advanced_credits_per_min", 3)),
        "min_advanced_minutes": int(settings.get("min_advanced_minutes", 7)),
        "max_advanced_minutes": int(settings.get("max_advanced_minutes", 30)),
    }

    return {
        "is_super_admin": is_super,
        "plan_id": "enterprise" if is_super else plan.id,
        "plan_name": "Platform SuperAdmin (Unlimited)" if is_super else plan.name,
        "price_monthly": 0.0 if is_super else plan.price_monthly,
        "credits_limit": total_credits,
        "base_credits_limit": 999999 if unlimited else base_credits,
        "bonus_credits": bonus,
        "credits_used": credits_used,
        "credits_remaining": credits_remaining,
        "pricing": pricing,
        # Legacy aliases kept for backwards compatibility
        "scan_limit": total_credits,
        "base_scan_limit": 999999 if unlimited else base_credits,
        "bonus_scans": bonus,
        "scans_used": scans_count,
        "scans_remaining": credits_remaining,
        "subscription_status": getattr(user, "subscription_status", "active") or "active",
        "features": plan.features if not is_super else {"all": True, "unlimited": True},
    }


# --- Super Admin Management Endpoints ---

@router.get("/stats")
def get_platform_stats(admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """High-level platform KPIs, credit consumption, and tier breakdown."""
    ensure_seed_plans(db)

    total_members = db.scalar(
        select(func.count(User.id)).where(User.username != SUPER_ADMIN_USERNAME)
    ) or 0

    active_members = db.scalar(
        select(func.count(User.id)).where(
            User.username != SUPER_ADMIN_USERNAME,
            User.is_active.is_(True),
            User.subscription_status == "active",
        )
    ) or 0

    total_scans = db.scalar(select(func.count(Scan.id))) or 0

    month_scans = db.scalars(
        select(Scan).where(
            Scan.created_at >= _month_start(),
            Scan.status.in_(("queued", "running", "success")),
        )
    ).all()
    credits_consumed_month = sum(_scan_credit_cost(s) for s in month_scans)

    plan_counts = {}
    for p in db.scalars(select(SubscriptionPlan)).all():
        cnt = db.scalar(
            select(func.count(User.id)).where(User.plan == p.id, User.username != SUPER_ADMIN_USERNAME)
        ) or 0
        plan_counts[p.id] = {
            "name": p.name,
            "count": cnt,
            "price": p.price_monthly,
            "credits_limit": getattr(p, "credits_limit", 100),
        }

    mrr = sum(p["count"] * p["price"] for p in plan_counts.values())

    return {
        "total_members": total_members,
        "active_members": active_members,
        "total_scans": total_scans,
        "credits_consumed_month": credits_consumed_month,
        "estimated_mrr": mrr,
        "plans_breakdown": plan_counts,
    }


@router.get("/members")
def list_members(admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Lists all registered members with their subscription tier and credit ledger."""
    ensure_seed_plans(db)

    users = db.scalars(select(User).order_by(User.created_at.desc())).all()
    org_map = {o.id: o.name for o in db.scalars(select(Organization)).all()}
    plans_map = {p.id: p for p in db.scalars(select(SubscriptionPlan)).all()}
    month_start = _month_start()

    members = []
    for u in users:
        is_super = (u.username == SUPER_ADMIN_USERNAME)
        u_plan = plans_map.get(u.plan, plans_map.get("free"))

        month_scans = db.scalars(
            select(Scan).where(
                Scan.org_id == u.org_id,
                Scan.created_at >= month_start,
                Scan.status.in_(("queued", "running", "success")),
            )
        ).all()
        scans_count = len(month_scans)
        credits_used = sum(_scan_credit_cost(s) for s in month_scans)

        base_credits = getattr(u_plan, "credits_limit", 100) if u_plan else 100
        bonus = effective_user_bonus_credits(u)
        unlimited = is_super or base_credits >= 999999
        credits_limit = 999999 if unlimited else (base_credits + bonus)
        credits_remaining = 999999 if unlimited else max(0, credits_limit - credits_used)

        members.append({
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "organization": org_map.get(u.org_id, "Individual"),
            "org_id": u.org_id,
            "role": u.role,
            "is_super_admin": is_super,
            "is_active": u.is_active,
            "created_at": u.created_at,
            "last_login": u.last_login,
            "plan_id": u.plan or "free",
            "plan_name": u_plan.name if u_plan else "Free Starter",
            "subscription_status": getattr(u, "subscription_status", "active") or "active",
            "scans_count": scans_count,
            "credits_used": credits_used,
            "credits_limit": credits_limit,
            "bonus_credits": bonus,
            "credits_remaining": credits_remaining,
            # Legacy keys preserved
            "scan_limit": credits_limit,
            "bonus_scans": bonus,
            "scans_remaining": credits_remaining,
        })

    return members


def _apply_bonus_credits(user_id: str, payload: BonusCreditsRequest, request: Request, admin: User, db: Session):
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(404, "Member not found.")

    curr = effective_user_bonus_credits(target_user)
    target_user.bonus_credits = curr + payload.amount
    db.commit()
    ratelimit.invalidate_settings_cache()

    auditing.record(
        db,
        "platform.bonus_credits_granted",
        org_id=target_user.org_id,
        user_id=admin.id,
        detail=f"+{payload.amount} credits to {target_user.username}",
        ip=client_ip(request),
    )
    db.commit()

    return {
        "status": "ok",
        "message": f"Successfully granted +{payload.amount} bonus credits to {target_user.username}.",
        "new_bonus_credits": target_user.bonus_credits,
        "new_bonus_scans": target_user.bonus_credits,
    }


@router.post("/members/{user_id}/bonus-credits")
def grant_bonus_credits(user_id: str, payload: BonusCreditsRequest, request: Request,
                        admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Grant additional scan credits to a specific member."""
    return _apply_bonus_credits(user_id, payload, request, admin, db)


@router.post("/members/{user_id}/bonus-scans")
def grant_bonus_scans(user_id: str, payload: BonusCreditsRequest, request: Request,
                      admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Backwards-compatible alias granting scan credits."""
    return _apply_bonus_credits(user_id, payload, request, admin, db)


@router.post("/members/{user_id}/plan")
def change_member_plan(user_id: str, payload: UpdatePlanRequest, request: Request,
                       admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Upgrade, downgrade, or update subscription plan for a specific member."""
    ensure_seed_plans(db)
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(404, "Member not found.")

    plan = db.get(SubscriptionPlan, payload.plan_id)
    if not plan:
        raise HTTPException(400, f"Plan '{payload.plan_id}' does not exist.")

    old_plan = target_user.plan
    target_user.plan = payload.plan_id
    if payload.subscription_status:
        target_user.subscription_status = payload.subscription_status

    db.commit()
    ratelimit.invalidate_settings_cache()

    auditing.record(
        db,
        "platform.plan_changed",
        org_id=target_user.org_id,
        user_id=admin.id,
        detail=f"Changed {target_user.username} plan from {old_plan} to {payload.plan_id}",
        ip=client_ip(request),
    )
    db.commit()

    return {
        "status": "ok",
        "message": f"Member {target_user.username} plan updated to {plan.name}.",
        "plan_id": plan.id,
        "plan_name": plan.name,
    }


@router.post("/members/{user_id}/status")
def toggle_member_status(user_id: str, payload: MemberStatusRequest, request: Request,
                         admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Freeze/suspend or activate a member account."""
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(404, "Member not found.")

    if target_user.username == SUPER_ADMIN_USERNAME:
        raise HTTPException(400, "Cannot change status of the Platform Super-Administrator.")

    target_user.is_active = payload.is_active
    target_user.subscription_status = "active" if payload.is_active else "suspended"
    db.commit()
    ratelimit.invalidate_settings_cache()

    auditing.record(
        db,
        "platform.member_status_changed",
        org_id=target_user.org_id,
        user_id=admin.id,
        detail=f"Set active={payload.is_active} for {target_user.username}",
        ip=client_ip(request),
    )
    db.commit()

    return {"status": "ok", "is_active": target_user.is_active, "subscription_status": target_user.subscription_status}


@router.delete("/members/{user_id}")
def delete_member(user_id: str, request: Request,
                  admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Delete a member and their scans completely from the platform."""
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(404, "Member not found.")

    if target_user.username == SUPER_ADMIN_USERNAME:
        raise HTTPException(400, "Cannot delete the Platform Super-Administrator.")

    username = target_user.username
    org_id = target_user.org_id

    user_scan_ids = db.scalars(select(Scan.id).where(Scan.created_by == target_user.id)).all()
    if user_scan_ids:
        db.execute(delete(FindingSighting).where(FindingSighting.scan_id.in_(user_scan_ids)))
        db.execute(delete(Vulnerability).where(Vulnerability.scan_id.in_(user_scan_ids)))
        db.execute(delete(Scan).where(Scan.id.in_(user_scan_ids)))

    db.execute(delete(MfaTotp).where(MfaTotp.user_id == target_user.id))
    db.execute(delete(WebAuthnCredential).where(WebAuthnCredential.user_id == target_user.id))
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == target_user.id))

    db.delete(target_user)
    db.commit()
    ratelimit.invalidate_settings_cache()

    auditing.record(
        db,
        "platform.member_deleted",
        org_id=org_id,
        user_id=admin.id,
        detail=f"Deleted user {username}",
        ip=client_ip(request),
    )
    db.commit()

    return {"status": "ok", "message": f"User {username} deleted successfully."}


@router.get("/members/{user_id}/scans")
def list_member_scans(user_id: str, admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """List all scans executed by a specific member."""
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(404, "Member not found.")

    scans = db.scalars(
        select(Scan).where(Scan.created_by == target_user.id).order_by(Scan.created_at.desc()).limit(100)
    ).all()

    return [
        {
            "id": s.id,
            "target": s.target,
            "kind": s.kind,
            "status": s.status,
            "score": s.score,
            "risk_score": getattr(s, "risk_score", None),
            "credits_used": _scan_credit_cost(s),
            "created_at": s.created_at,
            "finished_at": s.finished_at,
            "finding_counts": s.finding_counts or {},
        }
        for s in scans
    ]


@router.get("/plans")
def list_plans(db: Session = Depends(get_db)):
    """List all subscription plans with credit allocations and features."""
    ensure_seed_plans(db)
    plans = db.scalars(select(SubscriptionPlan).order_by(SubscriptionPlan.price_monthly)).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "price_monthly": p.price_monthly,
            "price_yearly": p.price_yearly,
            "credits_limit": getattr(p, "credits_limit", 100),
            "scan_limit": getattr(p, "credits_limit", 100),
            "description": p.description,
            "features": p.features or {},
            "is_active": p.is_active,
        }
        for p in plans
    ]


@router.put("/plans/{plan_id}")
def update_plan(plan_id: str, payload: PlanEditRequest, request: Request,
                admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Super-Admin update to plan pricing, monthly credit quota, and feature set."""
    ensure_seed_plans(db)
    plan = db.get(SubscriptionPlan, plan_id)
    if not plan:
        raise HTTPException(404, f"Plan '{plan_id}' not found.")

    new_credits = payload.credits_limit if payload.credits_limit is not None else payload.scan_limit
    if new_credits is None:
        raise HTTPException(422, "credits_limit is required.")

    plan.name = payload.name
    plan.price_monthly = payload.price_monthly
    plan.price_yearly = payload.price_yearly
    plan.credits_limit = new_credits
    plan.scan_limit = new_credits
    plan.description = payload.description
    plan.features = payload.features
    plan.is_active = payload.is_active
    db.commit()
    ratelimit.invalidate_settings_cache()

    auditing.record(
        db,
        "platform.plan_updated",
        org_id=admin.org_id,
        user_id=admin.id,
        detail=f"Updated plan {plan_id} (price=${payload.price_monthly}, credits={new_credits})",
        ip=client_ip(request),
    )
    db.commit()

    return {"status": "ok", "message": f"Plan {plan.name} updated successfully.", "plan": plan_id}


def _validate_public_webhook(url: str) -> str:
    clean = (url or "").strip()
    if not clean:
        return ""
    try:
        parsed = scope.parse_web(clean)
    except scope.ScopeError as exc:
        raise HTTPException(422, f"Invalid webhook URL: {exc}")
    if parsed.scope_class != "public":
        raise HTTPException(422, "Webhook URL must use a public hostname or public IP.")
    if not clean.lower().startswith("https://"):
        raise HTTPException(422, "Webhook URL must start with https://.")
    return clean


@router.put("/settings")
def update_platform_settings(payload: PlatformSettingsUpdate, request: Request,
                             admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """SuperAdmin update for platform pricing, security policy, engine toggles, and notifications."""
    updates = payload.model_dump(exclude_none=True)
    current = get_platform_settings(db)
    candidate = {**current, **updates}

    if int(candidate["min_advanced_minutes"]) > int(candidate["max_advanced_minutes"]):
        raise HTTPException(422, "Minimum advanced scan duration cannot exceed maximum advanced duration.")

    if "webhook_url" in updates:
        updates["webhook_url"] = _validate_public_webhook(updates["webhook_url"])

    now = utcnow()
    for key, val in updates.items():
        if key not in DEFAULT_PLATFORM_SETTINGS:
            continue
        encoded = json.dumps(val)
        row = db.get(PlatformSetting, key)
        if row:
            row.value = encoded
            row.updated_at = now
        else:
            db.add(PlatformSetting(key=key, value=encoded, updated_at=now))

    db.commit()
    ratelimit.invalidate_settings_cache()

    auditing.record(
        db,
        "platform.settings_updated",
        org_id=admin.org_id,
        user_id=admin.id,
        detail=f"Updated settings: {', '.join(sorted(updates.keys()))}",
        ip=client_ip(request),
    )
    db.commit()

    return {"status": "ok", "settings": get_platform_settings(db)}


@router.post("/settings/test-email")
def test_platform_email(payload: TestEmailRequest, request: Request,
                        admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Sends a verification test message through the configured SMTP relay."""
    from orion.services import email_service

    target_email = (payload.to_email or admin.email or "").strip()
    if not target_email or "@" not in target_email:
        raise HTTPException(422, "Valid recipient email address is required.")

    settings = get_platform_settings(db)
    sender_raw = str(settings.get("smtp_sender_name") or "Orion Security").strip()
    sender_safe = html.escape(sender_raw)
    delivered = email_service._send_sync(
        to_email=target_email,
        subject=f"{sender_raw} — Platform SMTP Diagnostics OK",
        html_content=(
            f"<h3>{sender_safe} Notification Test</h3>"
            "<p>Your SMTP notification transport is configured and operational.</p>"
        ),
        text_content=f"{sender_raw} Notification Test: SMTP transport is operational.",
    )
    auditing.record(
        db,
        "platform.test_email",
        org_id=admin.org_id,
        user_id=admin.id,
        detail=f"SMTP diagnostic sent={delivered} to={target_email}",
        ip=client_ip(request),
    )
    db.commit()
    return {
        "ok": delivered,
        "to_email": target_email,
        "message": (
            f"Test email dispatched to {target_email}."
            if delivered
            else "SMTP password is not set in server env; message logged in server console instead."
        ),
    }


@router.post("/settings/test-webhook")
def test_platform_webhook(payload: TestWebhookRequest, request: Request,
                          admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Validates and pings the configured platform webhook URL without allowing internal SSRF."""
    settings = get_platform_settings(db)
    raw_url = (payload.webhook_url if payload.webhook_url is not None else settings.get("webhook_url", "")) or ""
    clean_url = _validate_public_webhook(raw_url)
    if not clean_url:
        raise HTTPException(422, "Provide an https:// webhook URL first.")

    try:
        validate_outbound_url(clean_url, allow_private=False, resolve_dns=True)
    except ValueError as exc:
        raise HTTPException(422, f"Blocked webhook target: {exc}")

    event_payload = {
        "event": "orion.platform.webhook_test",
        "timestamp": utcnow().isoformat(),
        "actor": admin.username,
        "message": "Orion Security Platform diagnostic webhook test.",
    }
    try:
        with httpx.Client(
            timeout=6.0,
            follow_redirects=False,
            event_hooks=sync_ssrf_event_hooks(allow_private=False),
        ) as client:
            resp = client.post(clean_url, json=event_payload)
        ok = 200 <= resp.status_code < 300
        status_code = resp.status_code
        msg = f"Webhook responded with HTTP {status_code}."
    except Exception:
        ok = False
        status_code = 0
        msg = "Webhook delivery failed or target endpoint rejected the request."

    auditing.record(
        db,
        "platform.test_webhook",
        org_id=admin.org_id,
        user_id=admin.id,
        detail=f"Webhook test ok={ok} status={status_code}",
        ip=client_ip(request),
    )
    db.commit()
    return {"ok": ok, "status_code": status_code, "message": msg}


@router.get("/audit-logs")
def list_platform_audit_logs(limit: int = 120,
                             admin: User = Depends(require_superadmin), db: Session = Depends(get_db)):
    """Lists recent platform-wide security & billing audit trail entries for SuperAdmin."""
    safe_limit = max(10, min(int(limit or 120), 250))
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(safe_limit)).all()
    user_ids = {r.user_id for r in rows if r.user_id}
    org_ids = {r.org_id for r in rows if r.org_id}
    users = {u.id: u.username for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()} if user_ids else {}
    orgs = {o.id: o.name for o in db.scalars(select(Organization).where(Organization.id.in_(org_ids))).all()} if org_ids else {}

    return [
        {
            "id": r.id,
            "action": r.action,
            "detail": r.detail,
            "ip": r.ip,
            "username": users.get(r.user_id, "system"),
            "organization": orgs.get(r.org_id, "-"),
            "created_at": r.created_at,
        }
        for r in rows
    ]
