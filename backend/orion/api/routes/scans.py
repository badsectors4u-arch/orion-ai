from datetime import timedelta
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from orion import ai_advisor, auditing, crypto, gate, scope
from orion import plan as planmod
from orion.api.deps import client_ip, require_permission
from orion.api.schemas import ScanCreate
from orion.db import get_db
from orion.models import Asset, Finding, FindingSighting, Scan, SubscriptionPlan, User, Vulnerability, utcnow
from orion.permissions import has_permission
from orion.jobs import enqueue_scan

router = APIRouter(prefix="/api/scans", tags=["scans"])
ACTIVE = ("queued", "running")
TERMINAL = ("success", "failed", "cancelled")
STALE_AFTER = timedelta(minutes=45)
MAX_CONCURRENT_SCANS = 3


def reap_stale(db: Session, org_id: str) -> None:
    """A running scan whose worker stopped reporting is marked failed instead of hanging forever."""
    cutoff = utcnow() - STALE_AFTER
    for s in db.scalars(select(Scan).where(Scan.org_id == org_id, Scan.status == "running")).all():
        beat = s.heartbeat_at or s.started_at
        if beat is not None and (beat if beat.tzinfo else beat.replace(tzinfo=cutoff.tzinfo)) < cutoff:
            s.status, s.finished_at = "failed", utcnow()
            s.error = "The scan worker stopped responding."
            auditing.record(db, "scan.failed", org_id=org_id, user_id=s.created_by, detail="worker stopped responding")
    db.commit()


def usernames(db: Session, org_id: str) -> dict:
    return {u.id: u.username for u in db.scalars(select(User).where(User.org_id == org_id)).all()}


def _aware_dt(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=utcnow().tzinfo)


def _sanitize_plan_for_client(plan: dict) -> dict:
    if not isinstance(plan, dict):
        return {}
    clean = dict(plan)
    opts = clean.get("options")
    if isinstance(opts, dict):
        safe_opts = {k: v for k, v in opts.items() if k != "target_auth_enc"}
        clean["options"] = safe_opts
    return clean


def scan_dict(s: Scan, names: dict) -> dict:
    opts = ((s.plan or {}).get("options") or {}) if isinstance(s.plan, dict) else {}
    scan_mode = opts.get("mode", "standard")
    dur_mins = opts.get("duration_minutes")
    default_est = planmod.estimate_duration_seconds(s.kind, 1, opts.get("top_ports", 200), scan_mode, dur_mins)
    est_seconds = int(opts.get("estimated_seconds") or default_est)
    credits_cost = int(getattr(s, "credits_used", 0) or opts.get("credits_cost") or planmod.calculate_scan_credits(s.kind, scan_mode, dur_mins))
    safe_plan = _sanitize_plan_for_client(s.plan)

    now = utcnow()
    started = _aware_dt(s.started_at)
    finished = _aware_dt(s.finished_at)
    elapsed_seconds = None
    eta_seconds = None
    if started is not None:
        end_ref = finished or now
        elapsed_seconds = max(0, int((end_ref - started).total_seconds()))
    if s.status in ACTIVE:
        elapsed_val = elapsed_seconds if elapsed_seconds is not None else max(0, int((now - (_aware_dt(s.created_at) or now)).total_seconds()))
        if s.progress and s.progress >= 20 and elapsed_val >= 5:
            paced = int(elapsed_val * (100 - s.progress) / max(s.progress, 1))
            baseline_rem = max(5, est_seconds - elapsed_val)
            eta_seconds = max(5, int((paced + baseline_rem) / 2))
        else:
            eta_seconds = max(10, est_seconds - elapsed_val)

    return {
        "id": s.id, "kind": s.kind, "mode": scan_mode, "target": s.target, "name": s.name, "status": s.status,
        "duration_minutes": dur_mins, "credits_cost": credits_cost,
        "progress": s.progress, "current_step": s.current_step, "plan": safe_plan,
        "requires_auth": bool(opts.get("requires_auth") or opts.get("target_auth_enc")),
        "created_by": names.get(s.created_by, ""), "approved_by": names.get(s.approved_by or "", ""),
        "created_at": s.created_at, "started_at": s.started_at, "finished_at": s.finished_at,
        "estimated_seconds": est_seconds, "elapsed_seconds": elapsed_seconds, "eta_seconds": eta_seconds,
        "error": s.error, "score": s.score, "host_count": s.host_count,
        "finding_counts": s.finding_counts or {}, "target_id": s.target_id,
        "risk_score": getattr(s, "risk_score", None),
        "attack_graph": getattr(s, "attack_graph", {}) or {},
        "ai_analysis": getattr(s, "ai_analysis", {}) or {},
        "attack_chains": getattr(s, "attack_chains", []) or [],
        "raw_results": getattr(s, "raw_results", {}) or {},
    }


def get_scan(db: Session, scan_id: str, org_id: str) -> Scan:
    s = db.get(Scan, scan_id)
    if s is None or s.org_id != org_id:
        raise HTTPException(404, "Scan not found.")
    return s


def _not_authorized(decision) -> HTTPException:
    return HTTPException(403, {"message": decision.reason, "code": "not_authorized", "normalized": decision.normalized})


def _active_duplicate(db: Session, org_id: str, target: str, exclude_id: str = "") -> bool:
    q = select(Scan.id).where(Scan.org_id == org_id, Scan.target == target, Scan.status.in_(ACTIVE))
    if exclude_id:
        q = q.where(Scan.id != exclude_id)
    return db.scalar(q.limit(1)) is not None


def _enforce_credit_balance(db: Session, user: User, credits_cost: int) -> None:
    from orion.api.routes.platform import (
        ensure_seed_plans,
        effective_user_bonus_credits,
        org_monthly_credits_used,
    )

    if user.username == "adminbadsectors4u":
        return
    if getattr(user, "subscription_status", "active") != "active":
        raise HTTPException(403, "Your subscription is currently suspended or inactive. Please contact support.")

    ensure_seed_plans(db)
    plan_id = getattr(user, "plan", "free") or "free"
    plan = db.get(SubscriptionPlan, plan_id) or db.get(SubscriptionPlan, "free")
    base_credits = getattr(plan, "credits_limit", 100) if plan else 100
    bonus = effective_user_bonus_credits(user)
    allowed = 999999 if base_credits >= 999999 else (base_credits + bonus)
    used = org_monthly_credits_used(db, user.org_id)

    if used + credits_cost > allowed:
        remaining = max(0, allowed - used)
        raise HTTPException(
            402,
            f"Insufficient scan credits (need {credits_cost} credits, {remaining} remaining out of {allowed}). Upgrade your plan or contact administration for bonus credits.",
        )


def _enforce_concurrent_scan_limit(db: Session, org_id: str, exclude_id: str = "") -> int:
    reap_stale(db, org_id)
    q = select(func.count()).select_from(Scan).where(Scan.org_id == org_id, Scan.status.in_(ACTIVE))
    if exclude_id:
        q = q.where(Scan.id != exclude_id)
    active_count = db.scalar(q) or 0
    if active_count >= MAX_CONCURRENT_SCANS:
        raise HTTPException(
            429,
            f"Concurrent scan limit reached: maximum {MAX_CONCURRENT_SCANS} active scans allowed at the same time. Please wait for one to finish or cancel an active scan.",
        )
    return active_count


@router.post("", status_code=201)
def create_scan(payload: ScanCreate, request: Request,
                user: User = Depends(require_permission("scans:run")), db: Session = Depends(get_db)):
    """Step 1: credit & authorization gate + plan. Nothing runs until the user approves the plan."""
    from orion.api.routes.platform import ensure_seed_plans, get_platform_settings

    if payload.kind == "advanced":
        raise HTTPException(400, "Advanced scans are coming soon.")
    if payload.kind not in ("network", "web"):
        raise HTTPException(422, "Scan type must be 'network' or 'web'.")

    ensure_seed_plans(db)
    settings = get_platform_settings(db)
    is_super = (user.username == "adminbadsectors4u")
    if not is_super and settings.get("maintenance_mode", False):
        raise HTTPException(503, "Platform maintenance mode is active. New scans are temporarily paused.")

    _enforce_concurrent_scan_limit(db, user.org_id)

    mode = "advanced" if (payload.kind == "web" and (payload.mode or "").lower() == "advanced") else "standard"
    min_m = int(settings.get("min_advanced_minutes", 7))
    max_m = int(settings.get("max_advanced_minutes", 30))
    if mode == "advanced":
        dur_req = int(payload.duration_minutes if payload.duration_minutes is not None else min_m)
        if dur_req < min_m or dur_req > max_m:
            raise HTTPException(422, f"Advanced scan duration must be between {min_m} and {max_m} minutes.")
        duration_minutes = dur_req
    else:
        duration_minutes = None

    credits_cost = planmod.calculate_scan_credits(payload.kind, mode, duration_minutes, pricing=settings)
    _enforce_credit_balance(db, user, credits_cost)

    decision = gate.authorize_scan(db, user.org_id, payload.kind, payload.value)
    if not decision.allowed:
        raise _not_authorized(decision)
    parsed = scope.parse_target(payload.kind, payload.value)
    target = parsed.value if payload.kind == "network" else scope.web_base_url(payload.value)
    if _active_duplicate(db, user.org_id, target):
        raise HTTPException(409, "A scan of this target is already queued or running.")
    num = parsed.network.num_addresses if parsed.network is not None else 1
    advice = ai_advisor.advise(payload.kind, parsed.scope_class, num)
    extra_opts = {
        "enable_playwright": bool(settings.get("enable_playwright_dom_xss", True)),
        "enable_ai_deep_hunter": bool(settings.get("enable_ai_deep_hunter", True)),
        "rate_limit_rps": int(settings.get("global_rate_limit_rps", 25)),
        "requires_auth": bool(payload.requires_auth and payload.kind == "web"),
    }
    if payload.requires_auth and payload.kind == "web":
        auth_bundle = json.dumps({
            "username": (payload.auth_username or "").strip(),
            "password": payload.auth_password or "",
            "login_path": (payload.auth_login_path or "").strip(),
        })
        extra_opts["target_auth_enc"] = crypto.encrypt(auth_bundle)
        if extra_opts and (payload.auth_login_path or "").strip():
            extra_opts["auth_login_path"] = (payload.auth_login_path or "").strip()
    the_plan = planmod.build_plan(
        payload.kind, num, parsed.scope_class, advice,
        mode=mode, duration_minutes=duration_minutes, pricing=settings, extra_options=extra_opts,
    )
    scan = Scan(org_id=user.org_id, kind=payload.kind, target=target, target_id=decision.target_id,
                name=payload.name.strip(), status="awaiting_approval", plan=the_plan,
                created_by=user.id, credits_used=credits_cost)
    db.add(scan)
    db.flush()
    auditing.record(db, "scan.created", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"{scan.kind}:{scan.target} plan from {the_plan['source']}" + (" [auth]" if extra_opts["requires_auth"] else ""))
    db.commit()
    return scan_dict(scan, usernames(db, user.org_id))


@router.post("/{scan_id}/approve")
def approve_scan(scan_id: str, request: Request,
                 user: User = Depends(require_permission("scans:run")), db: Session = Depends(get_db)):
    """Step 2: a person approves the plan. Only then is the job queued."""
    scan = get_scan(db, scan_id, user.org_id)
    if scan.status != "awaiting_approval":
        raise HTTPException(409, "This scan is not waiting for approval.")
    if scan.created_by != user.id and not has_permission(user.role, "users:manage"):
        raise HTTPException(403, "Only the person who requested the scan, or an Admin, can approve its plan.")
    decision = gate.authorize_scan(db, user.org_id, scan.kind, scan.target)   # authorization may have changed since
    if not decision.allowed:
        raise _not_authorized(decision)
    _enforce_concurrent_scan_limit(db, user.org_id, exclude_id=scan.id)
    if _active_duplicate(db, user.org_id, scan.target, scan.id):
        raise HTTPException(409, "A scan of this target is already queued or running.")
    scan_cost = int(getattr(scan, "credits_used", 0) or ((scan.plan or {}).get("options") or {}).get("credits_cost") or 10)
    _enforce_credit_balance(db, user, scan_cost)
    scan.status, scan.approved_by, scan.target_id = "queued", user.id, decision.target_id
    scan.progress, scan.current_step = 0, "Queued"
    auditing.record(db, "scan.approved", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"{scan.kind}:{scan.target} steps: " + ", ".join(s["id"] for s in scan.plan.get("steps", [])))
    db.commit()
    try:
        enqueue_scan(scan.id)
    except Exception:  # noqa: BLE001 - broker down
        scan.status, scan.error, scan.finished_at = "failed", "The job queue is unavailable.", utcnow()
        db.commit()
        raise HTTPException(503, "The job queue is unavailable. Check that Redis and the scanner are running.")
    return scan_dict(scan, usernames(db, user.org_id))


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: str, request: Request,
                user: User = Depends(require_permission("scans:cancel")), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id, user.org_id)
    if scan.status in ("awaiting_approval", "queued"):
        scan.status, scan.finished_at, scan.current_step = "cancelled", utcnow(), "Cancelled"
    elif scan.status == "running":
        scan.cancel_requested = True            # the worker stops at its next check (within seconds)
    else:
        raise HTTPException(409, "This scan has already finished.")
    auditing.record(db, "scan.cancel_requested", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
                    detail=f"{scan.kind}:{scan.target}")
    db.commit()
    return scan_dict(scan, usernames(db, user.org_id))


@router.get("")
def list_scans(status: str = "", q: str = "", kind: str = "", limit: int = Query(100, ge=1, le=500),
               user: User = Depends(require_permission("scans:read")), db: Session = Depends(get_db)):
    reap_stale(db, user.org_id)
    query = select(Scan).where(Scan.org_id == user.org_id)
    if status:
        query = query.where(Scan.status == status)
    if kind:
        query = query.where(Scan.kind == kind)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.where(or_(Scan.target.ilike(like), Scan.name.ilike(like)))
    rows = db.scalars(query.order_by(Scan.created_at.desc()).limit(limit)).all()
    total = db.scalar(select(func.count()).select_from(Scan).where(Scan.org_id == user.org_id)) or 0
    active_count = db.scalar(
        select(func.count()).select_from(Scan).where(Scan.org_id == user.org_id, Scan.status.in_(ACTIVE))
    ) or 0
    names = usernames(db, user.org_id)
    return {
        "total": total,
        "active_count": active_count,
        "max_concurrent_scans": MAX_CONCURRENT_SCANS,
        "items": [scan_dict(s, names) for s in rows],
    }


@router.get("/{scan_id}")
def get_one(scan_id: str, user: User = Depends(require_permission("scans:read")), db: Session = Depends(get_db)):
    reap_stale(db, user.org_id)
    return scan_dict(get_scan(db, scan_id, user.org_id), usernames(db, user.org_id))


@router.delete("/{scan_id}")
def delete_scan(scan_id: str, request: Request,
                user: User = Depends(require_permission("scans:run")), db: Session = Depends(get_db)):
    """Deletes a scan and its generated reports, cleaning up sightings and orphan findings."""
    scan = get_scan(db, scan_id, user.org_id)
    if scan.created_by != user.id and not has_permission(user.role, "users:manage"):
        raise HTTPException(403, "Only the scan creator or an Admin can delete this scan.")
    if scan.status in ACTIVE:
        raise HTTPException(409, "Cancel the active scan before deleting it.")

    # Collect findings linked to this scan before removing sightings
    finding_ids = db.scalars(
        select(FindingSighting.finding_id).where(FindingSighting.scan_id == scan.id)
    ).all()

    db.execute(delete(FindingSighting).where(FindingSighting.scan_id == scan.id))
    db.execute(delete(Vulnerability).where(Vulnerability.scan_id == scan.id))

    for a in db.scalars(select(Asset).where(Asset.org_id == user.org_id, Asset.last_scan_id == scan.id)).all():
        a.last_scan_id = None

    removed_findings = 0
    for fid in set(finding_ids):
        latest_other = db.scalar(
            select(FindingSighting.scan_id)
            .where(FindingSighting.finding_id == fid)
            .limit(1)
        )
        if latest_other is None:
            f_row = db.get(Finding, fid)
            if f_row is not None:
                db.delete(f_row)
                removed_findings += 1
        else:
            f_row = db.get(Finding, fid)
            if f_row is not None and f_row.last_scan_id == scan.id:
                f_row.last_scan_id = latest_other

    scan_summary = f"{scan.kind}:{scan.target}"
    db.delete(scan)
    auditing.record(
        db, "scan.deleted", org_id=user.org_id, user_id=user.id, ip=client_ip(request),
        detail=f"{scan_summary} (removed_findings={removed_findings})",
    )
    db.commit()
    return {"ok": True, "deleted_scan_id": scan_id, "removed_findings": removed_findings}


@router.get("/{scan_id}/findings")
def scan_findings(scan_id: str, user: User = Depends(require_permission("findings:read")),
                  db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id, user.org_id)
    rows = db.scalars(select(Finding).join(FindingSighting, FindingSighting.finding_id == Finding.id)
                      .where(FindingSighting.scan_id == scan.id)).all()
    from orion.api.routes.findings import finding_dict, severity_sort
    return [finding_dict(f) for f in severity_sort(rows)]
