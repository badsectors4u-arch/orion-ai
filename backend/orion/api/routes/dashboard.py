import os
import time
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from orion import ai_advisor
from orion.api.deps import require_permission
from orion.api.routes.scans import reap_stale, scan_dict, usernames
from orion.db import get_db
from orion.models import Asset, Finding, Scan, Target, User, utcnow
from orion.scoring import empty_counts, score_from_counts

router = APIRouter(prefix="/api", tags=["dashboard"])
_agents = {"at": 0.0, "n": 0}


def agents_count() -> int:
    """Number of scanner workers answering on the job queue (cached for 15 s)."""
    if os.environ.get("AGENTS_CHECK", "1") == "0":
        return 0
    if time.monotonic() - _agents["at"] < 15:
        return _agents["n"]
    n = 0
    try:
        from orion.tasks.celery_app import celery_app
        n = len(celery_app.control.inspect(timeout=1.0).ping() or {})
    except Exception:  # noqa: BLE001 - broker down means 0 agents, not an error page
        n = 0
    _agents.update(at=time.monotonic(), n=n)
    return n


def open_counts(db: Session, org_id: str) -> dict:
    counts = empty_counts()
    for sev, n in db.execute(select(Finding.severity, func.count()).where(
            Finding.org_id == org_id, Finding.status == "open").group_by(Finding.severity)).all():
        counts[sev] = n
    return counts


def score_history(db: Session, org_id: str, days: int = 30) -> list:
    """Daily security score = average score of the scans completed that day; days without a scan carry the last value."""
    today = utcnow().date()
    start = today - timedelta(days=days - 1)
    rows = db.execute(select(Scan.finished_at, Scan.score).where(
        Scan.org_id == org_id, Scan.status == "success", Scan.score.is_not(None),
        Scan.finished_at.is_not(None)).order_by(Scan.finished_at)).all()
    by_day, before = {}, None
    for finished, score in rows:
        d = finished.date()
        if d < start:
            before = score
        else:
            by_day.setdefault(d, []).append(score)
    out, last = [], before
    for i in range(days):
        d = start + timedelta(days=i)
        if d in by_day:
            last = round(sum(by_day[d]) / len(by_day[d]))
        out.append({"date": d.isoformat(), "score": last})
    return out


def build_alerts(db: Session, org_id: str, limit: int) -> list:
    alerts = []
    for f in db.scalars(select(Finding).where(
            Finding.org_id == org_id, Finding.status == "open", Finding.severity.in_(("critical", "high")))
            .order_by(Finding.first_seen.desc()).limit(limit)).all():
        alerts.append({"id": "f:" + f.id, "type": "finding", "severity": f.severity, "title": f.title,
                       "asset": f.asset + (f":{f.port}" if f.port else ""), "time": f.first_seen,
                       "finding_id": f.id, "target_id": f.target_id})
    cutoff = utcnow() - timedelta(days=7)
    for s in db.scalars(select(Scan).where(Scan.org_id == org_id, Scan.status == "failed",
                                           Scan.finished_at >= cutoff).order_by(Scan.finished_at.desc()).limit(limit)).all():
        alerts.append({"id": "s:" + s.id, "type": "scan_failed", "severity": "medium", "title": "Scan failed",
                       "asset": s.target, "time": s.finished_at, "scan_id": s.id, "detail": s.error})
    alerts.sort(key=lambda a: a["time"].timestamp() if a["time"] else 0, reverse=True)
    return alerts[:limit]


@router.get("/dashboard")
def dashboard(user: User = Depends(require_permission("dashboard:read")), db: Session = Depends(get_db)):
    reap_stale(db, user.org_id)
    counts = open_counts(db, user.org_id)
    running = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.org_id == user.org_id, Scan.status.in_(("running", "queued")))) or 0
    recent = db.scalars(select(Scan).where(Scan.org_id == user.org_id).order_by(Scan.created_at.desc()).limit(6)).all()
    names = usernames(db, user.org_id)

    # Finding status & tool breakdown
    findings_by_status = {"open": 0, "solved": 0, "accepted": 0, "false_positive": 0}
    for st, n in db.execute(select(Finding.status, func.count()).where(
            Finding.org_id == user.org_id).group_by(Finding.status)).all():
        if st in findings_by_status:
            findings_by_status[st] = n
        else:
            findings_by_status[st] = findings_by_status.get(st, 0) + n
    total_findings = sum(findings_by_status.values())
    resolved_findings = (
        findings_by_status["solved"] + findings_by_status["accepted"] + findings_by_status["false_positive"]
    )
    remediation_rate = round(100 * resolved_findings / total_findings) if total_findings else 0

    tool_rows = db.execute(
        select(Finding.tool, func.count()).where(
            Finding.org_id == user.org_id, Finding.status == "open"
        ).group_by(Finding.tool)
    ).all()
    tool_coverage = sorted(
        [{"tool": (t or "orion"), "count": n} for t, n in tool_rows if n > 0],
        key=lambda x: x["count"],
        reverse=True,
    )[:8]

    # Top risky assets from open findings
    open_rows = db.execute(
        select(Finding.asset, Finding.severity, Finding.target_id).where(
            Finding.org_id == user.org_id, Finding.status == "open"
        )
    ).all()
    asset_map: dict[str, dict] = {}
    for asset_name, sev, tgt_id in open_rows:
        bucket = asset_map.setdefault(asset_name, {
            "asset": asset_name, "target_id": tgt_id, "open_count": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
        })
        bucket["open_count"] += 1
        if sev in bucket:
            bucket[sev] += 1
        if not bucket["target_id"] and tgt_id:
            bucket["target_id"] = tgt_id
    top_risky_assets = sorted(
        asset_map.values(),
        key=lambda x: (x["critical"] * 100 + x["high"] * 20 + x["open_count"]),
        reverse=True,
    )[:5]

    recent_findings_rows = db.scalars(
        select(Finding).where(Finding.org_id == user.org_id, Finding.status == "open")
        .order_by(Finding.first_seen.desc()).limit(6)
    ).all()
    recent_findings = [
        {
            "id": f.id, "title": f.title, "severity": f.severity,
            "asset": f.asset + (f":{f.port}" if f.port else ""),
            "tool": f.tool or "orion", "cve": f.cve,
            "first_seen": f.first_seen, "last_scan_id": f.last_scan_id,
        }
        for f in recent_findings_rows
    ]

    # Scan aggregate stats + 14-day scan volume
    all_scans = db.execute(
        select(Scan.status, Scan.kind, Scan.started_at, Scan.finished_at, Scan.created_at, Scan.finding_counts)
        .where(Scan.org_id == user.org_id)
    ).all()
    scan_stats = {
        "total": len(all_scans), "success": 0, "failed": 0, "running": 0,
        "awaiting_approval": 0, "network": 0, "web": 0, "avg_duration_seconds": 0,
    }
    durations: list[float] = []
    today = utcnow().date()
    days_14 = [today - timedelta(days=i) for i in range(13, -1, -1)]
    volume_map = {d: {"date": d.isoformat(), "scans": 0, "findings": 0} for d in days_14}

    for st, kind, started, finished, created, fcounts in all_scans:
        if st in scan_stats:
            scan_stats[st] += 1
        elif st == "queued":
            scan_stats["running"] += 1
        if kind in ("network", "web"):
            scan_stats[kind] += 1
        if started and finished:
            s_dt = started if started.tzinfo else started.replace(tzinfo=finished.tzinfo)
            f_dt = finished if finished.tzinfo else finished.replace(tzinfo=s_dt.tzinfo)
            dur = (f_dt - s_dt).total_seconds()
            if dur >= 0:
                durations.append(dur)
        ref_dt = finished or created
        if ref_dt is not None:
            ref_d = ref_dt.date()
            if ref_d in volume_map:
                volume_map[ref_d]["scans"] += 1
                if isinstance(fcounts, dict):
                    volume_map[ref_d]["findings"] += sum(int(v or 0) for v in fcounts.values())

    if durations:
        scan_stats["avg_duration_seconds"] = round(sum(durations) / len(durations))

    total_assets = db.scalar(select(func.count()).select_from(Asset).where(Asset.org_id == user.org_id)) or 0
    target_rows = db.execute(
        select(Target.kind, func.count()).where(
            Target.org_id == user.org_id, Target.status == "approved"
        ).group_by(Target.kind)
    ).all()
    target_counts = {k: n for k, n in target_rows}
    assets_summary = {
        "total_assets": total_assets,
        "authorized_targets": sum(target_counts.values()),
        "web_targets": target_counts.get("web", 0),
        "network_targets": target_counts.get("network", 0),
    }

    return {
        "security_score": score_from_counts(counts), "running_scans": running, "active_agents": agents_count(),
        "open_findings": sum(counts.values()), "critical_high": counts["critical"] + counts["high"],
        "distribution": counts, "score_history": score_history(db, user.org_id),
        "recent_scans": [scan_dict(s, names) for s in recent],
        "alerts": build_alerts(db, user.org_id, 15),
        "has_scans": scan_stats["total"] > 0,
        "findings_by_status": findings_by_status,
        "remediation_rate": remediation_rate,
        "scan_stats": scan_stats,
        "assets_summary": assets_summary,
        "top_risky_assets": top_risky_assets,
        "recent_findings": recent_findings,
        "tool_coverage": tool_coverage,
        "scan_volume": [volume_map[d] for d in days_14],
    }


@router.get("/alerts")
def alerts(limit: int = Query(100, ge=1, le=300), user: User = Depends(require_permission("dashboard:read")),
           db: Session = Depends(get_db)):
    return build_alerts(db, user.org_id, limit)


@router.get("/settings/ai")
def ai_settings(user: User = Depends(require_permission("settings:manage"))):
    """Whether the optional AI advisor is configured. Keys are never returned."""
    return ai_advisor.status()
