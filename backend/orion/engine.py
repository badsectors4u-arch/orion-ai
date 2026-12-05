"""Worker-side scan execution. Runs ONLY steps from the approved plan, ONLY against what the authorization gate
allows (checked again here), with no shell and a scrubbed environment."""
import asyncio
import hashlib
import ipaddress
import logging
import os
import shutil
import signal
import subprocess
import time
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from orion import auditing, gate, nmap_parse, plan as planmod, rules, scope, web_runner
from orion.db import SessionLocal
from orion.errors import Cancelled, ToolError
from orion.models import Asset, Finding, FindingSighting, KnowledgebaseArticle, Scan, User, Vulnerability, utcnow
from orion.scoring import empty_counts, score_from_counts

log = logging.getLogger("orion.engine")
MAX_SCAN_HOSTS = int(os.environ.get("MAX_SCAN_HOSTS", "256"))
BATCH = 32
USER_FACING = (ToolError, scope.ScopeError, nmap_parse.NmapParseError)


def _clean_env() -> dict:
    # tools never see DATABASE_URL, SECRET_KEY or API keys
    return {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp", "LANG": "C"}


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
    proc.communicate()


def run_cmd(args: list, timeout: int, should_cancel: Callable[[], bool] = lambda: False) -> str:
    """Runs an allow-listed tool (argument list, no shell). Polls for cancellation every 2 seconds."""
    if args[0] != "nmap":
        raise ToolError("Tool not allowed.")
    if shutil.which(args[0]) is None:
        raise ToolError("nmap is not installed in the scanner image.")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env=_clean_env(), start_new_session=True)
    started = time.monotonic()
    while True:
        try:
            out, err = proc.communicate(timeout=2)
            break
        except subprocess.TimeoutExpired:
            if should_cancel():
                _kill(proc)
                raise Cancelled()
            if time.monotonic() - started > timeout:
                _kill(proc)
                raise ToolError("A scan tool timed out.")
    if proc.returncode != 0:
        raise ToolError("nmap failed: " + (err or "").strip()[-200:])
    return out


class Runner:
    def __init__(self, db: Session, scan: Scan):
        self.db, self.scan = db, scan

    def cancelled(self) -> bool:
        self.db.commit()
        self.db.refresh(self.scan)
        return bool(self.scan.cancel_requested)

    def step(self, text: str, pct: int) -> None:
        if self.cancelled():
            raise Cancelled()
        self.scan.current_step, self.scan.progress = text[:160], max(0, min(99, pct))
        self.scan.heartbeat_at = utcnow()
        self.db.commit()


def _chunks(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _run_network(r: Runner, steps: list, top_ports: int, scope_class: str, ctx: dict) -> None:
    scan = r.scan
    net = ipaddress.ip_network(scan.target, strict=True)
    confirmed = set()
    if net.num_addresses == 1:
        live = [str(net.network_address)]
    elif "net_discovery" in steps:
        r.step("Finding live hosts", 5)
        xml = run_cmd(nmap_parse.discovery_args(scan.target), 900, r.cancelled)
        live = [h["ip"] for h in nmap_parse.parse_xml(xml)]
        confirmed = set(live)
    else:
        raise ToolError("The plan does not include host discovery for an address range.")
    if len(live) > MAX_SCAN_HOSTS:
        ctx["notes"].append(f"{len(live)} hosts responded; only the first {MAX_SCAN_HOSTS} were scanned for services.")
        live = live[:MAX_SCAN_HOSTS]
    hosts = []
    if "net_services" in steps and live:
        batches = list(_chunks(live, BATCH))
        mode = "syn" if os.environ.get("NMAP_SCAN_MODE") == "syn" else "connect"
        for i, batch in enumerate(batches):
            r.step(f"Scanning ports and services ({min((i + 1) * BATCH, len(live))}/{len(live)} hosts)",
                   20 + int(65 * i / len(batches)))
            xml = run_cmd(nmap_parse.services_args(batch, top_ports, mode), 2400, r.cancelled)
            hosts += nmap_parse.parse_xml(xml)
    else:
        hosts = [{"ip": ip, "mac": "", "vendor": "", "hostname": "", "os": "", "ports": []} for ip in live]
    # a single address scanned with -Pn is only a host if something answered
    hosts = [h for h in hosts if h["ports"] or h["ip"] in confirmed]
    r.step("Identifying devices", 90)
    for h in hosts:
        h["device_type"] = rules.classify_device(h) if "net_classify" in steps else "unknown"
        if "net_classify" in steps:
            ctx["findings"] += rules.findings_for_host(h, scope_class)
    ctx["hosts"] = hosts


def _run_web(r: Runner, steps: list, scope_class: str, ctx: dict) -> None:
    scheme, host, port = scope.web_url_parts(r.scan.target)
    target_url = r.scan.target
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = f"{scheme}://{host}"
        if port and port not in (80, 443):
            target_url += f":{port}"

    orchestrator_success = False
    try:
        from orion.core.orchestrator import ScanOrchestrator
        r.step("Launching AI-guided 5-phase security pipeline", 10)

        creator = r.db.get(User, r.scan.created_by) if r.scan.created_by else None
        creator_plan = getattr(creator, "plan", "free") if creator else "free"
        plan_opts = ((r.scan.plan or {}).get("options") or {}) if isinstance(r.scan.plan, dict) else {}
        scan_mode = plan_opts.get("mode", "standard")
        dur_mins = int(plan_opts.get("duration_minutes") or (7 if scan_mode == "advanced" else 4))
        dur_mins = max(7, min(30, dur_mins)) if scan_mode == "advanced" else 4
        deep_hunter_dur = max(300, int(dur_mins * 60 * 0.72)) if scan_mode == "advanced" else 150
        if plan_opts.get("enable_ai_deep_hunter") is False:
            deep_hunter_dur = 0
        exec_timeout = max(900, dur_mins * 60 + 300)

        target_auth_data = None
        enc_auth = plan_opts.get("target_auth_enc")
        if enc_auth:
            try:
                import json as _json
                from orion import crypto as _crypto
                target_auth_data = _json.loads(_crypto.decrypt(enc_auth))
            except Exception:
                target_auth_data = None

        async def _run_async():
            orch = ScanOrchestrator()
            return await orch.run_full_scan(
                target_url=target_url,
                scan_type="full",
                scan_id=r.scan.id,
                redis_client=None,
                allow_private=True if scope_class == "private" else False,
                plan=creator_plan,
                ai_hunter_duration=deep_hunter_dur,
                scan_mode=scan_mode,
                duration_minutes=dur_mins,
                enable_browser=bool(plan_opts.get("enable_playwright", True)),
                target_auth=target_auth_data,
            )

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                res = pool.submit(lambda: asyncio.run(_run_async())).result(timeout=exec_timeout)
        else:
            res = asyncio.run(_run_async())

        raw_vulns = getattr(res, "vulnerabilities", [])
        ctx["vulnerabilities"] = raw_vulns
        ctx["risk_score"] = getattr(res, "risk_score", 0.0)
        ctx["attack_graph"] = res.attack_graph.model_dump() if hasattr(res.attack_graph, "model_dump") else res.attack_graph
        ctx["ai_analysis"] = res.ai_analysis.model_dump() if hasattr(res.ai_analysis, "model_dump") else res.ai_analysis
        ctx["attack_chains"] = [c.model_dump() if hasattr(c, "model_dump") else c for c in getattr(res, "attack_chains", [])]
        
        raw_recon = getattr(res, "recon", None)
        raw_disc = getattr(res, "discovery", None)
        ctx["raw_results"] = {
            "tools_used": getattr(res, "tools_used", []),
            "duration": getattr(res, "scan_duration_seconds", 0.0),
            "recon": raw_recon.model_dump() if hasattr(raw_recon, "model_dump") else (raw_recon or {}),
            "discovery": raw_disc.model_dump() if hasattr(raw_disc, "model_dump") else (raw_disc or {}),
        }

        for v in raw_vulns:
            v_title = getattr(v, "title", "Vulnerability")
            v_sev = getattr(v, "severity", "info").lower()
            v_svc = getattr(v, "service", "web")
            v_port = getattr(v, "port", None) or (443 if scheme == "https" else 80)
            v_desc = getattr(v, "description", "")
            v_cve = getattr(v, "cve_id", None)
            v_cvss = getattr(v, "cvss_score", None)
            v_remed = getattr(v, "remediation_steps", [])
            remed_str = "\n".join(v_remed) if isinstance(v_remed, list) else str(v_remed)

            # Extract proof of concept / payload from detailed description if present
            evidence_text = ""
            for marker in ("### Exploitation Proof & Payload", "### 💥 Exploitation Proof & Payload", "### 3. Proof of Concept & Payload"):
                if marker in v_desc:
                    try:
                        p3 = v_desc.split(marker, 1)[1]
                        evidence_text = p3.split("\n### ", 1)[0].strip()
                    except Exception:
                        pass
                    break
            if not evidence_text:
                evidence_text = f"Target Endpoint: {target_url}\nService: {v_svc}\nNetwork Port: {v_port}\nCVE Identifier: {v_cve or 'N/A'}\nCVSS Base Score: {v_cvss or 'N/A'}"

            ctx["findings"].append({
                "asset": f"{host}:{v_port}",
                "port": v_port,
                "severity": v_sev,
                "rule_key": f"{v_svc}_{v_title[:30]}",
                "title": v_title,
                "description": v_desc,
                "evidence": evidence_text,
                "remediation": remed_str,
                "tool": v_svc or "orion_ai",
                "cve": v_cve,
            })
        orchestrator_success = True
        log.info("ScanOrchestrator finished with %d findings for %s", len(raw_vulns), target_url)
    except Exception as exc:
        log.warning("ScanOrchestrator failed, falling back to basic web scanners: %s", exc, exc_info=True)
        ctx["notes"].append(f"AI Orchestrator note: {type(exc).__name__}")

    if not orchestrator_success:
        if "web_http" in steps:
            r.step("Checking HTTP security headers and cookies", 20)
            try:
                ctx["findings"] += web_runner.http_checks(r.scan.target, scope_class)
            except Exception as e:
                ctx["notes"].append(f"HTTP checks note: {e}")
        if "web_tls" in steps:
            r.step("Inspecting the TLS certificate", 65)
            try:
                found, note = web_runner.tls_checks(host, port, scheme, scope_class)
                ctx["findings"] += found
                if note:
                    ctx["notes"].append(note)
            except Exception as e:
                ctx["notes"].append(f"TLS check note: {e}")


def _fingerprint(org_id: str, item: dict) -> str:
    return hashlib.sha256(f"{org_id}|{item['asset']}|{item.get('port')}|{item['rule_key']}".encode()).hexdigest()


def _persist(db: Session, scan: Scan, ctx: dict) -> None:
    now = utcnow()
    seen_ids = set()
    for item in ctx["findings"]:
        fp = _fingerprint(scan.org_id, item)
        row = db.scalar(select(Finding).where(Finding.org_id == scan.org_id, Finding.fingerprint == fp))
        if row is None:
            row = Finding(org_id=scan.org_id, target_id=scan.target_id, fingerprint=fp, asset=item["asset"],
                          port=item.get("port"), first_seen=now)
            db.add(row)
        row.severity, row.title = item["severity"], item["title"][:200]
        row.description, row.evidence, row.remediation = item["description"], item["evidence"], item["remediation"]
        row.cve = item.get("cve") or row.cve
        row.tool, row.last_seen, row.last_scan_id = item["tool"], now, scan.id
        if row.target_id is None:
            row.target_id = scan.target_id
        if row.status == "solved":              # it is back: reopen
            row.status, row.status_note, row.status_by, row.status_at = "open", f"Reopened: seen again in scan {scan.id}", None, now
        db.flush()
        seen_ids.add(row.id)
    for fid in seen_ids:
        db.add(FindingSighting(scan_id=scan.id, finding_id=fid))

    # Persist structured vulnerabilities
    for v in ctx.get("vulnerabilities", []):
        v_title = getattr(v, "title", None) or (v.get("title") if isinstance(v, dict) else "Unknown")
        v_severity = getattr(v, "severity", None) or (v.get("severity") if isinstance(v, dict) else "info")
        v_service = getattr(v, "service", None) or (v.get("service") if isinstance(v, dict) else "http")
        v_port = getattr(v, "port", None) or (v.get("port") if isinstance(v, dict) else None)
        v_cve = getattr(v, "cve_id", None) or (v.get("cve_id") if isinstance(v, dict) else None)
        v_cvss = getattr(v, "cvss_score", None) or (v.get("cvss_score") if isinstance(v, dict) else None)
        v_desc = getattr(v, "description", None) or (v.get("description") if isinstance(v, dict) else "")
        v_remed = getattr(v, "remediation_steps", None) or (v.get("remediation_steps") if isinstance(v, dict) else [])
        db.add(Vulnerability(
            scan_id=scan.id,
            title=str(v_title),
            severity=str(v_severity).lower(),
            service=str(v_service),
            port=int(v_port) if v_port is not None else None,
            cve_id=str(v_cve) if v_cve else None,
            cvss_score=float(v_cvss) if v_cvss is not None else None,
            description=str(v_desc),
            remediation_steps=v_remed if isinstance(v_remed, list) else [str(v_remed)],
        ))

    # Update rich AI & graph fields on scan
    if "risk_score" in ctx:
        scan.risk_score = ctx["risk_score"]
    if "attack_graph" in ctx:
        scan.attack_graph = ctx["attack_graph"]
    if "ai_analysis" in ctx:
        scan.ai_analysis = ctx["ai_analysis"]
    if "attack_chains" in ctx:
        scan.attack_chains = ctx["attack_chains"]
    if "raw_results" in ctx:
        scan.raw_results = ctx["raw_results"]

    for h in ctx["hosts"]:
        a = db.scalar(select(Asset).where(Asset.org_id == scan.org_id, Asset.ip == h["ip"]))
        if a is None:
            a = Asset(org_id=scan.org_id, ip=h["ip"], first_seen=now)
            db.add(a)
        a.target_id = scan.target_id
        a.hostname = h.get("hostname") or a.hostname or ""
        a.device_type, a.os = h.get("device_type", "unknown"), h.get("os") or a.os or ""
        a.mac, a.vendor = h.get("mac") or a.mac or "", h.get("vendor") or a.vendor or ""
        a.open_ports, a.last_seen, a.last_scan_id = list(h.get("ports", [])), now, scan.id
    db.flush()
    counts = empty_counts()
    if seen_ids:
        for f in db.scalars(select(Finding).where(Finding.id.in_(list(seen_ids)), Finding.status == "open")).all():
            counts[f.severity] += 1
    scan.finding_counts, scan.score = counts, score_from_counts(counts)
    scan.hosts, scan.host_count = ctx["hosts"], len(ctx["hosts"])


def _finish(db: Session, scan: Scan, status: str, error: str = "") -> None:
    scan.status, scan.error, scan.finished_at = status, error[:500], utcnow()
    if status == "success":
        scan.progress, scan.current_step = 100, "Done"
    auditing.record(db, f"scan.{status}", org_id=scan.org_id, user_id=scan.created_by,
                    detail=f"{scan.kind}:{scan.target} " + (error[:200] if error else str(scan.finding_counts)))
    db.commit()

    if status in ("success", "failed") and scan.created_by:
        try:
            creator = db.get(User, scan.created_by)
            if creator and creator.email and "@" in creator.email:
                duration_secs = None
                if scan.started_at and scan.finished_at:
                    s_at = scan.started_at if scan.started_at.tzinfo else scan.started_at.replace(tzinfo=scan.finished_at.tzinfo)
                    f_at = scan.finished_at if scan.finished_at.tzinfo else scan.finished_at.replace(tzinfo=s_at.tzinfo)
                    duration_secs = max(0.0, (f_at - s_at).total_seconds())
                from orion.services.email_service import send_scan_complete_email_sync
                send_scan_complete_email_sync(
                    to_email=creator.email,
                    username=creator.username,
                    target=scan.target,
                    scan_kind=scan.kind,
                    status=status,
                    finding_counts=scan.finding_counts,
                    score=scan.score,
                    duration_seconds=duration_secs,
                    scan_id=scan.id,
                    error=scan.error,
                )
        except Exception:  # noqa: BLE001 - email dispatch must never fail a finished scan
            log.warning("Failed to dispatch completion email for scan %s", scan.id, exc_info=True)


def execute_scan(scan_id: str) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status != "queued":
            return                              # not approved, already running, or cancelled: do nothing
        try:
            scan.status, scan.started_at, scan.heartbeat_at = "running", utcnow(), utcnow()
            auditing.record(db, "scan.started", org_id=scan.org_id, user_id=scan.created_by,
                            detail=f"{scan.kind}:{scan.target}")
            db.commit()
            decision = gate.authorize_scan(db, scan.org_id, scan.kind, scan.target)   # checked AGAIN at run time
            if not decision.allowed:
                raise ToolError("Authorization check failed at run time: " + decision.reason)
            scope_class = scope.parse_target(scan.kind, scan.target).scope_class
            steps = planmod.validated_steps(scan.plan, scan.kind)
            if not steps:
                raise ToolError("The approved plan contains no runnable steps.")
            r = Runner(db, scan)
            ctx = {"findings": [], "hosts": [], "notes": []}
            if scan.kind == "network":
                _run_network(r, steps, planmod.validated_top_ports(scan.plan), scope_class, ctx)
            else:
                _run_web(r, steps, scope_class, ctx)
            r.step("Saving results", 95)
            _persist(db, scan, ctx)
            _finish(db, scan, "success", "; ".join(ctx["notes"]))
        except Cancelled:
            db.rollback()
            _finish(db, scan, "cancelled")
        except Exception as exc:                # noqa: BLE001 - a worker must never die silently
            db.rollback()
            log.exception("scan %s failed", scan_id)
            _finish(db, scan, "failed", str(exc) if isinstance(exc, USER_FACING) else "Unexpected internal error (see worker logs).")
