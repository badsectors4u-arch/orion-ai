from datetime import timedelta

import pytest
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from helpers import Api, hdr
from orion import engine
from orion.errors import Cancelled
from test_scan_logic import XML

NET = "192.168.1.0/24"


def fake_nmap(args, timeout, should_cancel=lambda: False):
    return XML


@pytest.fixture()
def queued(monkeypatch):
    jobs = []
    monkeypatch.setattr("orion.api.routes.scans.enqueue_scan", lambda scan_id: jobs.append(scan_id))
    return jobs


@pytest.fixture()
def env(client, clock, queued):
    api = Api(client, clock)
    adm = api.admin_token()
    return {"c": client, "api": api, "adm": adm, "alice": api.full_login(adm, "analyst", "alice"),
            "bob": api.full_login(adm, "analyst", "bob"), "vic": api.full_login(adm, "viewer", "victor"),
            "jobs": queued}


def authorize(env, kind="network", value=NET, **kw):
    r = env["c"].post("/api/targets", headers=hdr(env["adm"]),
                      json={"kind": kind, "value": value, "i_am_authorized": True, "note": "Own network, ticket 4471", **kw})
    assert r.status_code == 201, r.text
    return r.json()


def new_scan(env, who="alice", kind="network", value=NET):
    return env["c"].post("/api/scans", headers=hdr(env[who]), json={"kind": kind, "value": value})


def run_scan(env, monkeypatch, who="alice", kind="network", value=NET):
    monkeypatch.setattr(engine, "run_cmd", fake_nmap)
    scan = new_scan(env, who, kind, value).json()
    assert env["c"].post(f"/api/scans/{scan['id']}/approve", headers=hdr(env[who])).status_code == 200
    engine.execute_scan(scan["id"])
    return env["c"].get(f"/api/scans/{scan['id']}", headers=hdr(env["adm"])).json()


# ---------- gate, plan, approval ----------
def test_scan_needs_an_authorized_target(env):
    r = new_scan(env)
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "not_authorized" and "not registered" in r.json()["detail"]["message"]
    authorize(env)
    assert new_scan(env).status_code == 201


def test_plan_is_shown_and_nothing_runs_before_approval(env):
    authorize(env)
    s = new_scan(env).json()
    assert s["status"] == "awaiting_approval" and s["plan"]["source"] == "rules"
    assert [x["id"] for x in s["plan"]["steps"]] == ["net_discovery", "net_services", "net_classify"]
    assert env["jobs"] == []
    ok = env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"])).json()
    assert ok["status"] == "queued" and env["jobs"] == [s["id"]]
    assert env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"])).status_code == 409


def test_roles_on_scans(env):
    authorize(env)
    assert new_scan(env, "vic").status_code == 403                       # viewers cannot scan
    s = new_scan(env, "alice").json()
    assert env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["bob"])).status_code == 403   # not your plan
    assert env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["vic"])).status_code == 403
    assert env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["adm"])).status_code == 200    # admin may
    assert env["c"].get("/api/scans", headers=hdr(env["vic"])).status_code == 200                        # viewers can read


def test_scan_types(env):
    authorize(env)
    assert env["c"].post("/api/scans", headers=hdr(env["alice"]), json={"kind": "advanced", "value": NET}).status_code == 400
    assert env["c"].post("/api/scans", headers=hdr(env["alice"]), json={"kind": "cloud", "value": NET}).status_code == 422
    assert new_scan(env, value="192.168.1.0/8").status_code == 403       # refused by scope rules before anything else


def test_scan_outside_authorized_range_is_refused(env):
    authorize(env, value="192.168.1.0/25")
    assert new_scan(env, value="192.168.1.0/25").status_code == 201
    assert new_scan(env, value="192.168.1.128/25").status_code == 403
    assert new_scan(env, value="192.168.1.0/24").status_code == 403


def test_one_active_scan_per_target(env):
    authorize(env)
    s = new_scan(env).json()
    env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"]))
    assert new_scan(env).status_code == 409


def test_revoking_authorization_blocks_approval_and_execution(env, monkeypatch):
    t = authorize(env)
    s = new_scan(env).json()
    env["c"].post(f"/api/targets/{t['id']}/revoke", headers=hdr(env["adm"]), json={"reason": "Engagement ended"})
    assert env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"])).status_code == 403
    # approved first, revoked afterwards: the worker re-checks and refuses
    t2 = env["c"].post(f"/api/targets/{t['id']}/reauthorize", headers=hdr(env["adm"]),
                       json={"i_am_authorized": True, "note": "renewed"}).json()
    s2 = new_scan(env, value="192.168.1.0/25").json()
    env["c"].post(f"/api/scans/{s2['id']}/approve", headers=hdr(env["alice"]))
    env["c"].post(f"/api/targets/{t2['id']}/revoke", headers=hdr(env["adm"]), json={"reason": "stop now"})
    monkeypatch.setattr(engine, "run_cmd", lambda *a, **k: pytest.fail("nmap must not run without authorization"))
    engine.execute_scan(s2["id"])
    done = env["c"].get(f"/api/scans/{s2['id']}", headers=hdr(env["adm"])).json()
    assert done["status"] == "failed" and "revoked" in done["error"]


def test_cancel(env):
    authorize(env)
    s = new_scan(env).json()
    assert env["c"].post(f"/api/scans/{s['id']}/cancel", headers=hdr(env["alice"])).json()["status"] == "cancelled"
    assert env["c"].post(f"/api/scans/{s['id']}/cancel", headers=hdr(env["alice"])).status_code == 409
    assert env["c"].post(f"/api/scans/{s['id']}/cancel", headers=hdr(env["vic"])).status_code == 403


def test_queue_outage_fails_cleanly(env, monkeypatch):
    authorize(env)
    s = new_scan(env).json()

    def broken(_):
        raise ConnectionError("redis down")
    monkeypatch.setattr("orion.api.routes.scans.enqueue_scan", broken)
    assert env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"])).status_code == 503
    assert env["c"].get(f"/api/scans/{s['id']}", headers=hdr(env["alice"])).json()["status"] == "failed"


# ---------- worker run ----------
def test_full_network_scan_end_to_end(env, monkeypatch):
    authorize(env)
    scan = run_scan(env, monkeypatch)
    assert scan["status"] == "success" and scan["progress"] == 100 and scan["host_count"] == 3
    assert scan["finding_counts"] == {"critical": 0, "high": 2, "medium": 2, "low": 2, "info": 0}
    assert scan["score"] == 100 - 2 * 8 - 2 * 3 - 2 * 1

    found = env["c"].get(f"/api/scans/{scan['id']}/findings", headers=hdr(env["vic"])).json()
    assert [f["severity"] for f in found][:2] == ["high", "high"]
    telnet = [f for f in found if f["title"] == "Telnet service exposed"][0]
    assert telnet["asset"] == "192.168.1.1" and "192.168.1.1:23/tcp open" in telnet["evidence"] and telnet["tool"] == "nmap"

    assets = {a["ip"]: a for a in env["c"].get("/api/assets", headers=hdr(env["vic"])).json()}
    assert {a["device_type"] for a in assets.values()} == {"router", "workstation", "server"}
    assert assets["192.168.1.1"]["vendor"].startswith("TP-Link")

    dash = env["c"].get("/api/dashboard", headers=hdr(env["vic"])).json()
    assert dash["open_findings"] == 6 and dash["critical_high"] == 2 and dash["security_score"] == scan["score"]
    assert dash["running_scans"] == 0 and dash["active_agents"] == 0 and dash["has_scans"] is True
    assert len(dash["score_history"]) == 30 and dash["score_history"][-1]["score"] == scan["score"]
    assert dash["distribution"]["high"] == 2 and len(dash["recent_scans"]) == 1
    assert {a["title"] for a in dash["alerts"]} == {"Telnet service exposed", "Redis exposed"}
    assert len(env["c"].get("/api/alerts", headers=hdr(env["vic"])).json()) == 2

    nets = env["c"].get("/api/network-map", headers=hdr(env["vic"])).json()
    assert len(nets) == 1 and nets[0]["host_count"] == 3
    graph = env["c"].get(f"/api/network-map/{scan['id']}", headers=hdr(env["vic"])).json()
    assert graph["inferred"] is True and len(graph["nodes"]) == 3 and len(graph["edges"]) == 2
    gw = [n for n in graph["nodes"] if n["ip"] == "192.168.1.1"][0]
    assert gw["type"] == "router" and gw["worst_severity"] == "high" and gw["open_findings"] == 2

    html = env["c"].get(f"/api/reports/{scan['id']}/html", headers=hdr(env["vic"]))
    assert html.status_code == 200 and "192.168.1.1:23/tcp open" in html.text and "No finding is written by" in html.text
    assert "default-src 'none'" in html.headers["content-security-policy"]
    csv = env["c"].get(f"/api/reports/{scan['id']}/csv", headers=hdr(env["vic"]))
    assert csv.status_code == 200 and "Telnet service exposed" in csv.text
    assert "text/csv" in csv.headers["content-type"]


def test_rescan_does_not_duplicate_and_reopens_solved(env, monkeypatch):
    authorize(env)
    first = run_scan(env, monkeypatch)
    items = env["c"].get("/api/findings", headers=hdr(env["alice"])).json()
    assert len(items) == 6
    telnet = [f for f in items if f["title"] == "Telnet service exposed"][0]
    assert env["c"].patch(f"/api/findings/{telnet['id']}", headers=hdr(env["alice"]),
                          json={"status": "solved", "note": "disabled"}).json()["status"] == "solved"
    assert env["c"].get("/api/dashboard", headers=hdr(env["alice"])).json()["open_findings"] == 5
    second = run_scan(env, monkeypatch)
    assert second["id"] != first["id"]
    items2 = env["c"].get("/api/findings", headers=hdr(env["alice"])).json()
    assert len(items2) == 6                                                # same issues, not duplicated
    again = env["c"].get(f"/api/findings/{telnet['id']}", headers=hdr(env["alice"])).json()
    assert again["status"] == "open" and "Reopened" in again["status_note"] and len(again["seen_in"]) == 2


def test_finding_triage_rules(env, monkeypatch):
    authorize(env)
    run_scan(env, monkeypatch)
    f = env["c"].get("/api/findings", headers=hdr(env["alice"])).json()[0]
    url = f"/api/findings/{f['id']}"
    assert env["c"].patch(url, headers=hdr(env["vic"]), json={"status": "solved"}).status_code == 403
    assert env["c"].patch(url, headers=hdr(env["alice"]), json={"status": "accepted"}).status_code == 422   # needs a reason
    assert env["c"].patch(url, headers=hdr(env["alice"]), json={"status": "accepted", "note": "Lab device, isolated"}).status_code == 200
    assert env["c"].patch(url, headers=hdr(env["alice"]), json={"status": "nonsense"}).status_code == 422
    assert env["c"].get("/api/findings?status=accepted", headers=hdr(env["vic"])).json()[0]["id"] == f["id"]


def test_findings_page_lists_targets_with_counts_and_filters(env, monkeypatch):
    t = authorize(env)
    run_scan(env, monkeypatch)
    rows = env["c"].get("/api/findings/targets", headers=hdr(env["vic"])).json()
    row = [r for r in rows if r["id"] == t["id"]][0]
    assert row["open_total"] == 6 and row["counts"]["high"] == 2 and row["last_scan"]
    only_high = env["c"].get(f"/api/findings?target_id={t['id']}&severity=high", headers=hdr(env["vic"])).json()
    assert len(only_high) == 2 and {f["severity"] for f in only_high} == {"high"}
    assert len(env["c"].get("/api/findings?q=redis", headers=hdr(env["vic"])).json()) == 1


def test_cancelled_by_tool_layer(env, monkeypatch):
    authorize(env)
    s = new_scan(env).json()
    env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"]))

    def cancelled(*a, **k):
        raise Cancelled()
    monkeypatch.setattr(engine, "run_cmd", cancelled)
    engine.execute_scan(s["id"])
    assert env["c"].get(f"/api/scans/{s['id']}", headers=hdr(env["alice"])).json()["status"] == "cancelled"


def test_worker_ignores_scans_that_were_not_approved(env, monkeypatch):
    authorize(env)
    s = new_scan(env).json()                     # still awaiting approval
    monkeypatch.setattr(engine, "run_cmd", lambda *a, **k: pytest.fail("must not run"))
    engine.execute_scan(s["id"])
    assert env["c"].get(f"/api/scans/{s['id']}", headers=hdr(env["alice"])).json()["status"] == "awaiting_approval"


def test_tampered_plan_cannot_add_steps(env, monkeypatch):
    from orion.db import SessionLocal
    from orion.models import Scan
    authorize(env)
    s = new_scan(env).json()
    env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"]))
    with SessionLocal() as db:
        row = db.get(Scan, s["id"])
        row.plan = {"steps": [{"id": "net_services"}, {"id": "rm -rf /"}], "options": {"top_ports": 65535}}
        db.commit()
    calls = []

    def spy(args, timeout, should_cancel=lambda: False):
        calls.append(args)
        return XML
    monkeypatch.setattr(engine, "run_cmd", spy)
    engine.execute_scan(s["id"])
    done = env["c"].get(f"/api/scans/{s['id']}", headers=hdr(env["alice"])).json()
    assert done["status"] == "failed" and "host discovery" in done["error"]   # a /24 without discovery is refused
    assert calls == []


def test_web_scan(env, monkeypatch):
    from orion import web_runner
    env["c"].post("/api/targets", headers=hdr(env["adm"]),
                  json={"kind": "web", "value": "example.com", "i_am_authorized": True, "note": "Own site, contract 12"})
    item = {"asset": "example.com", "port": None, "rule_key": "no-hsts", "severity": "medium", "tool": "orion-web",
            "title": "HSTS header missing", "description": "d", "remediation": "r",
            "evidence": "GET https://example.com/ returned HTTP 200 without a Strict-Transport-Security header."}
    monkeypatch.setattr(web_runner, "http_checks", lambda url, cls: [item])
    monkeypatch.setattr(web_runner, "tls_checks", lambda host, port, scheme, cls: ([], "No HTTPS service answered."))
    s = new_scan(env, kind="web", value="Example.com/login?x=1").json()
    assert s["target"] == "https://example.com" and [x["id"] for x in s["plan"]["steps"]] == ["web_http", "web_tls"]
    env["c"].post(f"/api/scans/{s['id']}/approve", headers=hdr(env["alice"]))
    engine.execute_scan(s["id"])
    done = env["c"].get(f"/api/scans/{s['id']}", headers=hdr(env["alice"])).json()
    assert done["status"] == "success" and done["finding_counts"]["medium"] == 1 and "No HTTPS" in done["error"]
    assert new_scan(env, kind="web", value="https://evil.com").status_code == 403


def test_stale_running_scan_is_marked_failed(env):
    from orion.db import SessionLocal
    from orion.models import Organization, Scan, User, utcnow
    with SessionLocal() as db:
        org = db.scalars(select(Organization)).first()
        user = db.scalars(select(User)).first()
        db.add(Scan(org_id=org.id, kind="network", target="10.9.0.0/24", status="running", created_by=user.id,
                    started_at=utcnow() - timedelta(hours=2), heartbeat_at=utcnow() - timedelta(hours=1)))
        db.commit()
    items = env["c"].get("/api/scans", headers=hdr(env["alice"])).json()["items"]
    assert items[0]["status"] == "failed" and "stopped responding" in items[0]["error"]


def test_reports_need_a_finished_scan(env):
    authorize(env)
    s = new_scan(env).json()
    assert env["c"].get(f"/api/reports/{s['id']}/html", headers=hdr(env["alice"])).status_code == 409
    assert env["c"].get("/api/reports/nope/html", headers=hdr(env["alice"])).status_code == 404


# ---------- websocket ----------
def test_websocket_progress_requires_a_valid_token(env, monkeypatch):
    authorize(env)
    scan = run_scan(env, monkeypatch)
    with env["c"].websocket_connect(f"/api/ws/scans/{scan['id']}") as ws:
        ws.send_json({"token": env["vic"]})
        data = ws.receive_json()
        assert data["status"] == "success" and data["progress"] == 100
    with env["c"].websocket_connect(f"/api/ws/scans/{scan['id']}") as ws:
        ws.send_json({"token": "garbage"})
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
