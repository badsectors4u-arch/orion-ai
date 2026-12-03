from datetime import datetime, timedelta, timezone

import pytest

from orion import ai_advisor, netmap, nmap_parse, plan, report, rules, scoring, scope, webcheck

XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
<host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/>
<address addr="AA:BB:CC:DD:EE:01" addrtype="mac" vendor="TP-Link Technologies"/>
<hostnames><hostname name="gw.lan" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="lighttpd" version="1.4"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port></ports></host>
<host><status state="up"/><address addr="192.168.1.20" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port></ports></host>
<host><status state="up"/><address addr="192.168.1.30" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port></ports></host>
<host><status state="down"/><address addr="192.168.1.99" addrtype="ipv4"/></host>
</nmaprun>"""


# ---------- nmap ----------
def test_parse_xml_keeps_only_up_hosts_and_open_ports():
    hosts = nmap_parse.parse_xml(XML)
    assert [h["ip"] for h in hosts] == ["192.168.1.1", "192.168.1.20", "192.168.1.30"]
    gw = hosts[0]
    assert gw["vendor"].startswith("TP-Link") and gw["hostname"] == "gw.lan"
    assert [p["port"] for p in gw["ports"]] == [23, 80]               # closed port 22 dropped
    assert gw["ports"][1]["product"] == "lighttpd"


def test_parse_rejects_entities_and_garbage():
    with pytest.raises(nmap_parse.NmapParseError):
        nmap_parse.parse_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>')
    with pytest.raises(nmap_parse.NmapParseError):
        nmap_parse.parse_xml("not xml")


def test_command_lines_are_argument_lists_with_validated_targets():
    a = nmap_parse.discovery_args("192.168.1.0/24")
    assert a[0] == "nmap" and a[-1] == "192.168.1.0/24" and "-sn" in a
    b = nmap_parse.services_args(["192.168.1.1", "192.168.1.20"], 200)
    assert b[-2:] == ["192.168.1.1", "192.168.1.20"] and "-sT" in b and "--top-ports" in b
    assert "-sS" in nmap_parse.services_args(["10.0.0.1"], 100, "syn")
    for bad in (["10.0.0.1; rm -rf /"], ["--script=evil"], ["-oN /etc/passwd"], ["::1"], ["example.com"]):
        with pytest.raises(ValueError):
            nmap_parse.services_args(bad, 100)
    with pytest.raises(ValueError):
        nmap_parse.services_args(["10.0.0.1"], 5000)
    with pytest.raises(ValueError):
        nmap_parse.discovery_args("10.0.0.0/8 --script x")


# ---------- rules ----------
def test_findings_come_only_from_observed_ports():
    hosts = nmap_parse.parse_xml(XML)
    gw = rules.findings_for_host(hosts[0], "private")
    keys = {f["rule_key"]: f for f in gw}
    assert set(keys) == {"telnet", "http-no-tls"}
    assert keys["telnet"]["severity"] == "high"
    assert "192.168.1.1:23/tcp open" in keys["telnet"]["evidence"]
    assert all(f["tool"] == "nmap" and f["evidence"] for f in gw)


def test_public_scope_raises_severity_one_level():
    hosts = nmap_parse.parse_xml(XML)
    priv = {f["rule_key"]: f["severity"] for f in rules.findings_for_host(hosts[1], "private")}
    pub = {f["rule_key"]: f["severity"] for f in rules.findings_for_host(hosts[1], "public")}
    assert priv == {"smb": "medium", "rdp": "medium"} and pub == {"smb": "high", "rdp": "high"}


def test_no_open_risky_ports_means_no_findings():
    assert rules.findings_for_host({"ip": "10.0.0.5", "ports": [{"port": 22, "proto": "tcp", "service": "ssh"}]}, "private") == []
    assert rules.findings_for_host({"ip": "10.0.0.5", "ports": []}, "private") == []


def test_https_present_removes_http_no_tls():
    host = {"ip": "10.0.0.5", "ports": [{"port": 80, "proto": "tcp"}, {"port": 443, "proto": "tcp"}]}
    assert rules.findings_for_host(host, "private") == []


def test_device_classification():
    hosts = nmap_parse.parse_xml(XML)
    assert rules.classify_device(hosts[0]) == "router"
    assert rules.classify_device(hosts[1]) == "workstation"
    assert rules.classify_device(hosts[2]) == "server"
    assert rules.classify_device({"ip": "1.1.1.1", "ports": [{"port": 9100}]}) == "printer"
    assert rules.classify_device({"ip": "1.1.1.1", "ports": [{"port": 554}]}) == "camera"
    assert rules.classify_device({"ip": "1.1.1.1", "ports": []}) == "unknown"


# ---------- plan / AI ----------
def test_plan_rules_and_validation():
    p = plan.build_plan("network", 256, "private")
    assert [s["id"] for s in p["steps"]] == ["net_discovery", "net_services", "net_classify"]
    assert p["options"]["top_ports"] == 200 and p["source"] == "rules"
    assert [s["id"] for s in plan.build_plan("network", 1, "private")["steps"]] == ["net_services", "net_classify"]
    assert plan.build_plan("network", 256, "public")["options"]["top_ports"] == 100
    assert [s["id"] for s in plan.build_plan("web", 1, "public")["steps"]] == ["web_http", "web_tls"]
    with pytest.raises(ValueError):
        plan.build_plan("cloud", 1, "public")


def test_worker_only_runs_catalog_steps_for_the_right_kind():
    tampered = {"steps": [{"id": "rm -rf"}, {"id": "web_http"}, {"id": "net_services"}, {"id": "net_services"}, "x"],
                "options": {"top_ports": 65535}}
    assert plan.validated_steps(tampered, "network") == ["net_services"]
    assert plan.validated_steps(tampered, "web") == ["web_http"]
    assert plan.validated_top_ports(tampered) == 200
    assert plan.validated_top_ports({}) == 200


def test_ai_can_only_choose_from_the_menu():
    assert ai_advisor.parse_reply('{"top_ports": 1000, "note": "Small private range"}')["top_ports"] == 1000
    for bad in ('{"top_ports": 65535}', '{"top_ports": "100; rm"}', "not json", "[1]", '{"cmd": "nmap -sS"}', None):
        assert ai_advisor.parse_reply(bad) is None
    assert "\n" not in ai_advisor.parse_reply('{"top_ports": 100, "note": "a\\nb\\u0000c"}')["note"]
    p = plan.build_plan("network", 256, "private", ai={"top_ports": 1000, "note": "x"})
    assert p["options"]["top_ports"] == 1000 and p["source"] == "ai"
    p2 = plan.build_plan("network", 256, "private", ai={"top_ports": 31337})
    assert p2["options"]["top_ports"] == 200 and p2["source"] == "rules"
    assert plan.build_plan("web", 1, "public", ai={"top_ports": 1000})["source"] == "rules"


# ---------- scoring ----------
def test_score_formula_is_deterministic():
    assert scoring.score_from_counts({}) == 100
    assert scoring.score_from_counts({"critical": 1}) == 85
    assert scoring.score_from_counts({"high": 2, "medium": 3, "low": 4, "info": 50}) == 100 - 16 - 9 - 4
    assert scoring.score_from_counts({"critical": 99}) == 0
    assert scoring.bump("low") == "medium" and scoring.bump("critical") == "critical" and scoring.bump("info") == "low"


# ---------- web ----------
GOOD = {"strict-transport-security": "max-age=1", "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer"}


def test_secure_site_has_no_findings():
    assert webcheck.analyze_http("https://a.example.com/", 200, GOOD, [], "public", "a.example.com", 443) == []


def test_missing_headers_and_cookies_are_reported_with_evidence():
    f = webcheck.analyze_http("https://a.example.com/", 200, {"server": "Apache/2.4.49", "x-powered-by": "PHP/7.4"},
                              ["sid=abc123SECRET; Path=/"], "public", "a.example.com", 443)
    keys = {x["rule_key"] for x in f}
    assert {"no-hsts", "no-csp", "no-nosniff", "no-clickjack", "server-version", "x-powered-by",
            "cookie-secure:sid", "cookie-httponly:sid", "cookie-samesite:sid"} <= keys
    assert all("abc123SECRET" not in x["evidence"] for x in f)            # cookie values are never stored
    assert [x for x in f if x["rule_key"] == "no-csp"][0]["severity"] == "medium"   # public bump


def test_plain_http_is_flagged():
    f = webcheck.analyze_http("http://intranet/", 200, GOOD, [], "private", "intranet", 80)
    assert {x["rule_key"] for x in f} == {"plain-http"} and f[0]["severity"] == "medium"


def test_tls_findings():
    now = datetime(2026, 11, 17, tzinfo=timezone.utc)
    assert webcheck.analyze_tls("h", 443, "TLSv1.3", now + timedelta(days=200), None, now, "public") == []
    expired = webcheck.analyze_tls("h", 443, "TLSv1.3", now - timedelta(days=1), None, now, "public")
    assert expired[0]["rule_key"] == "tls-expired" and expired[0]["severity"] == "high"
    soon = webcheck.analyze_tls("h", 443, "TLSv1.3", now + timedelta(days=10), None, now, "public")
    assert soon[0]["rule_key"] == "tls-expiring"
    legacy = webcheck.analyze_tls("h", 443, "TLSv1", now + timedelta(days=200), None, now, "private")
    assert legacy[0]["rule_key"] == "tls-legacy"
    bad = webcheck.analyze_tls("h", 443, "TLSv1.2", now + timedelta(days=200), "self-signed certificate", now, "private")
    assert bad[0]["rule_key"] == "tls-untrusted" and "self-signed" in bad[0]["evidence"]


def test_web_base_url():
    assert scope.web_base_url("Example.com/path?q=1") == "https://example.com"
    assert scope.web_base_url("http://Intranet:8080/x") == "http://intranet:8080"
    assert scope.web_base_url("https://example.com:443") == "https://example.com"
    assert scope.web_base_url("http://192.168.1.5:8080/a") == "http://192.168.1.5:8080"
    with pytest.raises(scope.ScopeError):
        scope.web_base_url("http://127.0.0.1")


# ---------- network map ----------
def test_network_map_structure():
    hosts = nmap_parse.parse_xml(XML)
    for h in hosts:
        h["device_type"] = rules.classify_device(h)
    m = netmap.build_map(hosts, "192.168.1.0/24")
    assert m["inferred"] is True and m["counts"]["router"] == 1 and m["counts"]["server"] == 1
    gw = [n for n in m["nodes"] if n.get("role") == "gateway"][0]
    assert gw["ip"] == "192.168.1.1" and len(m["edges"]) == 2 and all(e["from"] == gw["id"] for e in m["edges"])
    noroute = netmap.build_map([{"ip": "10.0.0.5", "ports": [{"port": 22}]}], "10.0.0.0/24")
    assert noroute["nodes"][0]["type"] == "network" and noroute["edges"] == [{"from": "network", "to": "10.0.0.5"}]
    assert netmap.build_map([], "10.0.0.0/24")["nodes"] == []


# ---------- report ----------
def test_report_is_escaped_and_evidence_based():
    f = {"severity": "high", "title": "<script>alert(1)</script>", "asset": "10.0.0.5", "port": 23, "tool": "nmap",
         "description": "d", "evidence": 'nmap reported "<img src=x onerror=1>"', "remediation": "fix", "status": "open"}
    page = report.render_html({"org_name": "Acme <b>", "generated_at": "now", "findings": [f], "hosts": [],
                               "scan": {"target": "10.0.0.0/24", "kind": "network", "status": "success", "score": 92,
                                        "plan": {"steps": [{"title": "Find live hosts", "tool": "nmap"}]}},
                               "authorization": {"value": "10.0.0.0/24", "attested_by": "alice"}})
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "<img src=x" not in page and "Acme &lt;b&gt;" in page
    assert "No finding is written by" in page and "Content-Security-Policy" in page


def test_csv_blocks_formula_injection():
    out = report.render_csv([{"severity": "low", "title": "=HYPERLINK(\"http://evil\")", "asset": "a", "port": 1,
                              "tool": "t", "evidence": "+cmd", "remediation": "-x"}])
    assert "'=HYPERLINK" in out and "'+cmd" in out and "'-x" in out
