from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

from orion import gate_logic as g

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)
_next = [0]


def T(kind, value, status="approved", sub=False, days=30):
    _next[0] += 1
    exp = NOW + timedelta(days=days) if status == "approved" else None
    return NS(id=f"t{_next[0]}", kind=kind, value=value, include_subdomains=sub, status=status, expires_at=exp)


def ask(targets, kind, value):
    return g.decide(targets, kind, value, NOW)


def test_default_is_no():
    d = ask([], "network", "192.168.1.5")
    assert not d.allowed and "not registered" in d.reason


def test_approved_network_target_allows_inside_only():
    ts = [T("network", "192.168.1.0/24")]
    assert ask(ts, "network", "192.168.1.15").allowed
    assert ask(ts, "network", "192.168.1.15").target_id == ts[0].id
    assert not ask(ts, "network", "192.168.2.15").allowed
    assert not ask(ts, "network", "192.168.0.0/16").allowed


def test_pending_rejected_revoked_do_not_authorize():
    for status, word in (("pending", "approve"), ("rejected", "rejected"), ("revoked", "revoked")):
        d = ask([T("network", "10.1.0.0/24", status)], "network", "10.1.0.9")
        assert not d.allowed and word in d.reason.lower(), (status, d)


def test_expiry_is_enforced():
    t = T("network", "10.1.0.0/24")
    t.expires_at = NOW - timedelta(seconds=1)
    d = ask([t], "network", "10.1.0.9")
    assert not d.allowed and "expired" in d.reason
    t.expires_at = NOW + timedelta(seconds=1)
    assert ask([t], "network", "10.1.0.9").allowed


def test_one_approved_target_is_enough_even_if_others_revoked():
    ts = [T("network", "10.1.0.0/24", "revoked"), T("network", "10.1.0.0/16")]
    assert ask(ts, "network", "10.1.0.9").allowed


def test_web_exact_and_subdomain_rules():
    ts = [T("web", "example.com", sub=True)]
    assert ask(ts, "web", "https://shop.example.com/cart").allowed
    assert not ask(ts, "web", "https://example.com.evil.net").allowed
    assert not ask(ts, "web", "https://evil-example.com").allowed
    assert not ask([T("web", "example.com")], "web", "https://shop.example.com").allowed


def test_web_ip_request_inside_network_target():
    assert ask([T("network", "192.168.1.0/24")], "web", "http://192.168.1.9:8080/x").allowed


def test_blocked_targets_refused_even_with_matching_record():
    # a record that would cover metadata/loopback must still grant nothing
    ts = [T("network", "169.254.0.0/16"), T("network", "127.0.0.0/8"), T("web", "localhost")]
    for kind, value in (("network", "169.254.169.254"), ("network", "127.0.0.1"), ("web", "http://localhost")):
        d = ask(ts, kind, value)
        assert not d.allowed, (kind, value, d)


def test_tampered_stored_target_grants_nothing():
    ts = [T("network", "0.0.0.0/0")]          # would cover everything if trusted
    assert not ask(ts, "network", "8.8.8.8").allowed
    assert not ask(ts, "network", "192.168.1.1").allowed


def test_garbage_request_is_refused_with_reason():
    d = ask([T("network", "10.0.0.0/16")], "network", "not-an-ip")
    assert not d.allowed and d.reason
    assert not ask([], "cloud", "x").allowed


def test_initial_status_policy():
    assert g.initial_status("public", "admin") == ("approved", "admin")
    assert g.initial_status("private", "analyst") == ("approved", "auto_private")
    assert g.initial_status("public", "analyst") == ("pending", None)
    assert g.initial_status("public", "viewer") == ("pending", None)


def test_naive_datetimes_from_sqlite_are_handled():
    t = T("network", "10.1.0.0/24")
    t.expires_at = (NOW + timedelta(days=1)).replace(tzinfo=None)
    assert ask([t], "network", "10.1.0.5").allowed
