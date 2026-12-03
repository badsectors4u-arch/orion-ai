import socket

import pytest

from orion import scope
from orion.scope import ScopeError


def net(v):
    return scope.parse_network(v)


def web(v, sub=False):
    return scope.parse_web(v, sub)


# ---------- what may be registered ----------
def test_single_ip_becomes_slash_32_and_is_private():
    s = net("192.168.1.15")
    assert s.value == "192.168.1.15/32" and s.scope_class == "private"


def test_host_bits_are_normalized():
    assert net("192.168.1.77/24").value == "192.168.1.0/24"


@pytest.mark.parametrize("bad", [
    "127.0.0.1", "127.0.0.0/8", "169.254.169.254", "169.254.0.0/16", "0.0.0.0/0", "0.0.0.0",
    "224.0.0.1", "255.255.255.255", "240.0.0.0/4",
])
def test_blocked_ranges_are_refused(bad):
    with pytest.raises(ScopeError):
        net(bad)


@pytest.mark.parametrize("bad", ["", "   ", "abc", "10.0.0.0/33", "10.0.0.1, 10.0.0.2", "10.0.0.1 10.0.0.2", "::1", "fe80::/10"])
def test_garbage_is_refused(bad):
    with pytest.raises(ScopeError):
        net(bad)


def test_size_limits():
    assert net("10.0.0.0/16").scope_class == "private"
    with pytest.raises(ScopeError):
        net("10.0.0.0/8")              # internal: max /16
    assert net("8.8.8.0/24").scope_class == "public"
    with pytest.raises(ScopeError):
        net("8.8.0.0/16")              # public: max /24


def test_range_that_straddles_private_space_counts_as_public():
    with pytest.raises(ScopeError):    # 192.168.0.0/15 is not inside 192.168.0.0/16 -> public -> too large
        net("192.168.0.0/15")


def test_web_url_is_reduced_to_host():
    s = web("HTTPS://App.Example.com:8443/path?q=1#frag")
    assert s.value == "app.example.com" and s.scope_class == "public" and s.host == "app.example.com"
    assert web("app.example.com").value == "app.example.com"
    assert web("example.com.").value == "example.com"


def test_web_private_hostnames():
    assert web("intranet").scope_class == "private"
    assert web("wiki.corp").scope_class == "private"
    assert web("printer.local").scope_class == "private"
    assert web("http://192.168.1.5:8080").scope_class == "private"
    assert web("http://192.168.1.5:8080").network is not None


@pytest.mark.parametrize("bad", [
    "", "ftp://example.com", "http://user:pw@example.com", "http://localhost", "http://x.localhost",
    "http://127.0.0.1", "http://169.254.169.254/latest/meta-data", "http://metadata.google.internal",
    "*.example.com", "http://[::1]/", "http://exa mple.com", "http://example.com:99999", "http://-bad-.com",
])
def test_bad_web_targets_refused(bad):
    with pytest.raises(ScopeError):
        web(bad)


def test_subdomains_only_for_hostnames():
    assert web("example.com", True).include_subdomains is True
    with pytest.raises(ScopeError):
        web("192.168.1.5", True)
    with pytest.raises(ScopeError):
        scope.parse_target("network", "10.0.0.0/24", include_subdomains=True)


def test_unknown_kind():
    with pytest.raises(ScopeError):
        scope.parse_target("cloud", "x")


# ---------- what a request may touch ----------
def test_network_coverage():
    t = net("192.168.1.0/24")
    assert scope.covers(t, net("192.168.1.15"))
    assert scope.covers(t, net("192.168.1.0/24"))
    assert scope.covers(t, net("192.168.1.128/25"))
    assert not scope.covers(t, net("192.168.2.5"))
    assert not scope.covers(t, net("192.168.0.0/16"))       # bigger than what was authorized


def test_web_ip_request_inside_network_target():
    assert scope.covers(net("192.168.1.0/24"), web("http://192.168.1.9:8080/admin"))
    assert not scope.covers(net("192.168.1.0/24"), web("http://192.168.7.9"))


def test_hostname_coverage_exact_and_subdomains():
    exact = web("example.com")
    assert scope.covers(exact, web("https://example.com/login"))
    assert not scope.covers(exact, web("api.example.com"))
    sub = web("example.com", True)
    assert scope.covers(sub, web("https://api.example.com"))
    assert scope.covers(sub, web("a.b.example.com"))
    assert not scope.covers(sub, web("evil-example.com"))           # suffix trick
    assert not scope.covers(sub, web("example.com.evil.net"))       # prefix trick


def test_hostname_never_assumed_inside_ip_range():
    assert not scope.covers(net("192.168.1.0/24"), web("intranet"))
    assert not scope.covers(web("intranet"), net("192.168.1.5"))


# ---------- run-time DNS re-check ----------
def test_check_resolved():
    assert scope.check_resolved("public", ["93.184.216.34"]) is None
    assert scope.check_resolved("private", ["10.1.2.3"]) is None
    assert "internal" in scope.check_resolved("public", ["10.1.2.3"])          # rebinding to LAN
    assert "blocked" in scope.check_resolved("public", ["169.254.169.254"])
    assert "blocked" in scope.check_resolved("private", ["127.0.0.1"])
    assert "blocked" in scope.check_resolved("private", ["::ffff:127.0.0.1"])   # mapped v6 trick
    assert scope.check_resolved("public", ["::1"]) is not None
    assert scope.check_resolved("public", []) is not None
    assert scope.check_resolved("public", ["93.184.216.34", "10.0.0.5"]) is not None  # ANY bad answer blocks


def test_resolve_host_uses_injected_resolver():
    fake = lambda host, port, proto=0: [(2, 1, 6, "", ("93.184.216.34", 0)), (2, 1, 6, "", ("93.184.216.34", 0))]
    assert scope.resolve_host("example.com", fake) == ["93.184.216.34"]

    def failing(*a, **k):
        raise socket.gaierror()
    with pytest.raises(ScopeError):
        scope.resolve_host("nope.invalid", failing)
