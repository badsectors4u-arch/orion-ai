import base64

from orion import crypto, totp

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode().rstrip("=")


def test_rfc6238_vectors():
    # RFC 6238 appendix B (SHA-1); 6-digit values are the last 6 of the 8-digit ones
    assert totp.code_at(RFC_SECRET, 59) == "287082"
    assert totp.code_at(RFC_SECRET, 1111111109) == "081804"
    assert totp.code_at(RFC_SECRET, 2000000000) == "279037"


def test_verify_window_and_replay(monkeypatch):
    monkeypatch.setattr(totp, "_now", lambda: 1111111109.0)
    step = int(1111111109 // 30)
    assert totp.verify(RFC_SECRET, "081804") == step
    assert totp.verify(RFC_SECRET, "081804", last_step=step) is None      # replay rejected
    assert totp.verify(RFC_SECRET, "000000") is None
    assert totp.verify(RFC_SECRET, "12345") is None                        # wrong length
    monkeypatch.setattr(totp, "_now", lambda: 1111111109.0 + 300)         # code from 10 steps ago
    assert totp.verify(RFC_SECRET, "081804") is None


def test_secret_encryption_roundtrip():
    enc = crypto.encrypt("JBSWY3DPEHPK3PXP")
    assert "JBSWY3DPEHPK3PXP" not in enc
    assert crypto.decrypt(enc) == "JBSWY3DPEHPK3PXP"


def test_recovery_code_hash_ignores_formatting():
    assert crypto.hash_recovery_code("ABCDE-12345") == crypto.hash_recovery_code("abcde12345")
    assert crypto.hash_recovery_code("abcde-12345") != crypto.hash_recovery_code("abcde-12346")
