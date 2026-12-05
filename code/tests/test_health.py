import pytest

from orion import config


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_weak_secret_rejected(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "CHANGE_ME")
    with pytest.raises(config.ConfigError):
        config.get_secret_key()
