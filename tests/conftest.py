import os
import sys
import time

os.environ["SECRET_KEY"] = "s" * 48
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["SETUP_TOKEN"] = "test-setup-token-1234567890"
os.environ["BCRYPT_ROUNDS"] = "4"  # fast hashing in tests only
os.environ["AGENTS_CHECK"] = "0"      # no Celery broker in tests
os.environ["AI_PROVIDER"] = "none"
os.environ["WEBAUTHN_RP_ID"] = "localhost"
os.environ["WEBAUTHN_ORIGINS"] = "http://localhost"
os.environ["ORION_TESTING"] = "1"
os.environ["APP_ENV"] = "test"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
sys.path.insert(0, os.path.dirname(__file__))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


class Clock:
    """Fake clock for TOTP: each login moves to a fresh 30 s step so codes are never reused."""

    def __init__(self):
        self.t = time.time()

    def advance(self, seconds: int = 31) -> float:
        self.t += seconds
        return self.t


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    from orion import totp
    c = Clock()
    monkeypatch.setattr(totp, "_now", lambda: c.t)
    return c


@pytest.fixture()
def client():
    from orion import models, ratelimit  # noqa: F401
    from orion.api.main import app
    from orion.db import Base, engine
    ratelimit.reset()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with TestClient(app) as c:
        yield c
    ratelimit.reset()
