"""Thread-safe bounded-memory sliding-window rate limiter & ASGI throttling middleware."""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, Optional

from fastapi import Depends, HTTPException, Request
from starlette.responses import JSONResponse

from orion.api.deps import client_ip, get_current_user

logger = logging.getLogger(__name__)

_MAX_BUCKETS = 12000
_SETTINGS_CACHE_TTL = 10.0


class SlidingWindowLimiter:
    """In-memory sliding-window rate limiter with bounded bucket eviction."""

    def __init__(self, max_buckets: int = _MAX_BUCKETS):
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}
        self._max_buckets = max_buckets

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - max(1, window_seconds)
        with self._lock:
            if len(self._buckets) >= self._max_buckets and key not in self._buckets:
                # Evict oldest/idle buckets to prevent memory exhaustion under spray
                stale = [k for k, q in self._buckets.items() if not q or q[-1] < cutoff]
                for k in stale[: len(stale) or 500]:
                    self._buckets.pop(k, None)
                if len(self._buckets) >= self._max_buckets:
                    first_k = next(iter(self._buckets), None)
                    if first_k is not None:
                        self._buckets.pop(first_k, None)

            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max(1, limit):
                retry = max(1, int(window_seconds - (now - q[0])) + 1)
                return False, retry
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


_limiter = SlidingWindowLimiter()
_rps_cache: Dict[str, float] = {"rps": 25.0, "expires": 0.0}


def is_enabled() -> bool:
    """Rate limiter runs in all non-test environments (and when ORION_TESTING='0' in tests)."""
    return os.environ.get("ORION_TESTING", "0").strip() != "1"


def reset() -> None:
    _limiter.reset()
    _rps_cache["expires"] = 0.0


def invalidate_settings_cache() -> None:
    _rps_cache["expires"] = 0.0


def _current_global_rps() -> int:
    now = time.monotonic()
    if now < _rps_cache["expires"]:
        return max(1, int(_rps_cache["rps"]))
    try:
        from orion.api.routes.platform import get_platform_settings
        from orion.db import SessionLocal

        with SessionLocal() as db:
            val = int(get_platform_settings(db).get("global_rate_limit_rps", 25))
            _rps_cache["rps"] = float(max(1, val))
            _rps_cache["expires"] = now + _SETTINGS_CACHE_TTL
            return max(1, val)
    except Exception:
        _rps_cache["expires"] = now + 5.0
        return 25


def check_otp_resend_allowed(user_or_email_key: str, cooldown_seconds: int = 30) -> Optional[int]:
    """Enforces 1 OTP email per user/account per `cooldown_seconds`. Returns Retry-After or None."""
    if not is_enabled():
        return None
    ok, retry = _limiter.check(f"otp_send:{user_or_email_key}", limit=1, window_seconds=cooldown_seconds)
    return None if ok else retry


def rate_limit_dep(scope_name: str, limit: int = 20, window_seconds: int = 60) -> Callable:
    """FastAPI dependency throttling expensive authenticated endpoints per user+IP."""

    def _dep(request: Request, user=Depends(get_current_user)):
        if not is_enabled():
            return
        ip = client_ip(request) or "unknown"
        uid = getattr(user, "id", ip)
        ok, retry = _limiter.check(f"dep:{scope_name}:{uid}", limit=limit, window_seconds=window_seconds)
        if not ok:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please wait before retrying.",
                headers={"Retry-After": str(retry)},
            )

    return _dep


class RateLimitMiddleware:
    """Pure ASGI HTTP rate limiter preserving WebSockets cleanly."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not is_enabled():
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "") or ""
        if path in ("/api/health", "/", "/favicon.ico") or not path.startswith("/api/"):
            await self.app(scope, receive, send)
            return

        req = Request(scope)
        ip = client_ip(req) or "unknown"

        # 1. Strict auth brute-force guard (12 req/60s per client IP)
        if path in ("/api/auth/login", "/api/auth/register") or path.startswith("/api/auth/mfa/"):
            ok, retry = _limiter.check(f"auth_ip:{ip}", limit=12, window_seconds=60)
            if not ok:
                resp = JSONResponse(
                    {"detail": "Too many authentication attempts. Please wait a moment."},
                    status_code=429,
                    headers={"Retry-After": str(retry)},
                )
                await resp(scope, receive, send)
                return

        # 2. Global per-IP RPS cap configured in SuperAdmin Platform Settings
        rps = _current_global_rps()
        ok_global, retry_g = _limiter.check(f"global_ip:{ip}", limit=max(5, rps), window_seconds=1)
        if not ok_global:
            resp = JSONResponse(
                {"detail": "Too many requests. Please slow down."},
                status_code=429,
                headers={"Retry-After": str(retry_g)},
            )
            await resp(scope, receive, send)
            return

        await self.app(scope, receive, send)
