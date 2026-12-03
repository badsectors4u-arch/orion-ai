import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from orion import config
from orion.ratelimit import RateLimitMiddleware

config.get_secret_key()  # fail fast: refuse to start with a weak/missing secret

from orion import models  # noqa: E402,F401  (registers tables)
from orion.api.routes import (ai_router, assets, audit, auth, auth_mfa, breaches, dashboard, diff,
                              findings, knowledgebase, mfa, netmap, pdf_export, platform, reports, scans,
                              setup, targets, users, ws)  # noqa: E402
from orion.db import Base, engine, ensure_schema_updates  # noqa: E402

is_prod = not config.is_dev_mode()


class SecurityHeadersMiddleware:
    """Pure ASGI response-hardening headers without interfering with WebSockets or per-route CSP."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "") or ""
        is_auth_route = path.startswith(("/api/auth", "/api/mfa", "/api/setup"))

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers") or [])
                existing = {k.lower() for k, _ in raw_headers}
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"x-frame-options", b"SAMEORIGIN"),
                ]
                if is_auth_route:
                    defaults.append((b"cache-control", b"no-store"))
                for k, v in defaults:
                    if k not in existing:
                        raw_headers.append((k, v))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)  # Alembic migrations replace this before the first release
    ensure_schema_updates()
    yield


app = FastAPI(
    title="Orion",
    lifespan=lifespan,
    docs_url=None if is_prod else "/api/docs",
    redoc_url=None,
    openapi_url=None if is_prod else "/api/openapi.json",
    swagger_ui_oauth2_redirect_url=None,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.cors_origins(),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
for r in (setup.router, auth.router, auth_mfa.router, mfa.router, users.router, targets.router, diff.router,
          scans.router, findings.router, assets.router, dashboard.router, netmap.router, reports.router, ws.router,
          audit.router, ai_router.router, breaches.router, knowledgebase.router, pdf_export.router, platform.router):
    app.include_router(r)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "orion-api"}
