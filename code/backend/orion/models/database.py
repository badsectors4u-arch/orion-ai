"""
Database compatibility bridge module.
Provides access to models, database engine, and sessions for both legacy and new routes.
"""
from __future__ import annotations

from orion.db import Base, SessionLocal, engine, get_db
from orion.models import (
    Asset,
    AuditLog,
    Finding,
    FindingSighting,
    KnowledgebaseArticle,
    MfaChallenge,
    MfaTotp,
    Organization,
    RecoveryCode,
    Scan,
    Target,
    User,
    Vulnerability,
    WebAuthnCredential,
    utcnow,
)


def init_db() -> None:
    """Initializes database schema."""
    Base.metadata.create_all(bind=engine)


__all__ = [
    "Base",
    "SessionLocal",
    "engine",
    "get_db",
    "init_db",
    "User",
    "Scan",
    "Target",
    "Finding",
    "FindingSighting",
    "Asset",
    "Vulnerability",
    "KnowledgebaseArticle",
    "Organization",
    "AuditLog",
    "MfaTotp",
    "WebAuthnCredential",
    "MfaChallenge",
    "RecoveryCode",
]
