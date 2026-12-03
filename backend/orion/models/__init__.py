import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from orion.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120))
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("org_id", "email"), UniqueConstraint("org_id", "username"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    email: Mapped[str] = mapped_column(String(254))
    username: Mapped[str] = mapped_column(String(64))
    password_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))  # admin | analyst | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    token_version: Mapped[int] = mapped_column(Integer, default=0)  # bump = revoke all sessions
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    plan: Mapped[str] = mapped_column(String(20), default="free")  # free | starter | pro | enterprise
    bonus_scans: Mapped[int] = mapped_column(Integer, default=0)
    bonus_credits: Mapped[int] = mapped_column(Integer, default=0)
    subscription_status: Mapped[str] = mapped_column(String(20), default="active")  # active | expired | suspended
    ai_provider: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    ai_api_key: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_base_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ai_model: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(60))
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class MfaTotp(Base):
    __tablename__ = "mfa_totp"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), unique=True, index=True)
    secret_enc: Mapped[str] = mapped_column(Text)  # encrypted at rest
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    last_used_step: Mapped[int] = mapped_column(Integer, default=0)  # blocks code replay
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WebAuthnCredential(Base):
    __tablename__ = "webauthn_credentials"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    credential_id: Mapped[str] = mapped_column(String(512), unique=True)  # base64url
    public_key: Mapped[str] = mapped_column(Text)  # base64url; the face/fingerprint never leaves the device
    sign_count: Mapped[int] = mapped_column(Integer, default=0)
    name: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class MfaChallenge(Base):
    __tablename__ = "mfa_challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(String(36), index=True)
    purpose: Mapped[str] = mapped_column(String(20))  # register | login
    challenge: Mapped[str] = mapped_column(String(256))  # base64url
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class RecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Target(Base):
    """A network or web target the organization has declared it is authorized to test.
    Nothing may be scanned unless an APPROVED, unexpired target covers it (see gate.py)."""
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("org_id", "kind", "value"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))            # network | web
    value: Mapped[str] = mapped_column(String(255))          # canonical CIDR or hostname
    name: Mapped[str] = mapped_column(String(80), default="")
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=False)
    scope_class: Mapped[str] = mapped_column(String(10))     # private | public
    status: Mapped[str] = mapped_column(String(10))          # pending | approved | rejected | revoked
    # the "I am authorized" record
    attested_by: Mapped[str] = mapped_column(String(36))
    attested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    attestation_text: Mapped[str] = mapped_column(Text)
    attestation_note: Mapped[str] = mapped_column(Text, default="")
    # approval
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_basis: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)  # admin | auto_private
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # rejection / revocation
    ended_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))                      # network | web
    target: Mapped[str] = mapped_column(String(255))                   # canonical CIDR or base URL
    target_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)   # the authorization that covers it
    name: Mapped[str] = mapped_column(String(80), default="")
    # awaiting_approval | queued | running | success | failed | cancelled
    status: Mapped[str] = mapped_column(String(20), index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    current_step: Mapped[str] = mapped_column(String(160), default="")
    plan: Mapped[dict] = mapped_column(JSON, default=dict)             # steps + options, shown to the user for approval
    created_by: Mapped[str] = mapped_column(String(36))
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    credits_used: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    finding_counts: Mapped[dict] = mapped_column(JSON, default=dict)
    hosts: Mapped[list] = mapped_column(JSON, default=list)            # snapshot of hosts seen (network scans)
    risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    attack_graph: Mapped[dict] = mapped_column(JSON, default=dict)
    ai_analysis: Mapped[dict] = mapped_column(JSON, default=dict)
    attack_chains: Mapped[list] = mapped_column(JSON, default=list)
    raw_results: Mapped[dict] = mapped_column(JSON, default=dict)
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")

    @property
    def target_url(self) -> str:
        return self.target

    @target_url.setter
    def target_url(self, val: str) -> None:
        self.target = val

    @property
    def scan_type(self) -> str:
        return self.kind

    @scan_type.setter
    def scan_type(self, val: str) -> None:
        self.kind = val

    @property
    def user_id(self) -> str:
        return self.created_by

    @user_id.setter
    def user_id(self, val: str) -> None:
        self.created_by = val

    @property
    def completed_at(self) -> Optional[datetime]:
        return self.finished_at

    @completed_at.setter
    def completed_at(self, val: Optional[datetime]) -> None:
        self.finished_at = val


class Finding(Base):
    """One persistent issue per (organization, asset, port, rule). Re-seen in later scans, never duplicated."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("org_id", "fingerprint"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    target_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    asset: Mapped[str] = mapped_column(String(255))
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)      # critical|high|medium|low|info
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")            # what the tool actually observed
    remediation: Mapped[str] = mapped_column(Text, default="")
    tool: Mapped[str] = mapped_column(String(30), default="")
    cve: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    status: Mapped[str] = mapped_column(String(15), default="open", index=True)   # open|solved|accepted|false_positive
    status_note: Mapped[str] = mapped_column(Text, default="")
    status_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    status_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_scan_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class FindingSighting(Base):
    __tablename__ = "finding_sightings"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), primary_key=True)


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("org_id", "ip"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    target_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    ip: Mapped[str] = mapped_column(String(45))
    hostname: Mapped[str] = mapped_column(String(255), default="")
    device_type: Mapped[str] = mapped_column(String(20), default="unknown")   # inferred
    os: Mapped[str] = mapped_column(String(120), default="")
    mac: Mapped[str] = mapped_column(String(32), default="")
    vendor: Mapped[str] = mapped_column(String(120), default="")
    open_ports: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_scan_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class Vulnerability(Base):
    """Structured security vulnerability finding adhering to the 4-section format."""
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # "critical" | "high" | "medium" | "low" | "info"
    service: Mapped[str] = mapped_column(String(100), default="http", nullable=False)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_steps: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # Relationship
    scan: Mapped["Scan"] = relationship("Scan", back_populates="vulnerabilities")


class KnowledgebaseArticle(Base):
    """OWASP Top 10 security reference article with remediation code."""
    __tablename__ = "knowledgebase_articles"

    id: Mapped[str] = mapped_column(String(100), primary_key=True, default=new_id)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    cwe_id: Mapped[str] = mapped_column(String(50), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    vulnerable_code: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation_code: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    references: Mapped[list] = mapped_column(JSON, default=list)


class SubscriptionPlan(Base):
    """SaaS Subscription Plan defining pricing, credit quotas, and features."""
    __tablename__ = "subscription_plans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # "free" | "starter" | "pro" | "enterprise"
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    price_monthly: Mapped[float] = mapped_column(Float, default=0.0)
    price_yearly: Mapped[float] = mapped_column(Float, default=0.0)
    scan_limit: Mapped[int] = mapped_column(Integer, default=5)  # legacy display quota
    credits_limit: Mapped[int] = mapped_column(Integer, default=100)  # monthly scan credit budget (999999 = unlimited)
    description: Mapped[str] = mapped_column(Text, default="")
    features: Mapped[dict] = mapped_column(JSON, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PlatformSetting(Base):
    """Persistent global platform configuration managed by SuperAdmin."""
    __tablename__ = "platform_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
