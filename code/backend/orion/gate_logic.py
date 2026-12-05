"""Pure decision logic of the authorization gate (no database, so it can be tested exhaustively)."""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

from orion import scope

ATTESTATION_VERSION = "v1"
ATTESTATION_TEXT = ("I confirm that I am authorized to perform security testing on this target "
                    "and that its owner permits it. (attestation " + ATTESTATION_VERSION + ")")
DEFAULT_VALID_DAYS = 180
MIN_PUBLIC_NOTE = 15


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def effective_status(t, now: Optional[datetime] = None) -> str:
    """'approved' becomes 'expired' once the authorization period has ended."""
    now = now or now_utc()
    if t.status == "approved" and t.expires_at is not None and aware(t.expires_at) <= now:
        return "expired"
    return t.status


def initial_status(scope_class: str, role: str) -> tuple[str, Optional[str]]:
    """Admins authorize directly. Internal targets are approved on the analyst's recorded attestation
    (the organization's own network). Anything on the public internet waits for an Admin."""
    if role == "admin":
        return "approved", "admin"
    if scope_class == "private":
        return "approved", "auto_private"
    return "pending", None


@dataclass
class Decision:
    allowed: bool
    reason: str
    target_id: Optional[str] = None
    normalized: Optional[str] = None
    scope_class: Optional[str] = None

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "reason": self.reason, "target_id": self.target_id,
                "normalized": self.normalized, "scope_class": self.scope_class}


_EXPLAIN = {
    "pending": "Waiting for an Admin to approve this target.",
    "expired": "The authorization for this target has expired. Re-authorize it.",
    "revoked": "The authorization for this target was revoked by an Admin.",
    "rejected": "An Admin rejected this target.",
}


def decide(targets: Iterable, kind: str, raw: str, now: Optional[datetime] = None) -> Decision:
    """`targets` = this organization's registered targets (objects with kind, value,
    include_subdomains, status, expires_at, id). Default answer is NO."""
    now = now or now_utc()
    try:
        request = scope.parse_target(kind, raw)
    except scope.ScopeError as exc:
        return Decision(False, str(exc))

    covering = []
    for t in targets:
        try:
            tscope = scope.from_stored(t.kind, t.value, t.include_subdomains)
        except scope.ScopeError:
            continue  # a stored target that no longer passes today's rules grants nothing
        if scope.covers(tscope, request):
            covering.append(t)

    base = dict(normalized=request.value, scope_class=request.scope_class)
    for t in covering:
        if effective_status(t, now) == "approved":
            return Decision(True, "Authorized.", t.id, **base)
    if not covering:
        return Decision(False, "This target is not registered. Add it under Targets and confirm authorization.", **base)
    states = {effective_status(t, now) for t in covering}
    for state in ("pending", "expired", "revoked", "rejected"):
        if state in states:
            return Decision(False, _EXPLAIN[state], **base)
    return Decision(False, "Not authorized.", **base)
