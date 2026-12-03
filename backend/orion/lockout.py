from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from orion import auditing
from orion.models import User, utcnow

MAX_FAILED = 5
LOCK_MINUTES = 15


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def is_locked(user: User) -> bool:
    return bool(user.locked_until and _aware(user.locked_until) > utcnow())


def register_failure(db: Session, user: User, ip: str, max_failed: int = MAX_FAILED) -> None:
    """Password and 2FA failures share one counter, so 2FA codes can't be brute-forced."""
    threshold = max(1, int(max_failed or MAX_FAILED))
    user.failed_attempts += 1
    if user.failed_attempts >= threshold:
        user.locked_until = utcnow() + timedelta(minutes=LOCK_MINUTES)
        user.failed_attempts = 0
        auditing.record(db, "login.locked", org_id=user.org_id, user_id=user.id, ip=ip)


def clear(user: User) -> None:
    user.failed_attempts = 0
    user.locked_until = None
