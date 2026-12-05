from datetime import timedelta
from typing import Optional

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from orion.models import MfaChallenge, utcnow
from orion.api_b64 import b64d, b64e

TTL_MINUTES = 5


def store(db: Session, user_id: str, purpose: str, challenge: bytes) -> None:
    db.execute(delete(MfaChallenge).where(MfaChallenge.user_id == user_id, MfaChallenge.purpose == purpose))
    db.add(MfaChallenge(user_id=user_id, purpose=purpose, challenge=b64e(challenge),
                        expires_at=utcnow() + timedelta(minutes=TTL_MINUTES)))


def consume(db: Session, user_id: str, purpose: str) -> Optional[bytes]:
    """Single use: the challenge is deleted whether or not verification then succeeds."""
    row = db.scalar(select(MfaChallenge).where(MfaChallenge.user_id == user_id, MfaChallenge.purpose == purpose))
    if row is None:
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=utcnow().tzinfo)
    challenge = b64d(row.challenge)
    db.delete(row)
    db.flush()
    return challenge if expires > utcnow() else None


def get_valid(db: Session, user_id: str, purpose: str) -> Optional[bytes]:
    """Returns challenge if valid and not expired, without deleting it."""
    row = db.scalar(select(MfaChallenge).where(MfaChallenge.user_id == user_id, MfaChallenge.purpose == purpose))
    if row is None:
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=utcnow().tzinfo)
    if expires <= utcnow():
        db.delete(row)
        db.flush()
        return None
    return b64d(row.challenge)


def delete_all(db: Session, user_id: str, purpose: str) -> None:
    db.execute(delete(MfaChallenge).where(MfaChallenge.user_id == user_id, MfaChallenge.purpose == purpose))
    db.flush()
