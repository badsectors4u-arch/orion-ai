import hmac

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from orion import auditing, config
from orion.api.deps import client_ip
from orion.api.schemas import SetupRequest, slugify
from orion.db import get_db
from orion.models import Organization, User
from orion.password_policy import validate_password
from orion.security import hash_password

router = APIRouter(prefix="/api/setup", tags=["setup"])


def _initialized(db: Session) -> bool:
    return db.scalar(select(Organization.id).limit(1)) is not None


@router.get("/status")
def setup_status(db: Session = Depends(get_db)):
    return {"initialized": _initialized(db)}


@router.post("", status_code=201)
def run_setup(payload: SetupRequest, request: Request, db: Session = Depends(get_db)):
    """First-run wizard: creates the organization and its first Admin. Works exactly once."""
    if _initialized(db):
        raise HTTPException(409, "Orion is already set up.")
    expected = config.get_setup_token()
    if not expected or not hmac.compare_digest(payload.setup_token.encode(), expected.encode()):
        raise HTTPException(403, "Invalid setup token. Find SETUP_TOKEN in the server's .env file.")
    problems = validate_password(payload.password, email=payload.email, username=payload.username)
    if problems:
        raise HTTPException(422, {"password": problems})

    org = Organization(name=payload.organization, slug=slugify(payload.organization))
    db.add(org)
    db.flush()
    admin = User(org_id=org.id, email=payload.email, username=payload.username,
                 password_hash=hash_password(payload.password), role="admin")
    db.add(admin)
    db.flush()
    auditing.record(db, "setup.completed", org_id=org.id, user_id=admin.id, ip=client_ip(request))
    db.commit()
    return {"initialized": True, "organization": org.name}
