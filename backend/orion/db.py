from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

from orion import config

_url = config.database_url()
if _url.startswith("sqlite"):  # used by tests only
    engine = create_engine(_url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
else:
    engine = create_engine(_url, pool_pre_ping=True)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def ensure_schema_updates() -> None:
    """Idempotently add new credit/billing columns to existing database tables."""
    statements = [
        ("users", "bonus_credits", "INTEGER DEFAULT 0 NOT NULL"),
        ("scans", "credits_used", "INTEGER DEFAULT 0 NOT NULL"),
        ("subscription_plans", "credits_limit", "INTEGER DEFAULT 100 NOT NULL"),
    ]
    with engine.begin() as conn:
        dialect = engine.dialect.name
        if dialect == "sqlite":
            for tbl, col, ddl in statements:
                cols = [r[1] for r in conn.execute(text(f"PRAGMA table_info({tbl})")).fetchall()]
                if cols and col not in cols:
                    conn.execute(text(f"ALTER TABLE {tbl} ADD COLUMN {col} {ddl}"))
        else:
            for tbl, col, ddl in statements:
                conn.execute(text(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS {col} {ddl}"))
            # Ensure ai_api_key accommodates Fernet ciphertext without truncation
            conn.execute(text("ALTER TABLE users ALTER COLUMN ai_api_key TYPE TEXT"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
