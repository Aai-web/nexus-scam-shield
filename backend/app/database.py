"""SQLAlchemy database engine and session management (SQLite dev / PostgreSQL & Neon prod)."""

import importlib.util
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def normalize_database_url(raw_url: str | None = None) -> str:
    """Normalize Render/Neon postgres:// or postgresql:// URLs to SQLAlchemy psycopg driver."""
    url = (raw_url or os.getenv("DATABASE_URL") or get_settings().database_url or "").strip()
    if (url.startswith('"') and url.endswith('"')) or (url.startswith("'") and url.endswith("'")):
        url = url[1:-1].strip()

    lower = url.lower()
    if lower.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
        lower = url.lower()
    elif lower.startswith("postgresql://"):
        url = "postgresql://" + url[len("postgresql://") :]

    if lower.startswith("postgresql://"):
        has_psycopg3 = importlib.util.find_spec("psycopg") is not None
        has_psycopg2 = importlib.util.find_spec("psycopg2") is not None
        driver = "psycopg2" if (not has_psycopg3 and has_psycopg2) else "psycopg"
        url = f"postgresql+{driver}://" + url[len("postgresql://") :]
    elif lower.startswith("postgresql+psycopg://") and importlib.util.find_spec("psycopg") is None:
        if importlib.util.find_spec("psycopg2") is not None:
            url = "postgresql+psycopg2://" + url[len("postgresql+psycopg://") :]
    return url


def _make_engine():
    url = normalize_database_url()
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, pool_pre_ping=True)


engine = _make_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    """FastAPI dependency yielding a scoped database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
