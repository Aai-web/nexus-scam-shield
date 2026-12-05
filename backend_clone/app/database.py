"""Isolated SQLite database for Phase 2 Clone Backend (never touches Phase 1 main DB)."""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

CLONE_DATABASE_URL = os.getenv("CLONE_DATABASE_URL", "sqlite:///./clone_honeypot.db")
connect_args = {"check_same_thread": False} if CLONE_DATABASE_URL.startswith("sqlite") else {}

clone_engine = create_engine(CLONE_DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
CloneSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=clone_engine)


class CloneBase(DeclarativeBase):
    """Base ORM class exclusively for Phase 2 Clone tables."""


def get_clone_db():
    db = CloneSessionLocal()
    try:
        yield db
    finally:
        db.close()
