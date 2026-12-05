"""Pytest configuration forcing isolated temp SQLite DB and offline LLM mode."""

import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["LLM_MODE"] = "offline"
os.environ["ENABLE_URL_UNSHORTENING"] = "false"
os.environ["DATABASE_URL"] = f"sqlite:///{(BACKEND_DIR / 'test_nexus.db').as_posix()}"

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import Base, engine
from app.main import create_app
from app.security import rate_limiter

get_settings.cache_clear()


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    rate_limiter.reset()
    yield


@pytest.fixture()
def client():
    app = create_app()
    with TestClient(app) as tc:
        yield tc
