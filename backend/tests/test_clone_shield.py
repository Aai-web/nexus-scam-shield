"""Tests for the 2-Phase Clone Honeypot Backend, Admin-gated clone telemetry, and intrusion diversion."""

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLONE_DIR = ROOT / "backend_clone"
if str(CLONE_DIR) not in sys.path:
    sys.path.insert(0, str(CLONE_DIR))

from app.agents import clone_shield  # noqa: E402


def test_clone_app_isolated_and_requires_admin_and_internal_keys():
    import importlib.util

    db_spec = importlib.util.spec_from_file_location("clone_db", str(CLONE_DIR / "app" / "database.py"))
    clone_db = importlib.util.module_from_spec(db_spec)
    sys.modules["clone_db"] = clone_db
    db_spec.loader.exec_module(clone_db)

    mem_engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    clone_db.clone_engine = mem_engine
    clone_db.CloneSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=mem_engine)

    orig_app_db = sys.modules.get("app.database")
    orig_app_models = sys.modules.get("app.models")
    sys.modules["app.database"] = clone_db

    models_spec = importlib.util.spec_from_file_location("clone_models", str(CLONE_DIR / "app" / "models.py"))
    clone_models = importlib.util.module_from_spec(models_spec)
    sys.modules["app.models"] = clone_models
    models_spec.loader.exec_module(clone_models)
    clone_db.CloneBase.metadata.create_all(bind=mem_engine)

    main_spec = importlib.util.spec_from_file_location("clone_main", str(CLONE_DIR / "app" / "main.py"))
    clone_main = importlib.util.module_from_spec(main_spec)
    main_spec.loader.exec_module(clone_main)

    if orig_app_db is not None:
        sys.modules["app.database"] = orig_app_db
    if orig_app_models is not None:
        sys.modules["app.models"] = orig_app_models

    admin_hdrs = {
        "X-Admin-ID": clone_main.ADMIN_ID,
        "X-Admin-Key": clone_main.ADMIN_API_KEY,
    }
    internal_hdrs = {"X-Clone-Internal-Key": clone_main.CLONE_INTERNAL_KEY}

    with TestClient(clone_main.app) as clone_client:
        # Unauthenticated calls to clone health/events/capture are denied!
        assert clone_client.get("/clone/health").status_code == 401
        assert clone_client.get("/clone/events").status_code == 401
        assert clone_client.post(
            "/clone/capture",
            json={"attack_type": "spoof", "severity": "high"},
        ).status_code == 403

        # Admin ID + key gets access
        health = clone_client.get("/clone/health", headers=admin_hdrs)
        assert health.status_code == 200
        assert health.json()["isolated"] is True
        assert health.json()["real_data_access"] is False

        cap = clone_client.post(
            "/clone/capture",
            headers=internal_hdrs,
            json={
                "attack_type": "sql_injection",
                "severity": "high",
                "source_ip": "203.0.113.5",
                "target_path": "/api/users",
                "surface_kind": "http_intrusion",
                "payload": "' OR 1=1 --",
            },
        )
        assert cap.status_code == 200
        assert cap.json()["captured"] is True
        assert cap.json()["data_leaked"] is False

        # Direct decoy probe hits catch-all trap and leaks zero real data
        trap = clone_client.get("/.env")
        assert trap.status_code == 200
        assert trap.json()["data_leaked"] is False

        events = clone_client.get("/clone/events", headers=admin_hdrs)
        assert events.status_code == 200
        assert len(events.json()) == 2


def test_phase1_diverts_exploits_and_probes_to_clone_without_blocking_scam_scans(client, monkeypatch):
    diverted_calls = []

    def fake_divert(**kwargs):
        diverted_calls.append(kwargs)
        return {"captured": True, "phase": "phase2_clone_sandbox", "data_leaked": False}

    monkeypatch.setattr("app.main.divert_to_clone", fake_divert)
    monkeypatch.setattr(clone_shield, "divert_to_clone", fake_divert)

    probe = client.get("/.env")
    assert probe.status_code == 200
    assert probe.json()["routed_to"] == "phase2_clone"
    assert probe.json()["data_leaked"] is False

    sqli = client.get("/api/health?q=1' OR 1=1 --")
    assert sqli.status_code == 200
    assert sqli.json()["routed_to"] == "phase2_clone"
    assert len(diverted_calls) == 2

    reg = client.post(
        "/api/auth/register",
        json={
            "identifier": "shield@example.com",
            "password": "StrongPassword123!",
            "display_name": "Shield User",
            "consent_accepted": True,
        },
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    scam = client.post(
        "/api/scan/text",
        headers=headers,
        json={"text": "Salik Alert: Pay AED 250 at https://salik-uae-pay.xyz", "language": "en"},
    )
    assert scam.status_code == 200
    assert scam.json()["verdict"] == "scam"

    folder = client.post(
        "/api/shield/track",
        headers=headers,
        json={
            "surface_kind": "folder",
            "target": "C:/Downloads/unknown_pack/",
            "notes": "Contains invoice.apk and reverse_shell.ps1",
        },
    )
    assert folder.status_code == 200
    assert folder.json()["routed_to"] == "phase2_clone"
    assert folder.json()["data_leaked"] is False
    assert len(diverted_calls) == 3

    clean_folder = client.post(
        "/api/shield/track",
        headers=headers,
        json={"surface_kind": "folder", "target": "C:/Users/Docs/", "notes": "report.pdf"},
    )
    assert clean_folder.status_code == 200
    assert clean_folder.json()["routed_to"] == "phase1_clean"
