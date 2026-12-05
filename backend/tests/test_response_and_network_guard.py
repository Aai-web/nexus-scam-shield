"""Unit tests for ResponseGuardAgent and NetworkGuardAgent."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.agents.network_guard import NetworkGuardAgent
from app.agents.response_guard import ResponseGuardAgent
from app.database import Base
from app.models import ScamTrendAggregate


def test_response_guard_tailors_bank_and_whatsapp_url():
    rg = ResponseGuardAgent()
    steps = rg.get_recommendations(
        verdict="scam",
        scam_type="bank_impersonation",
        impersonated_brand="Emirates NBD",
        device_patterns=[],
        language="en",
    )
    assert any("back of your bank card" in s for s in steps)
    assert any("ecrime.ae" in s for s in steps)

    msg, url = rg.build_whatsapp_share_url("scam", "bank_impersonation", 90, language="en")
    assert "NEXUS SCAM SHIELD" in msg
    assert url.startswith("https://wa.me/?text=")


def test_network_guard_stores_only_hashed_intelligence():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    ng = NetworkGuardAgent()
    secret_url = "https://scam-emiratespost-fee.xyz/user-phone-9715000000"
    recorded = ng.record_intelligence(db, secret_url, "scam", "parcel_customs_scam", "Emirates Post", "2026-W48")
    assert recorded is True

    # Safe verdicts must NOT be recorded into scam intelligence
    assert ng.record_intelligence(db, "https://salik.ae", "safe", "none", "Salik", "2026-W48") is False

    row = db.query(ScamTrendAggregate).first()
    assert row is not None
    assert "9715000000" not in row.target_hash
    assert len(row.target_hash) == 64

    trends = ng.get_weekly_trends(db, "2026-W48")
    assert trends.total_reports == 1
    assert trends.top_scam_types[0].label == "parcel_customs_scam"
    assert trends.top_impersonated_brands[0].label == "Emirates Post"
    db.close()
