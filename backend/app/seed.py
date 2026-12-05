"""Seed script creating a Dubai demo account, realistic UAE trends, family members, and sample scans."""

from datetime import datetime, timedelta, timezone
import json
import os

from app.agents.network_guard import NetworkGuardAgent, current_iso_week
from app.config import get_settings
from app.database import Base, SessionLocal, engine
from app.models import FamilyAlert, FamilyMember, ScanHistory, User
from app.security import hash_password, hash_salted


def seed_demo_data() -> None:
    """Populate database idempotently with safe demo records and the reserved Admin account."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    settings = get_settings()
    try:
        # Ensure configured Admin ID exists with role='admin'
        admin_ident = settings.admin_id.strip().lower()
        admin_user = db.query(User).filter(User.identifier == admin_ident).first()
        if not admin_user:
            admin_pw = os.getenv("ADMIN_INITIAL_PASSWORD", "NexusAdmin!2026")
            db.add(
                User(
                    identifier=admin_ident,
                    identifier_type="email" if "@" in admin_ident else "phone",
                    display_name="Nexus Admin",
                    role="admin",
                    password_hash=hash_password(admin_pw),
                    preferred_language="en",
                    consent_accepted=True,
                    consent_at=datetime.now(timezone.utc),
                    store_raw_opt_in=False,
                    is_demo=False,
                )
            )
            db.commit()
        demo_email = "demo.resident@nexusscamshield.ae"
        user = db.query(User).filter(User.identifier == demo_email).first()
        if not user:
            user = User(
                identifier=demo_email,
                identifier_type="email",
                display_name="Amina (Dubai Demo)",
                password_hash=hash_password("NexusDemo!2026"),
                preferred_language="en",
                consent_accepted=True,
                consent_at=datetime.now(timezone.utc),
                store_raw_opt_in=False,
                is_demo=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)

        # Seed family members if empty
        if db.query(FamilyMember).filter(FamilyMember.owner_user_id == user.id).count() == 0:
            db.add_all(
                [
                    FamilyMember(
                        owner_user_id=user.id,
                        member_name="Rohan (Son)",
                        contact_value="+971501234567",
                        relationship_label="Son",
                        status="active",
                    ),
                    FamilyMember(
                        owner_user_id=user.id,
                        member_name="Meera (Mother)",
                        contact_value="+971559876543",
                        relationship_label="Mother",
                        status="active",
                    ),
                ]
            )
            db.commit()

        # Seed anonymised community weekly trends across recent weeks
        ng = NetworkGuardAgent()
        now = datetime.now(timezone.utc)
        weeks = [
            current_iso_week(now - timedelta(weeks=2)),
            current_iso_week(now - timedelta(weeks=1)),
            current_iso_week(now),
        ]
        demo_trends = [
            ("salik-pay-fine.xyz", "toll_utility_scam", "Salik", 18),
            ("emiratesnbd-kyc.top", "bank_impersonation", "Emirates NBD", 24),
            ("dubaipolice-fine.click", "gov_impersonation", "Dubai Police", 15),
            ("emiratespost-customs.info", "parcel_customs_scam", "Emirates Post", 21),
            ("icp-emiratesid-renew.vip", "gov_impersonation", "ICP / Emirates ID", 14),
            ("anydesk-support-uae.apk", "device_attack", "none", 9),
            ("dewa-disconnect-pay.online", "toll_utility_scam", "DEWA", 11),
            ("mahzooz-winner-claim.xyz", "lottery_prize_scam", "none", 13),
        ]
        for idx, week in enumerate(weeks):
            scale = idx + 1
            for indicator, scam_type, brand, base_cnt in demo_trends:
                for n in range(max(1, (base_cnt * scale) // 6)):
                    ng.record_intelligence(
                        db=db,
                        target_indicator=f"{indicator}:{week}:{n}",
                        verdict="scam",
                        scam_type=scam_type,
                        impersonated_brand=brand,
                        iso_week=week,
                    )

        # Seed sample history items (no raw text stored!)
        if db.query(ScanHistory).filter(ScanHistory.user_id == user.id).count() == 0:
            db.add_all(
                [
                    ScanHistory(
                        user_id=user.id,
                        scan_kind="text",
                        input_hash=hash_salted("seed-scan-1"),
                        raw_snippet=None,
                        verdict="scam",
                        risk_score=92,
                        scam_type="bank_impersonation",
                        impersonated_brand="Emirates NBD",
                        language="en",
                        agents_fired_json=json.dumps(["ScamGuard", "LinkGuard", "ResponseGuard", "NetworkGuard"]),
                        evidence_json=json.dumps(
                            [
                                "Mentions Emirates NBD with urgent suspension claim.",
                                "Fake domain emiratesnbd-kyc.top imitates official Emirates NBD.",
                            ]
                        ),
                        recommendations_json=json.dumps(
                            [
                                "Call your bank using ONLY the number on the back of your card.",
                                "Report at ecrime.ae or call 901.",
                            ]
                        ),
                    ),
                    ScanHistory(
                        user_id=user.id,
                        scan_kind="text",
                        input_hash=hash_salted("seed-scan-2"),
                        raw_snippet=None,
                        verdict="safe",
                        risk_score=0,
                        scam_type="none",
                        impersonated_brand="ADCB",
                        language="en",
                        agents_fired_json=json.dumps(["ScamGuard", "ResponseGuard"]),
                        evidence_json=json.dumps(
                            ["Standard OTP notification advising you NOT to share the code, with no links."]
                        ),
                        recommendations_json=json.dumps(["Still never read an OTP aloud on a phone call."]),
                    ),
                ]
            )
            db.commit()

        if db.query(FamilyAlert).filter(FamilyAlert.sender_user_id == user.id).count() == 0:
            db.add(
                FamilyAlert(
                    sender_user_id=user.id,
                    scam_type="bank_impersonation",
                    verdict="scam",
                    risk_score=92,
                    summary_text="NEXUS SCAM SHIELD ALERT: Watch out for fake Emirates NBD KYC SMS links.",
                    whatsapp_url="https://wa.me/?text=NEXUS%20SCAM%20SHIELD%20ALERT%3A%20Watch%20out%20for%20fake%20Emirates%20NBD%20KYC%20SMS%20links.",
                    push_sent_count=2,
                )
            )
            db.commit()

        print("Seeded Nexus Scam Shield demo data successfully.")
    finally:
        db.close()


if __name__ == "__main__":
    seed_demo_data()
