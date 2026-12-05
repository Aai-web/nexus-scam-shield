"""ORM models designed with privacy-by-default and data minimisation."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """Registered user (email or phone) or one-click demo user."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    identifier: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    identifier_type: Mapped[str] = mapped_column(String(20), nullable=False)  # "email" | "phone"
    display_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Resident")
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="user")  # "user" | "admin"
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    preferred_language: Mapped[str] = mapped_column(String(10), nullable=False, default="en")
    consent_accepted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Privacy default: NEVER store raw messages unless explicitly opted in.
    store_raw_opt_in: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scans: Mapped[list["ScanHistory"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    family_members: Mapped[list["FamilyMember"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    family_alerts: Mapped[list["FamilyAlert"]] = relationship(
        back_populates="sender", cascade="all, delete-orphan"
    )
    push_subscriptions: Mapped[list["PushSubscription"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class ScanHistory(Base):
    """Per-user scan log. Stores hashes and verdicts; raw text stays NULL unless opted in."""

    __tablename__ = "scan_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scan_kind: Mapped[str] = mapped_column(String(20), nullable=False)  # text | image | link | device
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)  # scam | suspicious | safe
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    scam_type: Mapped[str] = mapped_column(String(80), nullable=False, default="none")
    impersonated_brand: Mapped[str] = mapped_column(String(80), nullable=False, default="none")
    language: Mapped[str] = mapped_column(String(10), nullable=False, default="en")
    agents_fired_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    recommendations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user: Mapped[User | None] = relationship(back_populates="scans")


class ScamTrendAggregate(Base):
    """Anonymised community scam intelligence managed by NetworkGuard (zero PII, zero raw text)."""

    __tablename__ = "scam_trend_aggregates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scam_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    impersonated_brand: Mapped[str] = mapped_column(String(80), nullable=False, default="none")
    iso_week: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    report_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FamilyMember(Base):
    """Trusted family contact for scam alerts."""

    __tablename__ = "family_members"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    owner_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    member_name: Mapped[str] = mapped_column(String(120), nullable=False)
    contact_value: Mapped[str] = mapped_column(String(120), nullable=False)
    relationship_label: Mapped[str] = mapped_column(String(60), nullable=False, default="Family")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="invited")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    owner: Mapped[User] = relationship(back_populates="family_members")


class FamilyAlert(Base):
    """Alert sent to family members when a user hits a scam or high-risk device threat."""

    __tablename__ = "family_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    sender_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scam_type: Mapped[str] = mapped_column(String(80), nullable=False)
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, nullable=False)
    whatsapp_url: Mapped[str] = mapped_column(Text, nullable=False)
    push_sent_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    sender: Mapped[User] = relationship(back_populates="family_alerts")


class PushSubscription(Base):
    """Web Push subscription endpoint for PWA family & alert notifications."""

    __tablename__ = "push_subscriptions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    endpoint: Mapped[str] = mapped_column(Text, nullable=False)
    p256dh: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    auth: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user: Mapped[User] = relationship(back_populates="push_subscriptions")


class PasswordResetCode(Base):
    """Short-lived one-time verification code for password resets."""

    __tablename__ = "password_reset_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

