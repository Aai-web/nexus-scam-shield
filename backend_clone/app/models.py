"""ORM models for Phase 2 Clone Honeypot logs (sanitized, hashed, zero real PII)."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import CloneBase


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CloneAttackLog(CloneBase):
    """Stores diverted attack/probe telemetry safely inside the isolated Clone DB."""

    __tablename__ = "clone_attack_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    attack_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="high")
    source_ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_path: Mapped[str] = mapped_column(String(255), nullable=False)
    surface_kind: Mapped[str] = mapped_column(String(32), nullable=False, default="http_probe")
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    payload_preview: Mapped[str] = mapped_column(Text, nullable=False, default="")
    threat_dna_id: Mapped[str] = mapped_column(String(32), nullable=False, default="", index=True)
    campaign_cluster: Mapped[str] = mapped_column(String(80), nullable=False, default="standalone_probe")
    diverted_from_phase1: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
