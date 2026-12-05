"""Phase 2 Clone / Decoy Sandbox Backend.

Runs completely isolated from Phase 1 Main Backend:
- Separate database (`clone_honeypot.db`)
- Zero real user records, zero JWT secrets, zero LLM API keys
- Captures diverted attacks & malicious probes safely; Clone logs are readable ONLY with Admin ID.
"""

from contextlib import asynccontextmanager
import hashlib
import hmac
import os
import re
import time
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import CloneBase, clone_engine, get_clone_db
from app.models import CloneAttackLog

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

ADMIN_ID = os.getenv("ADMIN_ID", "admin@nexusscamshield.local").strip().lower()
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "dev-admin-key-change-in-production").strip()
CLONE_INTERNAL_KEY = os.getenv("CLONE_INTERNAL_KEY", "dev-clone-internal-key-change-in-prod").strip()
INTERNAL_SERVICE_TOKEN = os.getenv("INTERNAL_SERVICE_TOKEN", "dev-internal-service-token-change-in-prod").strip()


def _sanitize_preview(val: str, limit: int = 240) -> str:
    return CONTROL_RE.sub(" ", val or "").strip()[:limit]


def require_clone_admin(
    x_admin_id: str | None = Header(default=None),
    x_admin_key: str | None = Header(default=None),
) -> str:
    if not x_admin_id or not x_admin_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin ID required to inspect Clone backend.",
        )
    if not (
        hmac.compare_digest(x_admin_id.strip().lower(), ADMIN_ID)
        and hmac.compare_digest(x_admin_key.strip(), ADMIN_API_KEY)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Invalid Admin ID.",
        )
    return ADMIN_ID


def require_internal_diversion_key(
    x_clone_internal_key: str | None = Header(default=None),
    x_internal_service_token: str | None = Header(default=None),
) -> None:
    if not x_clone_internal_key or not hmac.compare_digest(
        x_clone_internal_key.strip(), CLONE_INTERNAL_KEY
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Internal Phase 1 diversion key required.",
        )
    if x_internal_service_token is not None and not hmac.compare_digest(
        x_internal_service_token.strip(), INTERNAL_SERVICE_TOKEN
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid internal microservice token.",
        )


class CaptureEventRequest(BaseModel):
    attack_type: str = Field(..., min_length=2, max_length=80)
    severity: Literal["low", "medium", "high"] = "high"
    source_ip: str = Field(default="unknown", max_length=80)
    target_path: str = Field(default="/", max_length=255)
    surface_kind: str = Field(default="http_probe", max_length=32)
    payload: str = Field(default="", max_length=2000)
    threat_dna_id: str = Field(default="", max_length=32)
    campaign_cluster: str = Field(default="", max_length=80)
    diverted_from_phase1: bool = True


_stats_cache: dict[str, tuple[float, int]] = {}


def _ensure_clone_columns() -> None:
    """Safely evolve SQLite clone_attack_logs without breaking existing clone_honeypot.db."""
    with clone_engine.begin() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(clone_attack_logs)")).fetchall()}
        if "threat_dna_id" not in cols:
            conn.execute(text("ALTER TABLE clone_attack_logs ADD COLUMN threat_dna_id VARCHAR(32) NOT NULL DEFAULT ''"))
        if "campaign_cluster" not in cols:
            conn.execute(text("ALTER TABLE clone_attack_logs ADD COLUMN campaign_cluster VARCHAR(80) NOT NULL DEFAULT 'standalone_probe'"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    CloneBase.metadata.create_all(bind=clone_engine)
    _ensure_clone_columns()
    yield


app = FastAPI(
    title="Nexus Scam Shield — Phase 2 Clone Sandbox",
    description="Isolated honeypot/decoy backend absorbing diverted attacks with zero real data or secrets.",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def clone_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if os.getenv("ENVIRONMENT", "development").strip().lower() == "production" or forwarded_proto == "https":
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    return response


def _record_event(payload: CaptureEventRequest, db: Session) -> dict:
    raw_bytes = (payload.payload or payload.target_path).encode("utf-8", errors="ignore")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    ip_digest = hashlib.sha256(f"clone-ip:{payload.source_ip}".encode("utf-8")).hexdigest()
    dna_id = (payload.threat_dna_id or "").strip() or f"DNA-CLN-{digest[:8].upper()}"
    cluster = _sanitize_preview(payload.campaign_cluster or f"cluster_{payload.attack_type}", 80)

    entry = CloneAttackLog(
        attack_type=_sanitize_preview(payload.attack_type, 80),
        severity=payload.severity,
        source_ip_hash=ip_digest,
        target_path=_sanitize_preview(payload.target_path, 255),
        surface_kind=_sanitize_preview(payload.surface_kind, 32),
        payload_sha256=digest,
        payload_preview=_sanitize_preview(payload.payload, 240),
        threat_dna_id=dna_id[:32],
        campaign_cluster=cluster,
        diverted_from_phase1=payload.diverted_from_phase1,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    _stats_cache.clear()
    return {
        "captured": True,
        "event_id": entry.id,
        "threat_dna_id": entry.threat_dna_id,
        "campaign_cluster": entry.campaign_cluster,
        "phase": "phase2_clone_sandbox",
        "message": "Request handled in isolated decoy sandbox.",
        "data_leaked": False,
    }


@app.get("/clone/health")
def clone_health(
    _admin: str = Depends(require_clone_admin),
    db: Session = Depends(get_clone_db),
):
    now = time.monotonic()
    cached = _stats_cache.get("total")
    if cached and cached[0] > now:
        total = cached[1]
    else:
        total = db.query(CloneAttackLog).count()
        _stats_cache["total"] = (now + 10.0, total)
    return {
        "status": "ok",
        "phase": "phase2_clone_sandbox",
        "isolated": True,
        "real_data_access": False,
        "captured_events": total,
    }


@app.post("/clone/capture")
def capture_attack(
    payload: CaptureEventRequest,
    _internal: None = Depends(require_internal_diversion_key),
    db: Session = Depends(get_clone_db),
):
    """Record a diverted attack sent by Phase 1 Main Backend."""
    return _record_event(payload, db)


@app.get("/clone/events")
def list_captured_events(
    limit: int = 25,
    _admin: str = Depends(require_clone_admin),
    db: Session = Depends(get_clone_db),
):
    """Return sanitized clone telemetry summaries ONLY to Admin ID."""
    bounded = max(1, min(limit, 50))
    rows = db.query(CloneAttackLog).order_by(CloneAttackLog.id.desc()).limit(bounded).all()
    return [
        {
            "id": r.id,
            "attack_type": r.attack_type,
            "severity": r.severity,
            "target_path": r.target_path,
            "surface_kind": r.surface_kind,
            "payload_sha256": r.payload_sha256,
            "threat_dna_id": getattr(r, "threat_dna_id", ""),
            "campaign_cluster": getattr(r, "campaign_cluster", "standalone_probe"),
            "diverted_from_phase1": r.diverted_from_phase1,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@app.get("/clone/threat-dna/{dna_id}")
def lookup_clone_threat_dna(
    dna_id: str,
    _admin: str = Depends(require_clone_admin),
    db: Session = Depends(get_clone_db),
):
    """Return correlated sandbox events sharing a Threat DNA fingerprint (Admin only)."""
    clean_dna = _sanitize_preview(dna_id, 32)
    rows = (
        db.query(CloneAttackLog)
        .filter(CloneAttackLog.threat_dna_id == clean_dna)
        .order_by(CloneAttackLog.id.desc())
        .limit(20)
        .all()
    )
    return {
        "threat_dna_id": clean_dna,
        "matched_events": len(rows),
        "clusters": sorted({getattr(r, "campaign_cluster", "standalone_probe") for r in rows}),
        "latest_seen_at": rows[0].created_at.isoformat() if rows else None,
    }


# Decoy trap routes if an attacker hits the Clone directly
@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def decoy_trap(full_path: str, request: Request, db: Session = Depends(get_clone_db)):
    body_bytes = await request.body()
    body_text = body_bytes.decode("utf-8", errors="ignore")[:1000]
    req = CaptureEventRequest(
        attack_type="direct_clone_probe",
        severity="high",
        source_ip=request.client.host if request.client else "unknown",
        target_path=f"/{full_path}"[:255],
        surface_kind="decoy_trap",
        payload=body_text or str(request.url.query),
        diverted_from_phase1=False,
    )
    return _record_event(req, db)
