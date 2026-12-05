"""Password hashing, strict JWT auth, PostgreSQL RLS context binding, sanitisation, and tiered rate limiting."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import re
import secrets
import threading
import time
from typing import Deque, Dict

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import text as sql_text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User

bearer_scheme = HTTPBearer(auto_error=False)

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
JWT_ISSUER = "nexus-scam-shield"
JWT_AUDIENCE = "nexus-clients"

_METRICS_LOCK = threading.Lock()
SECURITY_METRICS: dict[str, int] = {
    "intrusion_diverts": 0,
    "rate_limits_triggered": 0,
    "malformed_jwt_blocks": 0,
    "prompt_injections_blocked": 0,
    "exif_payloads_stripped": 0,
}


def increment_security_metric(key: str, amount: int = 1) -> None:
    with _METRICS_LOCK:
        SECURITY_METRICS[key] = SECURITY_METRICS.get(key, 0) + amount


def get_security_metrics_snapshot() -> dict[str, int]:
    with _METRICS_LOCK:
        return dict(SECURITY_METRICS)


def validate_audio_magic_bytes(data: bytes, mime: str = "", filename: str = "") -> bool:
    """Strict magic-byte header validation for uploaded voice/audio clips (prevents disguised executables)."""
    if not data or len(data) < 4:
        return False
    lower = f"{mime} {filename}".lower()
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WAVE":
        return True
    if data.startswith(b"ID3") or data[:2] in {b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"\xff\xf1"}:
        return True
    if data.startswith(b"OggS") or data.startswith(b"fLaC"):
        return True
    if data.startswith(b"\x1a\x45\xdf\xa3"):  # WebM / Matroska
        return True
    if len(data) >= 12 and data[4:8] == b"ftyp":  # M4A / MP4 audio
        return True
    # Reject known executable signatures explicitly
    if data.startswith((b"MZ", b"\x7fELF", b"#!/", b"PK\x03\x04", b"<script")):
        return False
    return False


def validate_video_magic_bytes(data: bytes) -> bool:
    """Strict magic-byte validation for MP4/MOV/WebM video clips."""
    if not data or len(data) < 12:
        return False
    if data.startswith(b"\x1a\x45\xdf\xa3"):  # WebM / MKV
        return True
    if data[4:8] == b"ftyp":  # MP4 / QuickTime MOV
        return True
    return False


def sanitize_image_for_inference(image_bytes: bytes, mime_type: str = "image/jpeg") -> bytes:
    """Strip EXIF/XMP/embedded payloads & trailing polyglot bytes via clean Pillow pixel re-encode before C++ ONNX."""
    from PIL import Image

    with Image.open(io.BytesIO(image_bytes)) as img:
        clean_mode = "RGBA" if img.mode == "RGBA" and "png" in (mime_type or "").lower() else "RGB"
        converted = img.convert(clean_mode)
        out = io.BytesIO()
        fmt = "PNG" if clean_mode == "RGBA" else "JPEG"
        if fmt == "JPEG":
            converted.save(out, format="JPEG", quality=92, optimize=True)
        else:
            converted.save(out, format="PNG", optimize=True)
        increment_security_metric("exif_payloads_stripped")
        return out.getvalue()


def sanitize_text(value: str, max_len: int = 6000) -> str:
    """Strip unsafe control characters and cap length while preserving multilingual Unicode."""
    cleaned = CONTROL_CHARS_RE.sub(" ", value or "")
    return cleaned.strip()[:max_len]


def is_junk_text(value: str, min_meaningful_chars: int = 3) -> bool:
    """Reject empty, purely punctuation, or single-character repeated spam before DB/AI processing."""
    cleaned = (value or "").strip()
    if len(cleaned) < min_meaningful_chars:
        return True
    alnum_count = sum(1 for ch in cleaned if ch.isalnum())
    if alnum_count < min_meaningful_chars:
        return True
    # Reject single-character junk ("aaaa", "1111") or two-character flood spam
    non_space = [ch.lower() for ch in cleaned if not ch.isspace()]
    if len(non_space) >= 3 and len(set(non_space)) == 1:
        return True
    if len(non_space) >= 10 and len(set(non_space)) <= 2:
        return True
    return False


def hash_salted(value: str) -> str:
    """Return a non-reversible SHA-256 salted digest for privacy-preserving telemetry."""
    salt = get_settings().telemetry_salt
    payload = f"{salt}:{value.strip().lower()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def hash_password(password: str) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 and per-user random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time password verification."""
    try:
        scheme, salt, expected_hex = stored_hash.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except ValueError:
        return False


def create_access_token(user_id: int, identifier: str, role: str = "user") -> str:
    """Issue a signed JWT token with issuer, audience, and role claims."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "id": identifier,
        "role": role,
        "jti": secrets.token_hex(12),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    """Decode and strictly validate JWT signature, expiry, issuer, and audience (rejecting alg=none)."""
    settings = get_settings()
    try:
        header = jwt.get_unverified_header(token)
        if str(header.get("alg", "")).lower() in {"none", ""}:
            raise jwt.InvalidTokenError("Unsecured algorithm rejected")
        return jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require": ["exp", "sub", "iss", "aud"]},
        )
    except jwt.PyJWTError as exc:
        increment_security_metric("malformed_jwt_blocks")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        ) from exc


def bind_rls_user_context(db: Session, user_id: int) -> None:
    """Set PostgreSQL session-local row-level security variable when running on Postgres."""
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            sql_text("SELECT set_config('app.current_user_id', :uid, true)"),
            {"uid": str(user_id)},
        )


def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    """Return authenticated user if Bearer token is valid, otherwise None."""
    if credentials is None or not credentials.credentials:
        return None
    payload = decode_access_token(credentials.credentials)
    try:
        user_id = int(payload["sub"])
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication subject.",
        ) from exc
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")
    bind_rls_user_context(db, user.id)
    return user


def require_user(user: User | None = Depends(get_optional_user)) -> User:
    """Require an authenticated user (enforces owner isolation across endpoints)."""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return user


def require_admin(
    request: Request,
    user: User | None = Depends(get_optional_user),
) -> str:
    """Restrict backend admin, docs, and clone-telemetry routes strictly to the configured Admin ID."""
    settings = get_settings()
    expected_admin_id = settings.admin_id.strip().lower()

    # Path 1: Explicit server Admin headers (X-Admin-ID + X-Admin-Key)
    hdr_id = (request.headers.get("X-Admin-ID") or "").strip().lower()
    hdr_key = (request.headers.get("X-Admin-Key") or "").strip()
    if hdr_id and hdr_key:
        if hmac.compare_digest(hdr_id, expected_admin_id) and hmac.compare_digest(
            hdr_key, settings.admin_api_key
        ):
            return expected_admin_id
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Admin ID or Admin Key.",
        )

    # Path 2: Authenticated Admin JWT account matching ADMIN_ID
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin ID authentication required for backend access.",
        )
    if user.role != "admin" or not hmac.compare_digest(user.identifier.lower(), expected_admin_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Admin ID required.",
        )
    return user.identifier


class SlidingWindowRateLimiter:
    """Per-bucket sliding-window rate limiter (60s window)."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int) -> None:
        now = time.monotonic()
        bucket = self._hits[key]
        cutoff = now - 60.0
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            increment_security_metric("rate_limits_triggered")
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait a moment and try again.",
            )
        bucket.append(now)

    def reset(self) -> None:
        self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(request: Request) -> None:
    """Global API rate limit per client IP."""
    settings = get_settings()
    client_host = request.client.host if request.client else "unknown"
    rate_limiter.check(f"global:{client_host}", settings.rate_limit_per_minute)


def enforce_auth_rate_limit(request: Request) -> None:
    """Strict brute-force protection on login & registration endpoints with automatic Clone diversion."""
    settings = get_settings()
    client_host = request.client.host if request.client else "unknown"
    try:
        rate_limiter.check(f"auth:{client_host}", settings.auth_rate_limit_per_minute)
    except HTTPException:
        from app.agents.clone_shield import divert_to_clone

        divert_to_clone(
            attack_type="brute_force_auth_threshold",
            severity="high",
            source_ip=client_host,
            target_path=str(request.url.path),
            surface_kind="auth_bruteforce",
            payload=f"Auth rate limit exceeded on {request.url.path}",
        )
        raise


def enforce_scan_rate_limit(request: Request, user: User = Depends(require_user)) -> User:
    """Per-user scan quota limiting expensive LLM/DB writes while requiring authentication."""
    settings = get_settings()
    client_host = request.client.host if request.client else "unknown"
    rate_limiter.check(f"scan:u{user.id}:{client_host}", settings.scan_rate_limit_per_minute)
    return user
