"""All documented REST endpoints with strict auth, anti-junk validation, quotas, and row ownership."""

from datetime import datetime, timezone
import hashlib
import json
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.agents.brand_radar import (
    compute_resilience_profile,
    run_sme_brand_radar,
    seal_forensic_dossier,
)
from app.agents.clone_shield import analyze_surface, fetch_clone_status
from app.agents.corporate_verifier import verify_company_and_visa_offer_async
from app.agents.counter_honeypot import run_honeypot_engagement
from app.agents.deepfake_guard import DeepfakeGuardAgent, InvalidImageError
from app.agents.device_guard import DeviceGuardAgent
from app.agents.emergency_recovery import build_emergency_recovery_plan
from app.agents.multimodal_forensics import analyze_multimodal_submission
from app.agents.network_guard import NetworkGuardAgent
from app.agents.payment_guardian import run_pre_transaction_check
from app.agents.response_guard import ResponseGuardAgent
from app.agents.risk_engine import UnifiedRiskEngine
from app.agents.threat_mesh import mesh_stats
from app.agents.video_deepfake_guard import analyze_video_call_clip
from app.config import get_settings
from app.database import engine, get_db
from app.i18n import SUPPORTED_LANGUAGES
from app.llm.factory import get_llm_provider
from app.models import (
    FamilyAlert,
    FamilyMember,
    PushSubscription,
    ScanHistory,
    User,
)
from app.schemas import (
    AgentTraceStep,
    AuthResponse,
    B2BInspectRequest,
    B2BInspectResponse,
    BrandRadarRequest,
    BrandRadarResponse,
    ConsentUpdateRequest,
    CorporateVerifyRequest,
    CorporateVerifyResponse,
    DeepfakeScanResult,
    DeleteDataResponse,
    DeviceAssessRequest,
    DeviceAssessResponse,
    DeviceGuardScanResponse,
    EmergencyRecoveryRequest,
    EmergencyRecoveryResponse,
    FamilyAlertOut,
    FamilyAlertRequest,
    FamilyInviteRequest,
    FamilyMemberOut,
    FamilySafeWordChallengeResponse,
    FamilySafeWordVerifyRequest,
    FamilySafeWordVerifyResponse,
    HealthResponse,
    HistoryItemOut,
    HoneypotEngageRequest,
    HoneypotEngageResponse,
    ImpactMetricsResponse,
    LoginRequest,
    MultimodalAnalyzeResponse,
    PreTransactionCheckRequest,
    PreTransactionCheckResponse,
    PushSubscribeRequest,
    RegisterRequest,
    ResilienceProfileResponse,
    ScanLinkRequest,
    ScanTextRequest,
    SealDossierRequest,
    SealDossierResponse,
    SurfaceTrackRequest,
    SurfaceTrackResponse,
    UnifiedScanResult,
    UserProfile,
    VideoDeepfakeAnalyzeResponse,
    WeeklyTrendsResponse,
)
from app.security import (
    create_access_token,
    enforce_auth_rate_limit,
    enforce_rate_limit,
    enforce_scan_rate_limit,
    get_optional_user,
    get_security_metrics_snapshot,
    hash_password,
    hash_salted,
    is_junk_text,
    require_admin,
    require_user,
    sanitize_text,
    validate_audio_magic_bytes,
    validate_video_magic_bytes,
    verify_password,
)

router = APIRouter(prefix="/api", dependencies=[Depends(enforce_rate_limit)])
risk_engine = UnifiedRiskEngine()
device_guard = DeviceGuardAgent()
deepfake_guard = DeepfakeGuardAgent()
response_guard = ResponseGuardAgent()
network_guard = NetworkGuardAgent()

ALLOWED_IMAGE_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp"}
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_DEEPFAKE_IMAGE_BYTES = 10 * 1024 * 1024


def _has_valid_image_signature(data: bytes, mime: str) -> bool:
    """Verify binary magic bytes so corrupted or non-image payloads cannot enter image scanning."""
    if mime == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if mime in {"image/jpeg", "image/jpg"}:
        return data.startswith(b"\xff\xd8\xff")
    if mime == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def _user_profile(user: User) -> UserProfile:
    return UserProfile(
        id=user.id,
        identifier=user.identifier,
        identifier_type=user.identifier_type,
        display_name=user.display_name,
        role=user.role,
        preferred_language=user.preferred_language,
        consent_accepted=user.consent_accepted,
        store_raw_opt_in=user.store_raw_opt_in,
        is_demo=user.is_demo,
        created_at=user.created_at,
    )


def _history_out(r: ScanHistory) -> HistoryItemOut:
    return HistoryItemOut(
        id=r.id,
        scan_kind=r.scan_kind,
        verdict=r.verdict,
        risk_score=r.risk_score,
        scam_type=r.scam_type,
        impersonated_brand=r.impersonated_brand,
        language=r.language,
        raw_snippet=r.raw_snippet,
        agents_fired=json.loads(r.agents_fired_json or "[]"),
        evidence=json.loads(r.evidence_json or "[]"),
        recommendations=json.loads(r.recommendations_json or "[]"),
        created_at=r.created_at,
    )


# --- Health (Minimal public status; internals restricted to Admin ID) ---

@router.get("/health", tags=["System"])
def health_check():
    """Minimal public liveness probe without exposing backend stack details."""
    return {"status": "ok"}


@router.get("/security/posture", tags=["System"])
def get_security_posture():
    """Public-safe Zero-Trust self-defense status & live intrusion counters (zero secrets exposed)."""
    settings = get_settings()
    return {
        "zero_trust_active": True,
        "csp_enforced": True,
        "x_frame_options": "DENY",
        "hsts_enforced": True,
        "referrer_policy": "no-referrer",
        "cors_strict_allowlist": "*" not in settings.cors_origin_list,
        "internal_service_token_active": bool(settings.internal_service_token),
        "magic_byte_upload_guard": True,
        "exif_payload_stripping": True,
        "jwt_ttl_minutes": settings.jwt_expire_minutes,
        "metrics": get_security_metrics_snapshot(),
    }


@router.get("/admin/health", response_model=HealthResponse, tags=["Admin"])
def admin_health_check(_admin: str = Depends(require_admin)):
    """Detailed backend diagnostics accessible ONLY with the server Admin ID."""
    settings = get_settings()
    try:
        provider = get_llm_provider()
        live_ready = provider.is_configured()
    except Exception:
        live_ready = False
    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        environment=settings.environment,
        llm_provider=settings.llm_provider,
        llm_mode=settings.llm_mode,
        llm_live_ready=live_ready,
        database_dialect=engine.dialect.name,
        safe_browsing_configured=bool(settings.google_safe_browsing_api_key.strip()),
    )


@router.get("/admin/overview", tags=["Admin"])
def admin_overview(
    _admin: str = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Aggregate backend metrics accessible ONLY with Admin ID (no raw user messages)."""
    return {
        "admin_id": _admin,
        "total_users": db.query(User).count(),
        "total_scans": db.query(ScanHistory).count(),
        "total_family_alerts": db.query(FamilyAlert).count(),
    }


# --- Auth & Privacy Consent ---

@router.post(
    "/auth/register",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    tags=["Auth"],
)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    """Register a standard user account with validated email or phone number and required Privacy Policy consent."""
    settings = get_settings()
    if payload.identifier == settings.admin_id.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reserved Admin ID cannot be registered publicly.",
        )
    if not payload.consent_accepted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Privacy Policy permission is required for first-time account registration.",
        )
    existing = db.query(User).filter(User.identifier == payload.identifier).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or phone already exists.",
        )
    id_type = "email" if "@" in payload.identifier else "phone"
    user = User(
        identifier=payload.identifier,
        identifier_type=id_type,
        display_name=sanitize_text(payload.display_name, 80),
        role="user",
        password_hash=hash_password(payload.password),
        preferred_language=payload.preferred_language,
        consent_accepted=payload.consent_accepted,
        consent_at=datetime.now(timezone.utc) if payload.consent_accepted else None,
        store_raw_opt_in=payload.store_raw_opt_in,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token = create_access_token(user.id, user.identifier, role=user.role)
    return AuthResponse(access_token=token, user=_user_profile(user))


@router.post(
    "/auth/login",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    tags=["Auth"],
)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    """Authenticate with validated email or phone and password."""
    user = db.query(User).filter(User.identifier == payload.identifier).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email/phone or password.",
        )
    token = create_access_token(user.id, user.identifier, role=user.role)
    return AuthResponse(access_token=token, user=_user_profile(user))


from datetime import datetime, timedelta, timezone
import hmac
import logging
import secrets
from app.config import get_settings as _get_settings
from app.models import PasswordResetCode
from app.schemas import (
    EMAIL_RE,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    ResetPasswordRequest,
)
from app.security import hash_password, hash_salted
from app.services.email_service import is_smtp_configured, send_password_reset_email

_auth_logger = logging.getLogger("nexus.auth")


@router.post(
    "/auth/forgot-password",
    response_model=ForgotPasswordResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    tags=["Auth"],
)
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    """Send 6-digit OTP via Gmail/SMTP when configured, or log & return demo_code fallback."""
    settings = _get_settings()

    if payload.identifier.lower() == settings.admin_id.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reserved administrator accounts cannot reset passwords through public recovery.",
        )

    smtp_ready = is_smtp_configured(settings)
    if smtp_ready and not EMAIL_RE.match(payload.identifier):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset codes are delivered via email/Gmail only. Please enter your registered email address.",
        )

    cleaned_id = payload.identifier.strip()
    user = db.query(User).filter(func.lower(User.identifier) == cleaned_id.lower()).first()
    generic_msg = (
        "If an account exists for this email, a 6-digit verification code has been sent to your Gmail / inbox."
        if smtp_ready
        else "SMTP email is not configured on this server. A 6-digit verification code has been generated below (expires in 10 minutes)."
    )
    if not user:
        return ForgotPasswordResponse(
            message=generic_msg,
            expires_in_minutes=10,
            demo_code=None,
            dev_reset_code=None,
            smtp_configured=smtp_ready,
        )

    # Invalidate prior unused reset codes for this user
    db.query(PasswordResetCode).filter(
        PasswordResetCode.user_id == user.id,
        PasswordResetCode.used == False,  # noqa: E712
    ).update({"used": True})

    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    reset_entry = PasswordResetCode(
        user_id=user.id,
        code_hash=hash_salted(f"reset:{user.id}:{code}"),
        expires_at=expires_at,
        attempts=0,
        used=False,
    )
    db.add(reset_entry)
    db.commit()

    if smtp_ready:
        try:
            send_password_reset_email(
                recipient_email=user.identifier,
                code=code,
                display_name=user.display_name,
                settings=settings,
                expires_minutes=10,
            )
        except Exception as exc:
            _auth_logger.exception("Failed to send password reset email: %s", exc)
            reset_entry.used = True
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Unable to send verification email right now. Please verify SMTP settings and try again.",
            ) from exc
        return ForgotPasswordResponse(
            message=generic_msg,
            expires_in_minutes=10,
            demo_code=None,
            dev_reset_code=None,
            smtp_configured=True,
        )

    _auth_logger.info(
        "Password reset fallback code generated (SMTP disabled) for user_id=%s code=%s (expires 10m)",
        user.id,
        code,
    )
    return ForgotPasswordResponse(
        message=generic_msg,
        expires_in_minutes=10,
        demo_code=code,
        dev_reset_code=code,
        smtp_configured=False,
    )


@router.post(
    "/auth/reset-password",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    tags=["Auth"],
)
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    """Verify 6-digit OTP reset code, update password hash, and return a fresh session token."""
    settings = _get_settings()

    if payload.identifier.lower() == settings.admin_id.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reserved administrator accounts cannot reset passwords through public recovery.",
        )

    cleaned_id = payload.identifier.strip()
    user = db.query(User).filter(func.lower(User.identifier) == cleaned_id.lower()).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification code.",
        )

    active_code = (
        db.query(PasswordResetCode)
        .filter(
            PasswordResetCode.user_id == user.id,
            PasswordResetCode.used == False,  # noqa: E712
        )
        .order_by(PasswordResetCode.id.desc())
        .first()
    )
    if not active_code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active reset code found. Please request a new code.",
        )

    now = datetime.now(timezone.utc)
    expires_at = active_code.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if now > expires_at:
        active_code.used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has expired. Please request a new code.",
        )

    if active_code.attempts >= 5:
        active_code.used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many invalid attempts. Please request a new reset code.",
        )

    submitted_code = str(payload.reset_code).strip().replace(" ", "")
    expected_hash = hash_salted(f"reset:{user.id}:{submitted_code}")
    if not hmac.compare_digest(active_code.code_hash, expected_hash):
        active_code.attempts += 1
        if active_code.attempts >= 5:
            active_code.used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code.",
        )

    user.password_hash = hash_password(payload.new_password)
    active_code.used = True
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.identifier, role=user.role)
    return AuthResponse(access_token=token, user=_user_profile(user))


@router.post(
    "/auth/demo",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    tags=["Auth"],
)
def demo_login(db: Session = Depends(get_db)):
    """Demo login endpoint disabled in production unless ALLOW_DEMO_LOGIN=true."""
    settings = get_settings()
    if settings.is_production and not settings.allow_demo_login:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo login is disabled in production.",
        )
    demo_ident = "demo.resident@nexusscamshield.ae"
    user = db.query(User).filter(User.identifier == demo_ident).first()
    if not user:
        user = User(
            identifier=demo_ident,
            identifier_type="email",
            display_name="Amina (Dubai Demo)",
            role="user",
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
    token = create_access_token(user.id, user.identifier, role=user.role)
    return AuthResponse(access_token=token, user=_user_profile(user))


@router.post(
    "/auth/demo-login",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    tags=["Auth"],
)
def judge_demo_login(db: Session = Depends(get_db)):
    """1-click Judge / Demo access: finds or provisions demo@nexusshield.ai on fresh DBs and returns a JWT."""
    demo_ident = "demo@nexusshield.ai"
    user = db.query(User).filter(func.lower(User.identifier) == demo_ident).first()
    if not user:
        user = User(
            identifier=demo_ident,
            identifier_type="email",
            display_name="Judge Demo",
            role="user",
            password_hash=hash_password(secrets.token_urlsafe(24)),
            preferred_language="en",
            consent_accepted=True,
            consent_at=datetime.now(timezone.utc),
            store_raw_opt_in=False,
            is_demo=True,
        )
        db.add(user)
        try:
            db.commit()
            db.refresh(user)
        except IntegrityError:
            db.rollback()
            user = db.query(User).filter(func.lower(User.identifier) == demo_ident).first()
            if not user:
                raise
    elif not user.consent_accepted:
        user.consent_accepted = True
        if user.consent_at is None:
            user.consent_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(user)

    token = create_access_token(user.id, user.identifier, role=user.role)
    return AuthResponse(access_token=token, user=_user_profile(user))


@router.get("/auth/me", response_model=UserProfile, tags=["Auth"])
def get_me(user: User = Depends(require_user)):
    """Return current authenticated user profile."""
    return _user_profile(user)


@router.post("/me/consent", response_model=UserProfile, tags=["Privacy"])
def update_consent(
    payload: ConsentUpdateRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Record explicit privacy consent, raw-storage opt-in, and preferred language."""
    user.consent_accepted = payload.consent_accepted
    if payload.consent_accepted and user.consent_at is None:
        user.consent_at = datetime.now(timezone.utc)
    user.store_raw_opt_in = payload.store_raw_opt_in
    if payload.preferred_language:
        user.preferred_language = payload.preferred_language
    db.commit()
    db.refresh(user)
    return _user_profile(user)


# --- Multi-Agent Scanning (Authenticated + Rate-Limited + Anti-Junk) ---

@router.post("/scan/text", response_model=UnifiedScanResult, tags=["Scanning"])
async def scan_text(
    payload: ScanTextRequest,
    user: User = Depends(enforce_scan_rate_limit),
    db: Session = Depends(get_db),
):
    """Run parallel async ScamGuard, LinkGuard, ZeroClickSandbox, AcousticDetector, DeviceGuard, and NetworkGuard."""
    return await risk_engine.scan_text_async(
        raw_text=payload.text,
        language=payload.language,
        db=db,
        user=user,
        scan_kind=payload.source or "text",
    )


@router.post("/scan/image", response_model=UnifiedScanResult, tags=["Scanning"])
async def scan_image(
    file: UploadFile = File(...),
    language: str = Form("en"),
    caption_text: str = Form(""),
    user: User = Depends(enforce_scan_rate_limit),
    db: Session = Depends(get_db),
):
    """Analyse a validated screenshot using LLM vision capability and run the unified risk pipeline."""
    lang = language if language in SUPPORTED_LANGUAGES else "en"
    mime = (file.content_type or "image/png").lower()
    if mime not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported image format. Upload PNG, JPEG, or WebP.",
        )
    image_bytes = await file.read()
    if not image_bytes or len(image_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Image must be non-empty and under 8 MB.",
        )
    if not _has_valid_image_signature(image_bytes, mime):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or corrupted image file signature.",
        )
    clean_caption = sanitize_text(caption_text, 2000)
    if clean_caption and is_junk_text(clean_caption, min_meaningful_chars=2):
        clean_caption = ""

    return risk_engine.scan_image(
        image_bytes=image_bytes,
        mime_type="image/jpeg" if mime == "image/jpg" else mime,
        caption_text=clean_caption,
        language=lang,
        db=db,
        user=user,
    )


@router.post("/scan/link", response_model=UnifiedScanResult, tags=["Scanning"])
async def scan_link(
    payload: ScanLinkRequest,
    user: User = Depends(enforce_scan_rate_limit),
    db: Session = Depends(get_db),
):
    """Analyse a URL concurrently with LinkGuard + Zero-Click Sandbox Detonator."""
    return await risk_engine.scan_link_async(
        url=payload.url,
        language=payload.language,
        db=db,
        user=user,
    )


@router.post("/scan/deepfake", response_model=DeepfakeScanResult, tags=["Scanning"])
async def scan_deepfake_image(
    file: UploadFile = File(...),
    mode: str = Form("advanced"),
    user: User = Depends(enforce_scan_rate_limit),
    db: Session = Depends(get_db),
):
    """Analyse a JPG, PNG, or WebP image (up to 10MB) for AI-generated or deepfake manipulation."""
    mime = (file.content_type or "image/png").lower()
    if mime not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported image format. Upload JPG, PNG, or WEBP.",
        )
    image_bytes = await file.read()
    if not image_bytes or len(image_bytes) > MAX_DEEPFAKE_IMAGE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Image must be non-empty and under 10 MB.",
        )
    if not _has_valid_image_signature(image_bytes, mime):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or corrupted image file signature.",
        )
    try:
        return deepfake_guard.analyze_image(
            image_bytes=image_bytes,
            mime_type="image/jpeg" if mime == "image/jpg" else mime,
            filename=file.filename or "",
            scan_mode=mode,
            db=db,
            user=user,
        )
    except InvalidImageError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/device/assess", response_model=DeviceAssessResponse, tags=["DeviceGuard"])
def assess_device(
    payload: DeviceAssessRequest,
    user: User = Depends(enforce_scan_rate_limit),
    db: Session = Depends(get_db),
):
    """Evaluate DeviceGuard posture + optional pasted message for compromise risk."""
    finding, summary = device_guard.assess_questionnaire(payload)
    verdict = "scam" if finding.risk_level == "high" else ("suspicious" if finding.risk_level == "medium" else "safe")
    _, whatsapp_url = response_guard.build_whatsapp_share_url(
        verdict=verdict,
        scam_type="device_security_check",
        risk_score=finding.risk_score,
        language=payload.language,
    )
    agents_fired = ["DeviceGuard", "ResponseGuard"]
    if payload.message_text and "suspicious_or_malicious_link" in finding.detected_patterns:
        agents_fired.insert(1, "LinkGuard")
    scan_id: int | None = None
    if payload.persist_history:
        raw_snippet = sanitize_text(payload.message_text or "", 500) if (user.store_raw_opt_in and payload.message_text) else None
        row = ScanHistory(
            user_id=user.id,
            scan_kind="device",
            input_hash=hash_salted(f"device:{user.id}:{finding.risk_level}:{','.join(finding.detected_patterns)}"),
            raw_snippet=raw_snippet,
            verdict=verdict,
            risk_score=finding.risk_score,
            scam_type="device_attack" if finding.detected_patterns else "device_check",
            impersonated_brand="none",
            language=payload.language,
            agents_fired_json=json.dumps(agents_fired),
            evidence_json=json.dumps(finding.detected_patterns or [summary]),
            recommendations_json=json.dumps(finding.recovery_steps),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        scan_id = row.id
    return DeviceAssessResponse(
        scan_id=scan_id,
        risk_level=finding.risk_level,
        risk_score=finding.risk_score,
        summary=summary,
        detected_patterns=finding.detected_patterns,
        recovery_steps=finding.recovery_steps,
        browser_limitation_note=finding.browser_limitation_note,
        agents_fired=agents_fired,
        whatsapp_share_url=whatsapp_url,
    )


MAX_APK_BYTES = 50 * 1024 * 1024


@router.post("/device-guard/scan", response_model=DeviceGuardScanResponse, tags=["DeviceGuard"])
async def scan_device_guard_apk(
    apk_file: UploadFile | None = File(default=None),
    app_name: str = Form(default=""),
    selected_permissions: str = Form(default=""),
    language: str = Form(default="en"),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """Audit an uploaded .apk (AndroidManifest.xml) and/or manually selected permissions for mobile PWAs."""
    apk_bytes: bytes | None = None
    apk_filename = ""
    if apk_file is not None and (apk_file.filename or "").strip():
        apk_filename = (apk_file.filename or "").strip()
        if not apk_filename.lower().endswith(".apk"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Only Android .apk files are supported for manifest inspection.",
            )
        raw = await apk_file.read()
        if len(raw) > MAX_APK_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="APK file exceeds maximum allowed size (50 MB).",
            )
        if raw:
            apk_bytes = raw

    try:
        res = device_guard.scan_apk_and_permissions(
            apk_bytes=apk_bytes,
            apk_filename=apk_filename,
            app_name=app_name,
            selected_permissions=selected_permissions,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if user is not None and (apk_bytes is not None or selected_permissions.strip() or app_name.strip()):
        verdict = "scam" if res.risk_level in {"HIGH", "CRITICAL"} else ("suspicious" if res.risk_level == "MEDIUM" else "safe")
        row = ScanHistory(
            user_id=user.id,
            scan_kind="device",
            input_hash=hash_salted(
                f"apk:{user.id}:{res.app_name}:{res.risk_level}:{','.join(res.detected_permissions)}"
            ),
            raw_snippet=sanitize_text(res.app_name, 120) if (user.store_raw_opt_in and res.app_name) else None,
            verdict=verdict,
            risk_score=res.risk_score,
            scam_type="apk_permission_audit" if res.detected_permissions else "device_check",
            impersonated_brand="none",
            language=language if language in SUPPORTED_LANGUAGES else "en",
            agents_fired_json=json.dumps(res.agents_fired),
            evidence_json=json.dumps(res.detected_risks[:6]),
            recommendations_json=json.dumps([res.recommendation]),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        res.scan_id = row.id

    return res


# --- Family Alerts & Push (Row-Owned + Quotas) ---

@router.post("/family/invite", response_model=FamilyMemberOut, tags=["Family"])
def invite_family_member(
    payload: FamilyInviteRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Add or invite a trusted family member (enforces per-user cap and deduplication)."""
    settings = get_settings()
    current_count = db.query(FamilyMember).filter(FamilyMember.owner_user_id == user.id).count()
    if current_count >= settings.max_family_members_per_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Family circle limit ({settings.max_family_members_per_user} members) reached.",
        )
    duplicate = (
        db.query(FamilyMember)
        .filter(
            FamilyMember.owner_user_id == user.id,
            FamilyMember.contact_value == payload.contact_value,
        )
        .first()
    )
    if duplicate:
        return duplicate

    member = FamilyMember(
        owner_user_id=user.id,
        member_name=sanitize_text(payload.member_name, 80),
        contact_value=payload.contact_value,
        relationship_label=sanitize_text(payload.relationship_label, 40),
        status="invited",
    )
    db.add(member)
    db.commit()
    db.refresh(member)
    return member


@router.get("/family/members", response_model=list[FamilyMemberOut], tags=["Family"])
def list_family_members(
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """List invited and active trusted family members owned by the current user."""
    return (
        db.query(FamilyMember)
        .filter(FamilyMember.owner_user_id == user.id)
        .order_by(FamilyMember.created_at.desc())
        .all()
    )


@router.delete("/family/members/{member_id}", tags=["Family"])
def remove_family_member(
    member_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Delete a family member strictly scoped to the owning user (row-level ownership)."""
    row = (
        db.query(FamilyMember)
        .filter(FamilyMember.id == member_id, FamilyMember.owner_user_id == user.id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Family member not found.")
    db.delete(row)
    db.commit()
    return {"deleted": True, "member_id": member_id}


@router.post("/family/alert", response_model=FamilyAlertOut, tags=["Family"])
def send_family_alert(
    payload: FamilyAlertRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Generate a WhatsApp share alert and dispatch Web Push notifications to family endpoints."""
    summary_text, whatsapp_url = response_guard.build_whatsapp_share_url(
        verdict=payload.verdict,
        scam_type=sanitize_text(payload.scam_type, 80),
        risk_score=payload.risk_score,
        language=payload.language,
        extra_note=sanitize_text(payload.note, 300),
    )
    push_count = response_guard.dispatch_family_push(db, user.id)
    alert = FamilyAlert(
        sender_user_id=user.id,
        scam_type=sanitize_text(payload.scam_type, 80),
        verdict=payload.verdict,
        risk_score=payload.risk_score,
        summary_text=summary_text,
        whatsapp_url=whatsapp_url,
        push_sent_count=push_count,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/family/alerts", response_model=list[FamilyAlertOut], tags=["Family"])
def list_family_alerts(
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """List family scam alerts sent by this account."""
    return (
        db.query(FamilyAlert)
        .filter(FamilyAlert.sender_user_id == user.id)
        .order_by(FamilyAlert.created_at.desc())
        .limit(50)
        .all()
    )


@router.post("/push/subscribe", tags=["Family"])
def register_push_subscription(
    payload: PushSubscribeRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Save a validated HTTPS Web Push subscription endpoint (capped per user)."""
    settings = get_settings()
    existing = (
        db.query(PushSubscription)
        .filter(PushSubscription.user_id == user.id, PushSubscription.endpoint == payload.endpoint)
        .first()
    )
    if not existing:
        count = db.query(PushSubscription).filter(PushSubscription.user_id == user.id).count()
        if count >= settings.max_push_subs_per_user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Push subscription limit ({settings.max_push_subs_per_user}) reached.",
            )
        sub = PushSubscription(
            user_id=user.id,
            endpoint=payload.endpoint,
            p256dh=payload.keys.get("p256dh", "")[:255],
            auth=payload.keys.get("auth", "")[:255],
        )
        db.add(sub)
        db.commit()
    return {"subscribed": True}


# --- Trends, History & Data Deletion ---

@router.get("/trends/weekly", response_model=WeeklyTrendsResponse, tags=["Trends"])
def get_weekly_trends(
    week: Optional[str] = Query(default=None, pattern=r"^\d{4}-W\d{2}$"),
    db: Session = Depends(get_db),
):
    """Return anonymised weekly scam trends (zero PII, zero raw messages)."""
    return network_guard.get_weekly_trends(db, iso_week=week)


@router.get("/impact/metrics", response_model=ImpactMetricsResponse, tags=["Business & Impact"])
def get_impact_metrics(db: Session = Depends(get_db)):
    """Return financial loss prevented (AED + USD), agent resolution latency, and enterprise ROI tiers."""
    return network_guard.get_impact_metrics(db)


@router.post("/b2b/inspect", response_model=B2BInspectResponse, tags=["Business & Impact"])
async def b2b_inspect_transaction(
    payload: B2BInspectRequest,
    user: User = Depends(enforce_scan_rate_limit),
    db: Session = Depends(get_db),
):
    """Enterprise pre-transaction & carrier webhook sandbox returning ALLOW / CHALLENGE_STEP_UP / BLOCK_TRANSACTION."""
    combined_input = payload.message_payload
    if payload.counterparty_domain.strip() and payload.counterparty_domain.strip() not in combined_input:
        combined_input = f"{combined_input}\nhttps://{payload.counterparty_domain.strip()}"

    res = await risk_engine.scan_text_async(
        raw_text=combined_input,
        language=payload.language,
        db=db,
        user=user,
        scan_kind=f"b2b_{payload.channel}",
        allow_network=False,
    )

    if res.prompt_injection_detected or res.risk_score >= 60 or (payload.customer_tier in {"elderly_protected", "hnwi_priority"} and res.risk_score >= 45):
        decision = "BLOCK_TRANSACTION"
    elif res.risk_score >= 28:
        decision = "CHALLENGE_STEP_UP"
    else:
        decision = "ALLOW"

    prevented_aed = round(payload.transaction_amount_aed if decision in {"BLOCK_TRANSACTION", "CHALLENGE_STEP_UP"} else 0.0, 2)
    prevented_usd = round(prevented_aed / 3.6725, 2)

    webhook_event = {
        "event_type": "nexus.risk_gate.evaluated",
        "api_version": "2026-06",
        "channel": payload.channel,
        "customer_tier": payload.customer_tier,
        "decision": decision,
        "risk_score": res.risk_score,
        "verdict": res.verdict,
        "scam_type": res.scam_type,
        "impersonated_brand": res.impersonated_brand,
        "prompt_injection_detected": res.prompt_injection_detected,
        "prompt_injection_patterns": res.prompt_injection_patterns,
        "transaction_amount_aed": payload.transaction_amount_aed,
        "loss_prevented_aed": prevented_aed,
        "latency_ms": res.resolution_latency_ms,
        "case_reference": (
            res.autonomous_actions.cybercrime_takedown_report.get("case_ref")
            if res.autonomous_actions and res.autonomous_actions.cybercrime_takedown_report
            else None
        ),
    }

    return B2BInspectResponse(
        decision=decision,
        verdict=res.verdict,
        risk_score=res.risk_score,
        scam_type=res.scam_type,
        impersonated_brand=res.impersonated_brand,
        latency_ms=res.resolution_latency_ms,
        loss_prevented_aed=prevented_aed,
        loss_prevented_usd=prevented_usd,
        prompt_injection_detected=res.prompt_injection_detected,
        prompt_injection_patterns=res.prompt_injection_patterns,
        webhook_event=webhook_event,
        execution_trace=res.execution_trace,
        autonomous_actions=res.autonomous_actions,
    )


@router.get("/history", response_model=list[HistoryItemOut], tags=["History"])
def get_history(
    limit: int = Query(default=30, ge=1, le=50),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Return scan history strictly owned by the signed-in user (excluding passive 0-risk device auto-checks)."""
    rows = (
        db.query(ScanHistory)
        .filter(
            ScanHistory.user_id == user.id,
            ~((ScanHistory.scan_kind == "device") & (ScanHistory.scam_type == "device_check") & (ScanHistory.risk_score == 0)),
        )
        .order_by(ScanHistory.created_at.desc())
        .limit(limit)
        .all()
    )
    return [_history_out(r) for r in rows]


@router.get("/history/{scan_id}", response_model=HistoryItemOut, tags=["History"])
def get_history_item(
    scan_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Fetch one scan history record strictly owned by the signed-in user."""
    row = (
        db.query(ScanHistory)
        .filter(ScanHistory.id == scan_id, ScanHistory.user_id == user.id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return _history_out(row)


@router.delete("/history/{scan_id}", tags=["History"])
def delete_history_item(
    scan_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Delete a single scan history record strictly owned by the signed-in user."""
    row = (
        db.query(ScanHistory)
        .filter(ScanHistory.id == scan_id, ScanHistory.user_id == user.id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    db.delete(row)
    db.commit()
    return {"deleted": True, "scan_id": scan_id}


@router.delete("/me/data", response_model=DeleteDataResponse, tags=["Privacy"])
def delete_my_data(
    delete_account: bool = False,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Permanently delete all user scan history, family members, alerts, and push subscriptions."""
    scans_deleted = db.query(ScanHistory).filter(ScanHistory.user_id == user.id).delete()
    members_deleted = db.query(FamilyMember).filter(FamilyMember.owner_user_id == user.id).delete()
    alerts_deleted = db.query(FamilyAlert).filter(FamilyAlert.sender_user_id == user.id).delete()
    subs_deleted = db.query(PushSubscription).filter(PushSubscription.user_id == user.id).delete()

    if delete_account:
        db.delete(user)

    db.commit()
    return DeleteDataResponse(
        deleted_scans=scans_deleted,
        deleted_family_members=members_deleted,
        deleted_alerts=alerts_deleted,
        deleted_push_subscriptions=subs_deleted,
        account_deleted=delete_account,
    )


# --- 2-Phase Clone Shield & Website/Folder Tracker ---

@router.post("/shield/track", response_model=SurfaceTrackResponse, tags=["CloneShield"])
def track_website_or_folder(
    payload: SurfaceTrackRequest,
    request: Request,
    user: User = Depends(enforce_scan_rate_limit),
):
    """Track a website URL or local folder/file list; divert detected attackers/payloads to Phase 2 Clone."""
    _ = user  # Authenticated user verified
    client_ip = request.client.host if request.client else "unknown"
    result = analyze_surface(
        surface_kind=payload.surface_kind,
        target=payload.target,
        notes=payload.notes,
        source_ip=client_ip,
    )
    return SurfaceTrackResponse(**result)


@router.get("/shield/clone-status", tags=["Admin"])
def get_clone_shield_status(_admin: str = Depends(require_admin)):
    """Return Phase 1 Main + Phase 2 Clone Sandbox isolation status ONLY to Admin ID."""
    _ = _admin
    return fetch_clone_status()


# --- Autonomous Counter-Scam Honeypot, Pre-Transaction Guardian & Multimodal Forensics ---

@router.post("/agents/honeypot-engage", response_model=HoneypotEngageResponse, tags=["Agentic Defense"])
def engage_counter_scam_honeypot(
    payload: HoneypotEngageRequest,
    user: User = Depends(enforce_scan_rate_limit),
):
    """Feature 1: Generate zero-PII decoy bait response & extract hidden scammer mule accounts/links."""
    _ = user
    res = run_honeypot_engagement(
        initial_scam_text=payload.initial_scam_text,
        decoy_persona=payload.decoy_persona,
        scam_type=payload.scam_type,
        impersonated_brand=payload.impersonated_brand,
        scammer_reply=payload.scammer_reply,
        simulate_scammer_probe=payload.simulate_scammer_probe,
    )
    return HoneypotEngageResponse(**res)


@router.post("/agents/pre-transaction-check", response_model=PreTransactionCheckResponse, tags=["Agentic Defense"])
def pre_transaction_guardian(
    payload: PreTransactionCheckRequest,
    user: User = Depends(enforce_scan_rate_limit),
):
    """Feature 2: Pre-payment & QR/IBAN/crypto intent interceptor with Cool-Off Timer."""
    _ = user
    res = run_pre_transaction_check(
        payment_target=payload.payment_target,
        amount_aed=payload.amount_aed,
        payment_rail=payload.payment_rail,
        merchant_label=payload.merchant_label,
        conversation_context=payload.conversation_context,
    )
    return PreTransactionCheckResponse(**res)


@router.post("/agents/multimodal-analyze", response_model=MultimodalAnalyzeResponse, tags=["Agentic Defense"])
async def multimodal_receipt_and_voice_analyze(
    transcript_text: str = Form(""),
    sender_header: str = Form(""),
    file: Optional[UploadFile] = File(None),
    audio_file: Optional[UploadFile] = File(None),
    user: User = Depends(enforce_scan_rate_limit),
):
    """Feature 4 + Tool A: Inspect receipt/email screenshots, call/voice transcripts, and uploaded voice notes."""
    _ = user
    image_bytes: bytes | None = None
    mime_type = ""
    filename = ""
    if file is not None and file.filename:
        mime_type = (file.content_type or "image/png").lower()
        if mime_type not in ALLOWED_IMAGE_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported receipt format. Upload JPG, PNG, or WEBP.",
            )
        image_bytes = await file.read()
        if not image_bytes or len(image_bytes) > MAX_IMAGE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Image must be non-empty and under 8 MB.",
            )
        if not _has_valid_image_signature(image_bytes, mime_type):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or corrupted receipt image file signature.",
            )
        filename = file.filename

    audio_bytes: bytes | None = None
    audio_filename = ""
    audio_mime_type = ""
    if audio_file is not None and audio_file.filename:
        audio_bytes = await audio_file.read()
        if not audio_bytes or len(audio_bytes) > 10 * 1024 * 1024:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Audio file must be non-empty and under 10 MB.",
            )
        audio_filename = sanitize_text(audio_file.filename, 120)
        audio_mime_type = (audio_file.content_type or "audio/wav").lower()
        if not validate_audio_magic_bytes(audio_bytes, audio_mime_type, audio_filename):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or corrupted audio magic-byte signature.",
            )

    if not image_bytes and not audio_bytes and len(sanitize_text(transcript_text, 4000)) < 4:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upload a receipt/audio file or paste a call/voice transcript (min 4 chars).",
        )

    res = analyze_multimodal_submission(
        transcript_text=transcript_text,
        sender_header=sender_header,
        image_bytes=image_bytes,
        mime_type=mime_type,
        filename=filename,
        audio_bytes=audio_bytes,
        audio_filename=audio_filename,
        audio_mime_type=audio_mime_type,
    )
    return MultimodalAnalyzeResponse(**res)


# --- Next-Gen Autonomous Endpoints (Video Shield, Safe-Word, Emergency Recovery, Corporate Verifier) ---

_SAFEWORD_LEXICON = ("FALCON", "OASIS", "PALM", "CEDAR", "DUNE", "PEARL", "ORBIT", "MARINA")


def _compute_safeword_for_window(user_id: int, window_idx: int) -> tuple[str, str, str, str]:
    settings = get_settings()
    digest = hmac.new(
        settings.jwt_secret.encode("utf-8"),
        f"safeword:{user_id}:{window_idx}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    word = _SAFEWORD_LEXICON[int(digest[:4], 16) % len(_SAFEWORD_LEXICON)]
    pin = f"{int(digest[4:10], 16) % 1_000_000:06d}"
    return word, pin, digest[:16].upper(), digest[:32]


@router.post("/family/safeword/challenge", response_model=FamilySafeWordChallengeResponse, tags=["Family"])
def generate_family_safeword_challenge(user: User = Depends(require_user)):
    """Generate a time-bound cryptographic HMAC-SHA256 Family Safe-Word & Pin to defeat AI voice clones."""
    import time

    now_sec = int(time.time())
    window_idx = now_sec // 300
    remaining = 300 - (now_sec % 300)
    expires_at = (window_idx + 1) * 300
    word, pin, zk, sig = _compute_safeword_for_window(user.id, window_idx)
    return FamilySafeWordChallengeResponse(
        safe_word=word,
        six_digit_pin=pin,
        expires_in_seconds=remaining,
        expires_at_epoch=expires_at,
        hmac_signature=sig,
        zero_knowledge_token=f"ZK-HMAC-{zk}",
        challenge_prompt=(
            f"Nexus Family Shield HMAC Challenge: Ask the caller to speak '{word}' or PIN '{pin}' "
            f"(valid for {remaining}s). An AI voice clone cannot forge this secret."
        ),
    )


@router.post("/family/safeword/verify", response_model=FamilySafeWordVerifyResponse, tags=["Family"])
def verify_family_safeword_response(
    payload: FamilySafeWordVerifyRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Verify caller response via constant-time HMAC comparison & auto-escalate Family Alert on impostor detection."""
    import time

    window_idx = int(time.time()) // 300
    spoken = payload.spoken_response.strip().upper()
    matched = False
    for w in (window_idx, window_idx - 1):
        word, pin, _, sig = _compute_safeword_for_window(user.id, w)
        if payload.challenge_hmac and not hmac.compare_digest(payload.challenge_hmac.strip(), sig) and w == window_idx:
            continue
        if hmac.compare_digest(spoken, word) or hmac.compare_digest(spoken, pin):
            matched = True
            break

    auto_alert_dispatched = False
    alert_id: int | None = None
    if not matched:
        summary_text, whatsapp_url = response_guard.build_whatsapp_share_url(
            verdict="scam",
            scam_type="voice_clone_impostor_failed_safeword",
            risk_score=96,
            language=user.preferred_language or "en",
            extra_note=f"Claim: {sanitize_text(payload.caller_claim, 120)}",
        )
        push_count = response_guard.dispatch_family_push(db, user.id)
        alert_row = FamilyAlert(
            sender_user_id=user.id,
            scam_type="voice_clone_impostor",
            verdict="scam",
            risk_score=96,
            summary_text=summary_text,
            whatsapp_url=whatsapp_url,
            push_sent_count=push_count,
        )
        db.add(alert_row)
        db.commit()
        db.refresh(alert_row)
        auto_alert_dispatched = True
        alert_id = alert_row.id

    trace = [
        AgentTraceStep(
            step_index=1,
            phase="Analyze Intent",
            stage_label="Plan",
            thought=f"Validating cryptographic HMAC voice-call challenge: '{sanitize_text(payload.caller_claim, 120)}'.",
            tool_name="zk_safeword_challenger",
            observation="Evaluating 300s rotating HMAC-SHA256 window with constant-time compare.",
            confidence=98,
            latency_ms=1,
        ),
        AgentTraceStep(
            step_index=2,
            phase="Synthesize Risk",
            stage_label="Verdict",
            thought="Comparing spoken caller challenge against active cryptographic HMAC token.",
            tool_name="voice_clone_defeat_gate",
            observation=(
                "HMAC & Safe-Word matched -> Authentic family member."
                if matched
                else f"HMAC Safe-Word MISMATCH -> Auto-dispatched Family Alert #{alert_id}."
            ),
            action_taken="Identity Verified" if matched else "Flagged Impostor & Auto-Dispatched Family Circle Alert",
            confidence=99,
            latency_ms=2,
        ),
    ]
    if matched:
        return FamilySafeWordVerifyResponse(
            verified=True,
            status_label="VERIFIED_FAMILY_MEMBER",
            message="Cryptographic Safe-Word handshake matched! Caller identity verified.",
            auto_alert_dispatched=False,
            execution_trace=trace,
        )
    return FamilySafeWordVerifyResponse(
        verified=False,
        status_label="VOICE_CLONE_IMPOSTOR_ALERT",
        message="SAFE-WORD MISMATCH! Hang up immediately — critical AI voice-clone alert auto-dispatched to your Family Circle.",
        auto_alert_dispatched=auto_alert_dispatched,
        alert_id=alert_id,
        execution_trace=trace,
    )


@router.post("/agents/video-deepfake-analyze", response_model=VideoDeepfakeAnalyzeResponse, tags=["Agentic Defense"])
async def analyze_video_call_deepfake(
    call_transcript: str = Form(""),
    scenario_mode: str = Form("upload"),
    video_file: Optional[UploadFile] = File(None),
    user: User = Depends(enforce_scan_rate_limit),
):
    """Feature 1: Analyze video-call/screen-clip frames + script for Digital Arrest, face-swap, blink, lip-sync & rPPG."""
    _ = user
    v_bytes: bytes | None = None
    v_name = ""
    if video_file is not None and video_file.filename:
        v_bytes = await video_file.read()
        if not v_bytes or len(v_bytes) > 25 * 1024 * 1024:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Video clip must be non-empty and under 25 MB.")
        if not validate_video_magic_bytes(v_bytes):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or corrupted video magic-byte signature.")
        v_name = sanitize_text(video_file.filename, 120)

    if not v_bytes and scenario_mode == "upload" and len(sanitize_text(call_transcript, 3000)) < 4:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upload a video clip, enter call transcript, or launch a Demo scenario.",
        )

    res = analyze_video_call_clip(
        video_bytes=v_bytes,
        filename=v_name,
        call_transcript=call_transcript,
        scenario_mode=scenario_mode,
    )
    return VideoDeepfakeAnalyzeResponse(**res)


@router.post("/agents/emergency-recovery", response_model=EmergencyRecoveryResponse, tags=["Agentic Defense"])
def trigger_emergency_recovery_autopilot(
    payload: EmergencyRecoveryRequest,
    user: User = Depends(enforce_scan_rate_limit),
):
    """Feature 4: First-15-Minute Emergency Recovery Autopilot (Recall Dossier + Hop-Trail + Lockdown Checklist)."""
    _ = user
    res = build_emergency_recovery_plan(
        incident_type=payload.incident_type,
        amount_aed=payload.amount_aed,
        impersonated_brand=payload.impersonated_brand,
        scam_type=payload.scam_type,
        domains=payload.domains,
        ibans=payload.ibans,
        crypto_wallets=payload.crypto_wallets,
        phone_numbers=payload.phone_numbers,
        threat_dna_id=payload.threat_dna_id,
    )
    return EmergencyRecoveryResponse(**res)


@router.post("/agents/corporate-verify", response_model=CorporateVerifyResponse, tags=["Agentic Defense"])
async def corporate_and_visa_diligence(
    payload: CorporateVerifyRequest,
    user: User = Depends(enforce_scan_rate_limit),
):
    """Feature 5: Autonomous Company, Job/Visa & B2B Invoice Due-Diligence Verifier (Async Parallel)."""
    _ = user
    res = await verify_company_and_visa_offer_async(
        company_name=payload.company_name,
        sender_email=payload.sender_email,
        company_domain=payload.company_domain,
        offer_or_invoice_text=payload.offer_or_invoice_text,
        claimed_founded_year=payload.claimed_founded_year,
    )
    return CorporateVerifyResponse(**res)


@router.get("/agents/mesh-stats", tags=["Agentic Defense"])
def get_threat_mesh_stats():
    """Live Cross-Agent Autonomous Threat Mesh telemetry."""
    return mesh_stats()


@router.post("/agents/brand-radar", response_model=BrandRadarResponse, tags=["Business & Impact"])
def sme_brand_impersonation_radar(
    payload: BrandRadarRequest,
):
    """SME & Brand-Impersonation Radar: lookalike permutations, exposure score, and TDRA abuse notice."""
    res = run_sme_brand_radar(
        official_domain=sanitize_text(payload.official_domain, 180),
        phone_handle=sanitize_text(payload.phone_handle, 100),
        brand_name=sanitize_text(payload.brand_name, 120),
    )
    return BrandRadarResponse(**res)


@router.post("/agents/seal-dossier", response_model=SealDossierResponse, tags=["Legal & Forensics"])
def seal_forensic_evidence_packet(
    payload: SealDossierRequest,
):
    """Tamper-evident SHA-256 cryptographic forensic case dossier with UTC timestamp."""
    res = seal_forensic_dossier(
        analyzed_content=sanitize_text(payload.analyzed_content, 6000),
        verdict=payload.verdict,
        risk_score=payload.risk_score,
        scam_type=sanitize_text(payload.scam_type, 100),
        impersonated_brand=sanitize_text(payload.impersonated_brand, 120),
        speech_act=sanitize_text(payload.speech_act, 80),
        threat_dna_id=sanitize_text(payload.threat_dna_id, 60),
        sandbox_summary=sanitize_text(payload.sandbox_summary, 300),
        trace_summary=[sanitize_text(t, 300) for t in payload.trace_summary[:10]],
        extracted_entities=payload.extracted_entities,
    )
    return SealDossierResponse(**res)


@router.get("/agents/resilience-profile", response_model=ResilienceProfileResponse, tags=["Agentic Defense"])
def get_personal_resilience_profile(
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """Privacy-safe Personal Cyber Resilience Profiler derived from anonymized scan categories."""
    rows = []
    if user is not None:
        rows = (
            db.query(ScanHistory)
            .filter(ScanHistory.user_id == user.id)
            .order_by(ScanHistory.created_at.desc())
            .limit(50)
            .all()
        )
    res = compute_resilience_profile(rows)
    return ResilienceProfileResponse(**res)

