"""Pydantic v2 request and response schemas with strict anti-junk server validation."""

from datetime import datetime
import re
from typing import Any, Literal
from urllib.parse import urlparse
from pydantic import BaseModel, Field, field_validator

from app.security import is_junk_text, sanitize_text

SupportedLanguage = Literal["en", "hi", "mr", "ur", "ar", "tl", "ml"]
VerdictType = Literal["scam", "suspicious", "safe"]
DeviceRiskLevel = Literal["low", "medium", "high"]

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9]{7,15}$")
FORBIDDEN_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")


def _normalize_login_identifier(raw: str) -> str:
    cleaned = sanitize_text(raw, 255)
    if not cleaned:
        raise ValueError("Please enter your email address or phone number.")
    if EMAIL_RE.match(cleaned):
        return cleaned.lower()
    compact_phone = re.sub(r"[\s\-()]+", "", cleaned)
    if PHONE_RE.match(compact_phone):
        return compact_phone
    return cleaned.lower()


def _validate_email_or_phone(raw: str) -> str:
    cleaned = sanitize_text(raw, 255)
    if EMAIL_RE.match(cleaned):
        return cleaned.lower()
    compact_phone = re.sub(r"[\s\-()]+", "", cleaned)
    if PHONE_RE.match(compact_phone):
        return compact_phone
    raise ValueError("Must be a valid email address or 7-15 digit phone number.")


# --- Auth & User ---

class RegisterRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255, description="Email address or phone number")
    password: str = Field(..., min_length=6, max_length=128)
    display_name: str = Field(default="Resident", min_length=2, max_length=80)
    preferred_language: SupportedLanguage = "en"
    consent_accepted: bool = False
    store_raw_opt_in: bool = False

    @field_validator("identifier")
    @classmethod
    def normalize_identifier(cls, v: str) -> str:
        return _validate_email_or_phone(v)

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, v: str) -> str:
        cleaned = sanitize_text(v, 80)
        if is_junk_text(cleaned, min_meaningful_chars=2):
            raise ValueError("Display name must contain meaningful characters.")
        return cleaned


class LoginRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("identifier")
    @classmethod
    def normalize_login_identifier(cls, v: str) -> str:
        return _normalize_login_identifier(v)


class ForgotPasswordRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)

    @field_validator("identifier")
    @classmethod
    def normalize_forgot_identifier(cls, v: str) -> str:
        return _normalize_login_identifier(v)


class ForgotPasswordResponse(BaseModel):
    message: str
    expires_in_minutes: int = 10
    demo_code: str | None = None
    dev_reset_code: str | None = None
    smtp_configured: bool = False


class ResetPasswordRequest(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)
    reset_code: str = Field(..., min_length=6, max_length=6)
    new_password: str = Field(..., min_length=6, max_length=128)

    @field_validator("identifier")
    @classmethod
    def normalize_reset_identifier(cls, v: str) -> str:
        return _normalize_login_identifier(v)

    @field_validator("reset_code", mode="before")
    @classmethod
    def validate_reset_code(cls, v: Any) -> str:
        cleaned = sanitize_text(str(v), 16).strip().replace(" ", "")
        if not re.match(r"^\d{6}$", cleaned):
            raise ValueError("Reset code must be a 6-digit number.")
        return cleaned


class UserProfile(BaseModel):
    id: int
    identifier: str
    identifier_type: str
    display_name: str
    role: str = "user"
    preferred_language: str
    consent_accepted: bool
    store_raw_opt_in: bool
    is_demo: bool
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class ConsentUpdateRequest(BaseModel):
    consent_accepted: bool
    store_raw_opt_in: bool = False
    preferred_language: SupportedLanguage | None = None


# --- Scan Requests ---

class ScanTextRequest(BaseModel):
    text: str = Field(..., min_length=4, max_length=6000)
    language: SupportedLanguage = "en"
    sender_hint: str | None = Field(default=None, max_length=120)
    source: Literal["sms", "whatsapp", "voice", "other"] = "other"

    @field_validator("text")
    @classmethod
    def validate_non_junk_text(cls, v: str) -> str:
        cleaned = sanitize_text(v, 6000)
        if is_junk_text(cleaned, min_meaningful_chars=4):
            raise ValueError("Please enter a real message or link (at least 4 meaningful characters).")
        return cleaned


class ScanLinkRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    language: SupportedLanguage = "en"

    @field_validator("url")
    @classmethod
    def validate_url_shape(cls, v: str) -> str:
        cleaned = sanitize_text(v, 2048).strip()
        lower = cleaned.lower()
        if any(lower.startswith(scheme) for scheme in FORBIDDEN_SCHEMES):
            raise ValueError("Unsupported or unsafe URL scheme.")
        probe = cleaned if re.match(r"^https?://", lower) else f"https://{cleaned}"
        parsed = urlparse(probe)
        host = (parsed.hostname or "").strip()
        if not host or "." not in host or len(host) < 4:
            raise ValueError("Please provide a valid domain or URL.")
        return cleaned


class DeviceAssessRequest(BaseModel):
    language: SupportedLanguage = "en"
    message_text: str | None = Field(default=None, max_length=4000)
    clicked_link: bool = False
    installed_app: bool = False
    shared_otp_or_pin: bool = False
    remote_access_requested: bool = False
    phone_slow_or_hot: bool = False
    unknown_logins_or_transactions: bool = False
    browser_secure_context: bool | None = None
    service_worker_active: bool | None = None
    notifications_denied: bool | None = None
    network_online: bool | None = None
    surface_risk_score: int = Field(default=0, ge=0, le=100)
    persist_history: bool = True

    @field_validator("message_text")
    @classmethod
    def validate_optional_message(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = sanitize_text(v, 4000)
        if not cleaned:
            return None
        if is_junk_text(cleaned, min_meaningful_chars=3):
            raise ValueError("Message text must contain meaningful characters.")
        return cleaned


# --- Agent & Unified Result Models ---

class LinkFinding(BaseModel):
    original_url: str
    resolved_url: str
    domain: str
    is_shortened: bool = False
    is_suspicious_tld: bool = False
    is_homograph_or_typosquat: bool = False
    impersonated_brand: str | None = None
    safe_browsing_flagged: bool = False
    risk_score: int = Field(ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)


class DeviceFinding(BaseModel):
    detected_patterns: list[str] = Field(default_factory=list)
    risk_level: DeviceRiskLevel = "low"
    risk_score: int = Field(ge=0, le=100, default=0)
    browser_limitation_note: str
    recovery_steps: list[str] = Field(default_factory=list)


class AgentTraceStep(BaseModel):
    step_index: int
    phase: Literal["Analyze Intent", "Formulate Plan", "Execute Tool", "Synthesize Risk", "Autonomous Action"]
    stage_label: Literal["Plan", "Parallel Tools", "Verdict", "Autonomous Action"] = "Parallel Tools"
    parallel_group: str | None = None
    thought: str
    tool_name: str | None = None
    observation: str
    action_taken: str | None = None
    confidence: int = Field(ge=0, le=100, default=85)
    latency_ms: int = Field(ge=0, default=1)


class SignalCalibrationBreakdown(BaseModel):
    heuristic_score: int = Field(ge=0, le=100, default=0)
    semantic_intent_score: int = Field(ge=0, le=100, default=0)
    domain_risk_score: int = Field(ge=0, le=100, default=0)
    neural_onnx_score: int = Field(ge=0, le=100, default=0)
    allowlist_adjustment: int = 0
    calibrated_risk_score: int = Field(ge=0, le=100, default=0)
    context_gate: str = "actionable_threat_detected"
    confidence: int = Field(ge=0, le=100, default=90)


class ZeroClickSandboxReport(BaseModel):
    url: str
    domain: str
    sandbox_verdict: str
    redirect_hops: list[str] = Field(default_factory=list)
    hidden_forms_detected: list[str] = Field(default_factory=list)
    ssl_posture: str = ""
    typosquat_distance: int | None = None
    sandbox_risk_score: int = Field(ge=0, le=100, default=0)
    isolation_note: str = ""


class AcousticDeepfakeReport(BaseModel):
    synthetic_voice_probability: int = Field(ge=0, le=100, default=0)
    deepfake_risk_level: Literal["low", "medium", "high"] = "low"
    cadence_uniformity: float = 0.0
    acoustic_markers: list[str] = Field(default_factory=list)
    engine: str = "acoustic_onnx_dsp_v1"
    latency_ms: int = 1


class ThreatDNACard(BaseModel):
    threat_dna_id: str
    campaign_cluster: str
    threat_family: str = "None"
    linked_nodes: list[dict[str, str]] = Field(default_factory=list)
    correlated_campaign_count: int = 0
    takedown_authority: str = "None required"


class ExtractedEntities(BaseModel):
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    ibans: list[str] = Field(default_factory=list)
    upi_ids: list[str] = Field(default_factory=list)
    crypto_wallets: list[str] = Field(default_factory=list)
    amounts: list[str] = Field(default_factory=list)
    brands: list[str] = Field(default_factory=list)


class SocialEngineeringProfile(BaseModel):
    overall_manipulation_index: int = Field(ge=0, le=100, default=0)
    dominant_tactic: str = "none"
    active_triggers: list[str] = Field(default_factory=list)
    scores: dict[str, int] = Field(default_factory=dict)


class AutonomousActionsPackage(BaseModel):
    cybercrime_takedown_report: dict[str, Any] | None = None
    bank_freeze_advisory: dict[str, Any] | None = None
    registrar_takedown: dict[str, Any] | None = None
    guardian_alert: dict[str, Any] | None = None


class UnifiedScanResult(BaseModel):
    scan_id: int | None = None
    verdict: VerdictType
    risk_score: int = Field(ge=0, le=100)
    scam_type: str
    impersonated_brand: str = "none"
    language: str
    language_detected: str = "en"
    summary: str
    evidence: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    agents_fired: list[str] = Field(default_factory=list)
    link_findings: list[LinkFinding] = Field(default_factory=list)
    device_warnings: list[str] = Field(default_factory=list)
    whatsapp_share_url: str
    llm_mode_used: str = "offline_fallback"
    extracted_text: str | None = None
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)
    extracted_entities: ExtractedEntities | None = None
    domain_inspections: list[dict[str, Any]] = Field(default_factory=list)
    social_profile: SocialEngineeringProfile | None = None
    autonomous_actions: AutonomousActionsPackage | None = None
    bilingual_summary: dict[str, str] | None = None
    resolution_latency_ms: int = 0
    cache_hit: bool = False
    two_stage_context_gate: str = "actionable_threat_detected"
    signal_breakdown: SignalCalibrationBreakdown | None = None
    sandbox_detonations: list[ZeroClickSandboxReport] = Field(default_factory=list)
    acoustic_report: AcousticDeepfakeReport | None = None
    threat_dna: ThreatDNACard | None = None
    prompt_injection_detected: bool = False
    prompt_injection_patterns: list[str] = Field(default_factory=list)
    speech_act: str = "BENIGN_CONVERSATION"
    entity_cross_check: dict[str, Any] | None = None
    why_decided: dict[str, str] | None = None


class DeviceAssessResponse(BaseModel):
    scan_id: int | None = None
    risk_level: DeviceRiskLevel
    risk_score: int = Field(ge=0, le=100)
    summary: str
    detected_patterns: list[str] = Field(default_factory=list)
    recovery_steps: list[str] = Field(default_factory=list)
    browser_limitation_note: str
    agents_fired: list[str] = Field(default_factory=list)
    whatsapp_share_url: str


DeviceGuardScanRiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class DeviceGuardScanResponse(BaseModel):
    scan_id: int | None = None
    app_name: str = ""
    risk_score: int = Field(ge=0, le=100)
    risk_level: DeviceGuardScanRiskLevel
    recommendation: str
    detected_risks: list[str] = Field(default_factory=list)
    detected_permissions: list[str] = Field(default_factory=list)
    apk_inspected: bool = False
    manifest_found: bool = False
    source_mode: str = "manual_permissions"
    agents_fired: list[str] = Field(default_factory=list)


# --- Family & Push ---

class FamilyInviteRequest(BaseModel):
    member_name: str = Field(..., min_length=2, max_length=80)
    contact_value: str = Field(..., min_length=4, max_length=120)
    relationship_label: str = Field(default="Family", min_length=2, max_length=40)

    @field_validator("member_name", "relationship_label")
    @classmethod
    def validate_names(cls, v: str) -> str:
        cleaned = sanitize_text(v, 80)
        if is_junk_text(cleaned, min_meaningful_chars=2):
            raise ValueError("Name/relationship must contain meaningful characters.")
        return cleaned

    @field_validator("contact_value")
    @classmethod
    def validate_contact(cls, v: str) -> str:
        return _validate_email_or_phone(v)


class FamilyMemberOut(BaseModel):
    id: int
    member_name: str
    contact_value: str
    relationship_label: str
    status: str
    created_at: datetime


class FamilyAlertRequest(BaseModel):
    scam_type: str = Field(default="Suspicious Message", min_length=2, max_length=80)
    verdict: VerdictType = "scam"
    risk_score: int = Field(default=85, ge=0, le=100)
    language: SupportedLanguage = "en"
    note: str = Field(default="", max_length=300)


class FamilyAlertOut(BaseModel):
    id: int
    scam_type: str
    verdict: str
    risk_score: int
    summary_text: str
    whatsapp_url: str
    push_sent_count: int
    created_at: datetime


class PushSubscribeRequest(BaseModel):
    endpoint: str = Field(..., min_length=12, max_length=2048)
    keys: dict[str, str] = Field(default_factory=dict)

    @field_validator("endpoint")
    @classmethod
    def validate_https_endpoint(cls, v: str) -> str:
        cleaned = sanitize_text(v, 2048)
        if not cleaned.lower().startswith("https://"):
            raise ValueError("Push subscription endpoint must use HTTPS.")
        return cleaned


# --- Trends & History & Health ---

class TrendBucket(BaseModel):
    label: str
    count: int


class WeeklyTrendsResponse(BaseModel):
    iso_week: str
    total_reports: int
    top_scam_types: list[TrendBucket]
    top_impersonated_brands: list[TrendBucket]
    weekly_series: list[dict[str, Any]]


class HistoryItemOut(BaseModel):
    id: int
    scan_kind: str
    verdict: str
    risk_score: int
    scam_type: str
    impersonated_brand: str
    language: str
    raw_snippet: str | None = None
    agents_fired: list[str]
    evidence: list[str]
    recommendations: list[str]
    created_at: datetime


class DeleteDataResponse(BaseModel):
    deleted_scans: int
    deleted_family_members: int
    deleted_alerts: int
    deleted_push_subscriptions: int
    account_deleted: bool


class HealthResponse(BaseModel):
    status: str
    app_name: str
    environment: str
    llm_provider: str
    llm_mode: str
    llm_live_ready: bool
    database_dialect: str
    safe_browsing_configured: bool


# --- 2-Phase Clone Shield & Website/Folder Tracker ---

class SurfaceTrackRequest(BaseModel):
    surface_kind: Literal["website", "folder"]
    target: str = Field(..., min_length=2, max_length=500)
    notes: str = Field(default="", max_length=1500)

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        cleaned = sanitize_text(v, 500)
        if is_junk_text(cleaned, min_meaningful_chars=2):
            raise ValueError("Please provide a valid website URL or folder/file path.")
        return cleaned


class SurfaceTrackResponse(BaseModel):
    surface_kind: str
    target: str
    verdict: VerdictType
    risk_score: int = Field(ge=0, le=100)
    routed_to: str
    data_leaked: bool
    findings: list[str]
    clone_capture: dict[str, Any] | None = None


# --- AI-Generated & Deepfake Image Detector ---

DeepfakeVerdictType = Literal["Likely Real", "Suspicious / Edited", "AI-Generated (High Risk)"]


class DeepfakeMetadataSummary(BaseModel):
    image_format: str
    width: int
    height: int
    has_exif: bool = False
    camera_make: str | None = None
    camera_model: str | None = None
    software_tag: str | None = None
    ai_metadata_hits: list[str] = Field(default_factory=list)
    editor_hits: list[str] = Field(default_factory=list)


class DeepfakeForensicMetrics(BaseModel):
    sensor_noise_score: int = Field(ge=0, le=100, default=0)
    ela_anomaly_score: int = Field(ge=0, le=100, default=0)
    spectral_grid_score: int = Field(ge=0, le=100, default=0)
    provenance_score: int = Field(ge=0, le=100, default=0)
    neural_confidence: float | None = None
    fft_spectral_energy: float | None = None
    dct_block_consistency: float | None = None
    texture_entropy: float | None = None
    noise_residual_mean: float | None = None


class DeepfakeFaceAnalysis(BaseModel):
    faces_detected: int = 0
    landmarks_mapped: int = 0
    blur_status: str = "Not evaluated"
    camera_blur_detected: bool = False
    landmark_sharpness: float | None = None
    skin_texture_score: int | None = Field(default=None, ge=0, le=100)
    skin_to_bg_noise_ratio: float | None = None
    face_vs_bg_ela_ratio: float | None = None
    face_ai_probability: float | None = None
    partial_edit_detected: bool = False
    assessment: str = "No face detected"


class DeepfakeScanResult(BaseModel):
    scan_id: int | None = None
    verdict: DeepfakeVerdictType
    specialist_verdict: Literal["REAL IMAGE", "AI-GENERATED", "LIKELY AI-EDITED"] = "REAL IMAGE"
    ai_probability: int = Field(ge=0, le=100)
    confidence_score: int = Field(ge=0, le=100, default=0)
    confidence_label: str
    detector_mode: str
    scan_mode: str = "advanced"
    forensic_summary: str = ""
    forensic_breakdown: list[str] = Field(default_factory=list)
    forensic_metrics: DeepfakeForensicMetrics | None = None
    face_analysis: DeepfakeFaceAnalysis | None = None
    metadata: DeepfakeMetadataSummary
    recommendations: list[str] = Field(default_factory=list)


# --- Impact Analytics & B2B Enterprise Webhook Sandbox ---

class ImpactMetricsResponse(BaseModel):
    threats_neutralized: int
    total_scans_processed: int
    loss_prevented_aed: float
    loss_prevented_usd: float
    avg_resolution_ms: int
    false_positive_mitigation_rate: float
    genuine_otps_protected: int
    high_risk_block_rate: float
    enterprise_tiers: list[dict[str, Any]] = Field(default_factory=list)


class B2BInspectRequest(BaseModel):
    channel: Literal["sms_gateway", "bank_transfer", "wallet_payout", "whatsapp_business", "checkout_link"] = "bank_transfer"
    transaction_amount_aed: float = Field(default=2500.0, ge=0.0, le=10_000_000.0)
    counterparty_domain: str = Field(default="", max_length=255)
    message_payload: str = Field(..., min_length=4, max_length=4000)
    customer_tier: Literal["retail", "hnwi_priority", "elderly_protected", "corporate_treasury"] = "retail"
    language: SupportedLanguage = "en"

    @field_validator("message_payload")
    @classmethod
    def validate_b2b_payload(cls, v: str) -> str:
        cleaned = sanitize_text(v, 4000)
        if is_junk_text(cleaned, min_meaningful_chars=4):
            raise ValueError("Provide meaningful transaction/message payload text.")
        return cleaned


class B2BInspectResponse(BaseModel):
    decision: Literal["ALLOW", "CHALLENGE_STEP_UP", "BLOCK_TRANSACTION"]
    verdict: VerdictType
    risk_score: int = Field(ge=0, le=100)
    scam_type: str
    impersonated_brand: str
    latency_ms: int
    loss_prevented_aed: float
    loss_prevented_usd: float
    prompt_injection_detected: bool = False
    prompt_injection_patterns: list[str] = Field(default_factory=list)
    speech_act: str = "BENIGN_CONVERSATION"
    entity_cross_check: dict[str, Any] | None = None
    why_decided: dict[str, str] | None = None
    webhook_event: dict[str, Any]
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)
    autonomous_actions: AutonomousActionsPackage | None = None


# --- New Championship Modules: Honeypot Decoy, Pre-Transaction Guardian & Multimodal ---

class HoneypotEngageRequest(BaseModel):
    initial_scam_text: str = Field(..., min_length=4, max_length=3000)
    decoy_persona: str = Field(default="Busy Dubai Resident", max_length=60)
    scam_type: str = Field(default="none", max_length=80)
    impersonated_brand: str = Field(default="none", max_length=80)
    scammer_reply: str = Field(default="", max_length=2000)
    simulate_scammer_probe: bool = True


class HoneypotEngageResponse(BaseModel):
    session_ref: str
    decoy_persona: str
    decoy_reply_en: str
    decoy_reply_ar: str
    simulated_scammer_followup: str | None = None
    is_simulated_followup: bool = False
    safety_guarantees: list[str] = Field(default_factory=list)
    extracted_intel: dict[str, Any] = Field(default_factory=dict)
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


class PreTransactionCheckRequest(BaseModel):
    payment_target: str = Field(..., min_length=3, max_length=1000)
    amount_aed: float = Field(default=1500.0, ge=0.0, le=10_000_000.0)
    payment_rail: str = Field(default="Bank Transfer / IBAN", max_length=80)
    merchant_label: str = Field(default="", max_length=120)
    conversation_context: str = Field(default="", max_length=3000)


class PreTransactionCheckResponse(BaseModel):
    gate_color: Literal["GREEN", "AMBER", "RED"]
    decision_label: str
    risk_score: int = Field(ge=0, le=100)
    amount_aed: float
    amount_usd: float
    cool_off_seconds: int = 0
    manipulation_index: int = 0
    verified_merchant: str | None = None
    reasons: list[str] = Field(default_factory=list)
    extracted_entities: ExtractedEntities
    domain_inspections: list[dict[str, Any]] = Field(default_factory=list)
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


class MultimodalAnalyzeResponse(BaseModel):
    modality: str
    verdict: VerdictType
    risk_score: int = Field(ge=0, le=100)
    visual_tamper_score: int = Field(ge=0, le=100)
    transcript_risk_score: int = Field(ge=0, le=100)
    impersonated_brand: str
    scam_type: str
    ela_spike_ratio: float
    editor_markers: list[str] = Field(default_factory=list)
    extracted_ocr_text: str | None = None
    forensic_findings: list[str] = Field(default_factory=list)
    extracted_entities: ExtractedEntities
    social_profile: SocialEngineeringProfile
    acoustic_report: AcousticDeepfakeReport | None = None
    threat_dna: ThreatDNACard | None = None
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


# --- Next-Gen Autonomous Modules: Video Deepfake, Family Safe-Word, Emergency Recovery, Corporate Verifier ---

class VideoDeepfakeAnalyzeResponse(BaseModel):
    verdict: VerdictType
    deepfake_probability: int = Field(ge=0, le=100)
    digital_arrest_detected: bool = False
    blink_cadence_bpm: float
    lip_sync_drift_ms: int
    rppg_pulse_coherence: float
    frames_sampled: int
    indicators: list[str] = Field(default_factory=list)
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


class FamilySafeWordChallengeResponse(BaseModel):
    safe_word: str
    six_digit_pin: str
    expires_in_seconds: int
    expires_at_epoch: int = 0
    hmac_signature: str = ""
    challenge_prompt: str
    zero_knowledge_token: str


class FamilySafeWordVerifyRequest(BaseModel):
    spoken_response: str = Field(..., min_length=1, max_length=120)
    caller_claim: str = Field(default="Urgent money request from family member", max_length=200)
    challenge_hmac: str = Field(default="", max_length=128)


class FamilySafeWordVerifyResponse(BaseModel):
    verified: bool
    status_label: Literal["VERIFIED_FAMILY_MEMBER", "VOICE_CLONE_IMPOSTOR_ALERT"]
    message: str
    auto_alert_dispatched: bool = False
    alert_id: int | None = None
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


class EmergencyRecoveryRequest(BaseModel):
    incident_type: str = Field(default="paid_or_otp_shared", max_length=80)
    amount_aed: float = Field(default=2500.0, ge=0.0, le=10_000_000.0)
    impersonated_brand: str = Field(default="Emirates NBD", max_length=100)
    scam_type: str = Field(default="bank_impersonation", max_length=80)
    domains: list[str] = Field(default_factory=list)
    ibans: list[str] = Field(default_factory=list)
    crypto_wallets: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    threat_dna_id: str = Field(default="", max_length=40)


class EmergencyRecoveryResponse(BaseModel):
    recall_ref: str
    threat_dna_id: str
    golden_window_seconds: int
    jurisdiction_packet: dict[str, Any] = Field(default_factory=dict)
    bank_recall_dossier: str
    hop_trail: list[dict[str, str]] = Field(default_factory=list)
    lockdown_checklist: list[dict[str, Any]] = Field(default_factory=list)
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


class CorporateVerifyRequest(BaseModel):
    company_name: str = Field(..., min_length=2, max_length=140)
    sender_email: str = Field(default="", max_length=200)
    company_domain: str = Field(default="", max_length=200)
    offer_or_invoice_text: str = Field(default="", max_length=3500)
    claimed_founded_year: int | None = Field(default=None, ge=1800, le=2027)


class CorporateVerifyResponse(BaseModel):
    company_name: str
    domain_checked: str
    corporate_trust_score: int = Field(ge=0, le=100)
    verdict_label: Literal["VERIFIED_CORPORATE", "UNVERIFIED_CAUTION", "FRAUDULENT_IMPERSONATION"]
    dns_auth: dict[str, str]
    domain_age_profile: str
    bilingual_summary: dict[str, str] | None = None
    findings: list[str] = Field(default_factory=list)
    threat_dna: ThreatDNACard | None = None
    execution_trace: list[AgentTraceStep] = Field(default_factory=list)


# --- Final Business, Legal & Resilience Modules ---

class BrandRadarRequest(BaseModel):
    official_domain: str = Field(..., min_length=3, max_length=180)
    phone_handle: str = Field(default="", max_length=100)
    brand_name: str = Field(default="", max_length=120)


class BrandRadarPermutation(BaseModel):
    domain: str
    vector: str
    risk_score: int = Field(ge=0, le=100)
    status: str


class BrandRadarResponse(BaseModel):
    brand_name: str
    official_domain: str
    phone_handle: str = ""
    exposure_score: int = Field(ge=0, le=100)
    exposure_tier: Literal["LOW", "ELEVATED", "HIGH", "CRITICAL"]
    permutations: list[BrandRadarPermutation] = Field(default_factory=list)
    takedown_notice: str


class SealDossierRequest(BaseModel):
    analyzed_content: str = Field(..., min_length=1, max_length=6000)
    verdict: VerdictType = "scam"
    risk_score: int = Field(default=80, ge=0, le=100)
    scam_type: str = Field(default="unknown", max_length=100)
    impersonated_brand: str = Field(default="none", max_length=120)
    speech_act: str = Field(default="URGENT_ACTION_REQUEST", max_length=80)
    threat_dna_id: str = Field(default="", max_length=60)
    sandbox_summary: str = Field(default="", max_length=300)
    trace_summary: list[str] = Field(default_factory=list)
    extracted_entities: dict[str, Any] = Field(default_factory=dict)


class SealDossierResponse(BaseModel):
    packet_id: str
    sealed_utc: str
    sha256_hash: str
    hash_algorithm: str = "SHA-256"
    dossier_text: str
    canonical_fields_count: int


class ResilienceCategoryScore(BaseModel):
    category: str
    label: str
    score: int = Field(ge=0, le=100)
    exposure_events: int = 0
    tip: str


class ResilienceProfileResponse(BaseModel):
    overall_score: int = Field(ge=0, le=100)
    resilience_tier: str
    total_scans_analyzed: int = 0
    threats_intercepted: int = 0
    safe_verified_count: int = 0
    categories: list[ResilienceCategoryScore] = Field(default_factory=list)
    top_tips: list[str] = Field(default_factory=list)


