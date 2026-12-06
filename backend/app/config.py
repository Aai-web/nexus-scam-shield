"""Application configuration loaded exclusively from environment variables."""

from functools import lru_cache
import logging
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("nexus.config")

DEFAULT_DEV_JWT_SECRET = "dev-only-change-me-in-production-32bytes-min"
DEFAULT_DEV_TELEMETRY_SALT = "dev-salt-change-in-production"
DEFAULT_DEV_ADMIN_KEY = "dev-admin-key-change-in-production"
DEFAULT_DEV_CLONE_KEY = "dev-clone-internal-key-change-in-prod"
DEFAULT_DEV_INTERNAL_SERVICE_TOKEN = "dev-internal-service-token-change-in-prod"


class Settings(BaseSettings):
    """Typed backend settings. Secrets never live in frontend code."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Nexus Scam Shield"
    environment: str = "development"
    database_url: str = "sqlite:///./nexus.db"

    jwt_secret: str = DEFAULT_DEV_JWT_SECRET
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60  # Short-lived 1-hour JWT access token
    telemetry_salt: str = DEFAULT_DEV_TELEMETRY_SALT

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173"
    rate_limit_per_minute: int = 60
    auth_rate_limit_per_minute: int = 10
    scan_rate_limit_per_minute: int = 30
    max_family_members_per_user: int = 20
    max_push_subs_per_user: int = 10
    allow_demo_login: bool = False

    # LLM provider abstraction: "gemini" or "anthropic"
    llm_provider: str = "gemini"
    # "auto" = use live API when key exists else deterministic fallback
    # "live" = require live API key
    # "offline" = deterministic local mode (ideal for unit tests & eval)
    llm_mode: str = "auto"

    gemini_api_key: str = ""
    gemini_model: str = "gemini-4-hydrogen"

    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-5"

    google_safe_browsing_api_key: str = ""
    enable_url_unshortening: bool = True

    # AI-Generated & Deepfake Image Detector (Local ONNX ViT + optional HF / Gemini Vision)
    huggingface_api_key: str = ""
    hf_deepfake_model: str = "umm-maybe/AI-image-detector"
    hf_inference_base_url: str = "https://router.huggingface.co/hf-inference/models"
    local_neural_detector_url: str = "http://127.0.0.1:8002/classify"

    # Admin-only Backend Access (never stored in frontend)
    admin_id: str = "admin@nexusscamshield.local"
    admin_api_key: str = DEFAULT_DEV_ADMIN_KEY
    clone_internal_key: str = DEFAULT_DEV_CLONE_KEY
    internal_service_token: str = DEFAULT_DEV_INTERNAL_SERVICE_TOKEN

    # Phase 2 Clone / Honeypot Sandbox Backend
    clone_backend_url: str = "http://127.0.0.1:8001"
    enable_clone_diversion: bool = True

    vapid_public_key: str = ""
    vapid_private_key: str = ""
    vapid_email: str = "mailto:security@nexusscamshield.example"

    # Transactional Email Delivery: Brevo HTTPS API (primary on Render) + Gmail SMTP (fallback)
    brevo_api_key: str = ""
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 465
    smtp_username: str = ""
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_from_name: str = "Nexus Scam Shield Security"

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip() and origin.strip() != "*"]
        return origins or ["http://127.0.0.1:5173", "http://localhost:5173"]

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"


def validate_server_secrets(settings: Settings) -> None:
    """Validate secrets exclusively on the server; fail fast if production uses weak/default keys."""
    if settings.is_production:
        if settings.jwt_secret == DEFAULT_DEV_JWT_SECRET or len(settings.jwt_secret.strip()) < 32:
            raise RuntimeError(
                "Security error: JWT_SECRET must be set to a unique >=32 character secret in production."
            )
        if settings.telemetry_salt == DEFAULT_DEV_TELEMETRY_SALT or len(settings.telemetry_salt.strip()) < 16:
            raise RuntimeError(
                "Security error: TELEMETRY_SALT must be changed from the default value in production."
            )
        if settings.admin_api_key == DEFAULT_DEV_ADMIN_KEY or len(settings.admin_api_key.strip()) < 24:
            raise RuntimeError(
                "Security error: ADMIN_API_KEY must be set to a strong >=24 char secret in production."
            )
        if settings.clone_internal_key == DEFAULT_DEV_CLONE_KEY or len(settings.clone_internal_key.strip()) < 24:
            raise RuntimeError(
                "Security error: CLONE_INTERNAL_KEY must be set to a strong >=24 char secret in production."
            )
        if not settings.admin_id.strip():
            raise RuntimeError("Security error: ADMIN_ID must be configured in production.")
    else:
        if settings.jwt_secret == DEFAULT_DEV_JWT_SECRET:
            logger.warning("Using development default JWT_SECRET; set a strong secret before production.")

    if settings.llm_mode.strip().lower() == "live":
        provider = settings.llm_provider.strip().lower()
        if provider == "gemini" and not settings.gemini_api_key.strip():
            raise RuntimeError("LLM_MODE=live with LLM_PROVIDER=gemini requires GEMINI_API_KEY on server.")
        if provider == "anthropic" and not settings.anthropic_api_key.strip():
            raise RuntimeError("LLM_MODE=live with LLM_PROVIDER=anthropic requires ANTHROPIC_API_KEY on server.")


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
