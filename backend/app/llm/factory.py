"""Factory selecting Gemini or Anthropic adapter from LLM_PROVIDER."""

from app.config import get_settings
from app.llm.anthropic_adapter import AnthropicAdapter
from app.llm.base import LLMProvider
from app.llm.gemini_adapter import GeminiAdapter


def get_llm_provider(provider_override: str | None = None) -> LLMProvider:
    """Return the configured LLMProvider instance based on LLM_PROVIDER env var."""
    settings = get_settings()
    choice = (provider_override or settings.llm_provider or "gemini").strip().lower()
    if choice == "anthropic":
        return AnthropicAdapter()
    if choice == "gemini":
        return GeminiAdapter()
    raise ValueError(f"Unsupported LLM_PROVIDER '{choice}'. Expected 'gemini' or 'anthropic'.")
