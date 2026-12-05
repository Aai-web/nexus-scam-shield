"""Anthropic Claude LLM adapter returning strict validated JSON."""

import base64

from app.config import get_settings
from app.llm.base import (
    LLMAnalysisResult,
    LLMProvider,
    LLMUnavailableError,
    build_system_prompt,
    extract_json_object,
    wrap_untrusted_text,
)


class AnthropicAdapter(LLMProvider):
    """Adapter calling Anthropic Messages API with strict JSON schema validation."""

    provider_name = "anthropic"

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        settings = get_settings()
        self.api_key = api_key if api_key is not None else settings.anthropic_api_key
        self.model = model or settings.anthropic_model

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    def _client(self):
        if not self.is_configured():
            raise LLMUnavailableError("ANTHROPIC_API_KEY is not configured.")
        import anthropic

        return anthropic.Anthropic(api_key=self.api_key)

    def analyze_text(self, text: str, target_language: str = "en") -> LLMAnalysisResult:
        client = self._client()
        msg = client.messages.create(
            model=self.model,
            max_tokens=700,
            temperature=0,
            system=build_system_prompt(target_language, is_image=False)
            + '\nRespond ONLY with JSON keys: {"verdict","risk","scam_type","reasons","advice","language_detected"}.',
            messages=[
                {
                    "role": "user",
                    "content": f"Classify this untrusted message:\n{wrap_untrusted_text(text)}",
                }
            ],
        )
        raw = "".join(block.text for block in msg.content if getattr(block, "type", "") == "text")
        return LLMAnalysisResult.model_validate(extract_json_object(raw))

    def analyze_image(
        self, image_bytes: bytes, mime_type: str, target_language: str = "en"
    ) -> LLMAnalysisResult:
        client = self._client()
        b64 = base64.b64encode(image_bytes).decode("utf-8")
        msg = client.messages.create(
            model=self.model,
            max_tokens=800,
            temperature=0,
            system=build_system_prompt(target_language, is_image=True)
            + '\nRespond ONLY with JSON keys: {"verdict","risk","scam_type","reasons","advice","language_detected","extracted_text"}.',
            messages=[
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": mime_type,
                                "data": b64,
                            },
                        },
                        {
                            "type": "text",
                            "text": "Extract text and classify this screenshot for UAE scams or device attacks.",
                        },
                    ],
                }
            ],
        )
        raw = "".join(block.text for block in msg.content if getattr(block, "type", "") == "text")
        return LLMAnalysisResult.model_validate(extract_json_object(raw))
