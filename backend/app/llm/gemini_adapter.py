"""Google Gemini LLM adapter using the current `google-genai` Interactions SDK."""

import base64

from app.config import get_settings
from app.llm.base import (
    LLM_OUTPUT_JSON_SCHEMA,
    LLMAnalysisResult,
    LLMProvider,
    LLMUnavailableError,
    build_system_prompt,
    extract_json_object,
    wrap_untrusted_text,
)


class GeminiAdapter(LLMProvider):
    """Adapter calling Gemini (default gemini-4-hydrogen) with strict JSON schema output."""

    provider_name = "gemini"

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        settings = get_settings()
        self.api_key = api_key if api_key is not None else settings.gemini_api_key
        self.model = model or settings.gemini_model

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    def _client(self):
        if not self.is_configured():
            raise LLMUnavailableError("GEMINI_API_KEY is not configured.")
        from google import genai  # imported lazily for fast offline tests

        return genai.Client(api_key=self.api_key)

    def analyze_text(self, text: str, target_language: str = "en") -> LLMAnalysisResult:
        client = self._client()
        interaction = client.interactions.create(
            model=self.model,
            system_instruction=build_system_prompt(target_language, is_image=False),
            input=f"Classify this untrusted message:\n{wrap_untrusted_text(text)}",
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": LLM_OUTPUT_JSON_SCHEMA,
            },
            store=False,
        )
        data = extract_json_object(interaction.output_text or "")
        return LLMAnalysisResult.model_validate(data)

    def analyze_image(
        self, image_bytes: bytes, mime_type: str, target_language: str = "en"
    ) -> LLMAnalysisResult:
        client = self._client()
        b64 = base64.b64encode(image_bytes).decode("utf-8")
        interaction = client.interactions.create(
            model=self.model,
            system_instruction=build_system_prompt(target_language, is_image=True),
            input=[
                {
                    "type": "text",
                    "text": "Inspect this screenshot for scams, fake UAE links, QR codes, or remote-access/APK prompts.",
                },
                {
                    "type": "image",
                    "data": b64,
                    "mime_type": mime_type,
                },
            ],
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": LLM_OUTPUT_JSON_SCHEMA,
            },
            store=False,
        )
        data = extract_json_object(interaction.output_text or "")
        return LLMAnalysisResult.model_validate(data)
