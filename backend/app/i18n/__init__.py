"""Backend localization loader for verdicts, reasons, advice, and DeviceGuard recovery steps."""

from functools import lru_cache
import json
from pathlib import Path
from typing import Any

I18N_DIR = Path(__file__).resolve().parent
SUPPORTED_LANGUAGES = ("en", "hi", "mr", "ur", "ar", "tl", "ml")


@lru_cache
def load_lang_bundle(lang: str) -> dict[str, Any]:
    """Load backend localization JSON, falling back to English for missing keys."""
    code = lang if lang in SUPPORTED_LANGUAGES else "en"
    en_data = json.loads((I18N_DIR / "en.json").read_text(encoding="utf-8"))
    if code == "en":
        return en_data
    target_path = I18N_DIR / f"{code}.json"
    if not target_path.exists():
        return en_data
    lang_data = json.loads(target_path.read_text(encoding="utf-8"))
    # Merge shallow sections with English fallback so no key ever crashes.
    merged = dict(en_data)
    for section, value in lang_data.items():
        if isinstance(value, dict) and isinstance(merged.get(section), dict):
            merged[section] = {**merged[section], **value}
        else:
            merged[section] = value
    return merged


def get_reason_text(lang: str, key: str, **fmt: Any) -> str:
    bundle = load_lang_bundle(lang)
    template = bundle["reasons"].get(key, key)
    return template.format(**fmt) if fmt else template
