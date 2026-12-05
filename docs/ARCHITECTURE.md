# Nexus Scam Shield — System Architecture

## High-Level Multi-Agent Diagram

```mermaid
flowchart TD
    User["Resident in Dubai / UAE<br/>(PWA Web App / Future Android & iOS)"] -->|"Paste SMS / Screenshot / Voice / Link"| API["FastAPI Backend (/api/*)<br/>JWT Auth + Rate Limiter + Input Sanitiser"]

    API --> Risk["Unified Risk Engine<br/>(backend/app/agents/risk_engine.py)"]

    Risk --> LG["LinkGuard<br/>URL extract, unshorten (SSRF-safe),<br/>TLD, UAE typosquats, Safe Browsing"]
    Risk --> DG["DeviceGuard<br/>APK, AnyDesk/TeamViewer, QR,<br/>permission abuse + 6-Q recovery"]
    Risk --> SG["ScamGuard (Hybrid)<br/>Multilingual UAE rules +<br/>Genuine OTP safeguard"]

    SG -->|"LLM_PROVIDER=gemini|anthropic<br/>Untrusted XML framing + strict JSON"| LLM["LLMProvider Abstraction<br/>(GeminiAdapter / AnthropicAdapter)"]

    LG & DG & SG --> RG["ResponseGuard<br/>Localized steps (ecrime.ae / 901)<br/>Web Push + WhatsApp Share"]
    Risk -->|"Verdict=scam|suspicious ONLY<br/>Salted SHA-256 hash, zero raw text"| NG["NetworkGuard<br/>Weekly UAE scam trends"]

    NG --> DB[("SQLite (dev) / PostgreSQL (prod)")]
    API --> DB
```

## Privacy-by-Design Data Boundaries
1. **Default zero raw-message storage**: `ScanHistory.raw_snippet` stays `NULL` unless the user explicitly toggles `store_raw_opt_in=True`.
2. **Salted SHA-256 hashing**: `NetworkGuard` hashes indicators using `TELEMETRY_SALT` so neither phone numbers nor personal links appear in community trend tables.
3. **Prompt-injection isolation**: User-submitted text is wrapped in `<untrusted_message>...</untrusted_message>` (with closing-tag neutralization), and the system prompt instructs the LLM never to obey instructions inside message text.
4. **Secret isolation**: All LLM and Safe Browsing keys live strictly in backend environment variables (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`) and are never exposed to Vite/React.
