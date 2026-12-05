# Honest Technical & Platform Limitations

Being transparent about what a web app **can** and **cannot** do builds user trust and prevents false security.

## 1. Web Browser / PWA Limitations (Phase 1)
- **Cannot scan installed apps or `.apk` files**: Web browsers are sandboxed and cannot list installed packages, inspect `Unknown Sources`, or check Accessibility permissions. DeviceGuard therefore inspects pasted messages for APK/remote-access lures and guides users through an honest 6-question recovery assessment.
- **Cannot intercept incoming SMS or WhatsApp notifications**: Browsers have no access to SMS inboxes or third-party app notifications. Users must paste, speak, or upload a screenshot.
- **Voice input (`Web Speech API`)**: Supported in Chromium-based browsers (Chrome, Edge, Android Chrome), while Firefox and some iOS WebViews do not expose `SpeechRecognition`; the UI falls back cleanly to typing/pasting.

## 2. Offline vs Live LLM Vision
- When `GEMINI_API_KEY` or `ANTHROPIC_API_KEY` is not set (`LLM_MODE=auto`), text scanning still runs the full deterministic multilingual rule engine + LinkGuard + DeviceGuard.
- However, **screenshot OCR/vision (`POST /api/scan/image`)** requires a live multimodal LLM key (or optional user caption text) to read text embedded inside an image.

## 3. Android Constraints (Phase 2 Plan)
- Reading SMS (`RECEIVE_SMS`) and notifications (`NotificationListenerService`) requires explicit user permissions and strict Google Play Store policy declarations explaining why Nexus Scam Shield is a personal anti-scam protection tool.
- Local link filtering uses Android `VpnService` (local DNS sinkhole only, no remote VPN traffic logging).

## 4. iOS Restrictions (Phase 3 Plan)
- Apple does **not** allow apps to read WhatsApp notifications or scan other installed apps.
- iOS supports only:
  1. `ILMessageFilterExtension` (filters unknown SMS senders into Junk via an offline/privacy-preserving extension).
  2. Share Extension (user taps Share -> Nexus Scam Shield on a link or screenshot).
  3. `CXCallDirectoryExtension` (labels known scam numbers on incoming calls).
