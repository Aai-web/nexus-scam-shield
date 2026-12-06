import type {
  AuthResponse,
  B2BInspectResponse,
  BrandRadarResponse,
  CloneShieldStatus,
  CorporateVerifyResponse,
  DeepfakeScanResult,
  DeviceAssessResponse,
  DeviceGuardScanResponse,
  EmergencyRecoveryResponse,
  FamilyAlert,
  FamilyMember,
  FamilySafeWordChallengeResponse,
  FamilySafeWordVerifyResponse,
  HistoryItem,
  HoneypotEngageResponse,
  ImpactMetricsResponse,
  MultimodalAnalyzeResponse,
  PreTransactionCheckResponse,
  SecurityPostureResponse,
  SurfaceTrackResponse,
  UnifiedScanResult,
  UserProfile,
  Verdict,
  VideoDeepfakeAnalyzeResponse,
  WeeklyTrendsResponse,
} from "./types";
import {
  buildClientBrandRadarFallback,
  buildClientDeviceScanFallback,
  buildClientImageFallback,
  buildClientPostureFallback,
  buildClientScanFallback,
} from "./fallback";

const API_BASE = (
  import.meta.env.VITE_API_URL ||
  import.meta.env.VITE_API_BASE_URL ||
  ""
).replace(/\/$/, "");

const CLOUD_COLDSTART_TIMEOUT_MS = 6000;

function apiUrl(path: string): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE}${normalizedPath}`;
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  let res: Response;
  try {
    res = await fetch(apiUrl(path), { ...options, headers });
  } catch (err) {
    if (err instanceof TypeError || /failed to fetch|network/i.test(String(err))) {
      throw new Error(
        `Unable to reach Nexus backend API (${API_BASE || "Vite /api proxy -> http://127.0.0.1:8000"}). Ensure the backend server is running.`
      );
    }
    throw err;
  }
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (typeof err?.detail === "string" && err.detail.trim()) {
        msg = err.detail;
      } else if (Array.isArray(err?.detail) && err.detail.length > 0) {
        const parts = err.detail
          .map((item: { msg?: unknown }) =>
            typeof item?.msg === "string" ? item.msg.replace(/^Value error,\s*/i, "") : ""
          )
          .filter(Boolean);
        if (parts.length > 0) {
          msg = parts.join(" ");
        }
      }
    } catch {
      // ignore parse error
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

async function requestWithColdStartFallback<T>(
  path: string,
  options: RequestInit,
  token: string | null | undefined,
  fallbackFn: () => T,
  timeoutMs: number = CLOUD_COLDSTART_TIMEOUT_MS
): Promise<T> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = new Headers(options.headers || {});
    if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    const res = await fetch(apiUrl(path), {
      ...options,
      headers,
      signal: options.signal ?? controller.signal,
    });
    if (!res.ok) {
      // Fall back gracefully only when cloud gateway is waking/unavailable (502/503/504)
      if (res.status === 502 || res.status === 503 || res.status === 504) {
        return fallbackFn();
      }
      let msg = `Request failed (${res.status})`;
      try {
        const err = await res.json();
        if (err && typeof err.detail === "string") {
          msg = err.detail;
        } else if (err && err.detail) {
          msg = JSON.stringify(err.detail);
        }
      } catch {
        // ignore parse error
      }
      throw new Error(msg);
    }
    return (await res.json()) as T;
  } catch (err) {
    const isAbortOrNetwork =
      (err instanceof DOMException && err.name === "AbortError") ||
      (err instanceof Error &&
        (err.name === "AbortError" || err.name === "TypeError" || /network|fetch|timeout|abort/i.test(err.message)));
    if (isAbortOrNetwork) {
      return fallbackFn();
    }
    throw err;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export const api = {
  login: (identifier: string, password: string) =>
    request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ identifier, password }),
    }),
  demoLogin: () =>
    request<AuthResponse>("/api/auth/demo-login", {
      method: "POST",
    }),
  forgotPassword: (identifier: string) =>
    request<{
      message: string;
      expires_in_minutes: number;
      demo_code?: string | null;
      dev_reset_code?: string | null;
      smtp_configured?: boolean;
    }>(
      "/api/auth/forgot-password",
      {
        method: "POST",
        body: JSON.stringify({ identifier }),
      }
    ),
  resetPassword: (identifier: string, reset_code: string, new_password: string) =>
    request<AuthResponse>("/api/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ identifier, reset_code, new_password }),
    }),
  register: (payload: {
    identifier: string;
    password: string;
    display_name: string;
    preferred_language: string;
    consent_accepted: boolean;
    store_raw_opt_in: boolean;
  }) =>
    request<AuthResponse>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getMe: (token: string) => request<UserProfile>("/api/auth/me", {}, token),
  updateConsent: (
    token: string,
    payload: { consent_accepted: boolean; store_raw_opt_in: boolean; preferred_language: string }
  ) =>
    request<UserProfile>(
      "/api/me/consent",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  scanText: (text: string, language: string, token?: string | null) =>
    requestWithColdStartFallback<UnifiedScanResult>(
      "/api/scan/text",
      { method: "POST", body: JSON.stringify({ text, language, source: "other" }) },
      token,
      () => buildClientScanFallback(text, language, "text")
    ),
  scanLink: (url: string, language: string, token?: string | null) =>
    requestWithColdStartFallback<UnifiedScanResult>(
      "/api/scan/link",
      { method: "POST", body: JSON.stringify({ url, language }) },
      token,
      () => buildClientScanFallback(url, language, "link", url)
    ),
  scanImage: (file: File, language: string, captionText: string, token?: string | null) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("language", language);
    fd.append("caption_text", captionText);
    return requestWithColdStartFallback<UnifiedScanResult>(
      "/api/scan/image",
      { method: "POST", body: fd },
      token,
      () => buildClientImageFallback(file, captionText, language)
    );
  },
  scanDeepfake: (file: File, token: string, mode: "advanced" | "standard" = "advanced") => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("mode", mode);
    return request<DeepfakeScanResult>("/api/scan/deepfake", { method: "POST", body: fd }, token);
  },
  assessDevice: (
    payload: {
      language: string;
      message_text?: string;
      clicked_link?: boolean;
      installed_app?: boolean;
      shared_otp_or_pin?: boolean;
      remote_access_requested?: boolean;
      phone_slow_or_hot?: boolean;
      unknown_logins_or_transactions?: boolean;
      browser_secure_context?: boolean;
      service_worker_active?: boolean;
      notifications_denied?: boolean;
      network_online?: boolean;
      surface_risk_score?: number;
      persist_history?: boolean;
    },
    token?: string | null
  ) =>
    request<DeviceAssessResponse>(
      "/api/device/assess",
      {
        method: "POST",
        body: JSON.stringify({
          clicked_link: false,
          installed_app: false,
          shared_otp_or_pin: false,
          remote_access_requested: false,
          phone_slow_or_hot: false,
          unknown_logins_or_transactions: false,
          ...payload,
        }),
      },
      token
    ),
  scanDeviceGuard: (
    payload: {
      apk_file?: File | null;
      app_name?: string;
      selected_permissions?: string;
      language?: string;
    },
    token?: string | null
  ) => {
    const fd = new FormData();
    if (payload.apk_file) {
      fd.append("apk_file", payload.apk_file);
    }
    fd.append("app_name", payload.app_name || "");
    fd.append("selected_permissions", payload.selected_permissions || "");
    fd.append("language", payload.language || "en");
    return requestWithColdStartFallback<DeviceGuardScanResponse>(
      "/api/device-guard/scan",
      { method: "POST", body: fd },
      token,
      () => buildClientDeviceScanFallback(payload)
    );
  },
  listFamily: (token: string) => request<FamilyMember[]>("/api/family/members", {}, token),
  inviteFamily: (
    token: string,
    payload: { member_name: string; contact_value: string; relationship_label: string }
  ) =>
    request<FamilyMember>(
      "/api/family/invite",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  listAlerts: (token: string) => request<FamilyAlert[]>("/api/family/alerts", {}, token),
  sendFamilyAlert: (
    token: string,
    payload: { scam_type: string; verdict: Verdict; risk_score: number; language: string; note?: string }
  ) =>
    request<FamilyAlert>(
      "/api/family/alert",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  subscribePush: (token: string, endpoint: string) =>
    request<{ subscribed: boolean }>(
      "/api/push/subscribe",
      { method: "POST", body: JSON.stringify({ endpoint, keys: {} }) },
      token
    ),
  getTrends: () => request<WeeklyTrendsResponse>("/api/trends/weekly"),
  getImpactMetrics: () => request<ImpactMetricsResponse>("/api/impact/metrics"),
  b2bInspect: (
    token: string,
    payload: {
      channel: "sms_gateway" | "bank_transfer" | "wallet_payout" | "whatsapp_business" | "checkout_link";
      transaction_amount_aed: number;
      counterparty_domain: string;
      message_payload: string;
      customer_tier: "retail" | "hnwi_priority" | "elderly_protected" | "corporate_treasury";
      language: string;
    }
  ) =>
    request<B2BInspectResponse>(
      "/api/b2b/inspect",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  getHistory: (token: string) => request<HistoryItem[]>("/api/history", {}, token),
  deleteMyData: (token: string) =>
    request<{ deleted_scans: number }>("/api/me/data", { method: "DELETE" }, token),
  trackSurface: (
    token: string,
    payload: { surface_kind: "website" | "folder"; target: string; notes?: string }
  ) =>
    request<SurfaceTrackResponse>(
      "/api/shield/track",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  getCloneStatus: (token: string) =>
    request<CloneShieldStatus>("/api/shield/clone-status", {}, token),
  getSecurityPosture: () =>
    requestWithColdStartFallback<SecurityPostureResponse>(
      "/api/security/posture",
      {},
      null,
      () => buildClientPostureFallback()
    ),
  honeypotEngage: (
    token: string,
    payload: {
      initial_scam_text: string;
      decoy_persona: string;
      scam_type?: string;
      impersonated_brand?: string;
      scammer_reply?: string;
      simulate_scammer_probe?: boolean;
    }
  ) =>
    request<HoneypotEngageResponse>(
      "/api/agents/honeypot-engage",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  preTransactionCheck: (
    token: string,
    payload: {
      payment_target: string;
      amount_aed: number;
      payment_rail: string;
      merchant_label?: string;
      conversation_context?: string;
    }
  ) =>
    request<PreTransactionCheckResponse>(
      "/api/agents/pre-transaction-check",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  multimodalAnalyze: (
    token: string,
    payload: { transcript_text: string; sender_header?: string; file?: File | null; audio_file?: File | null }
  ) => {
    const fd = new FormData();
    fd.append("transcript_text", payload.transcript_text);
    fd.append("sender_header", payload.sender_header || "");
    if (payload.file) {
      fd.append("file", payload.file);
    }
    if (payload.audio_file) {
      fd.append("audio_file", payload.audio_file);
    }
    return request<MultimodalAnalyzeResponse>(
      "/api/agents/multimodal-analyze",
      { method: "POST", body: fd },
      token
    );
  },
  analyzeVideoDeepfake: (
    token: string,
    payload: { call_transcript: string; scenario_mode?: string; video_file?: File | null }
  ) => {
    const fd = new FormData();
    fd.append("call_transcript", payload.call_transcript);
    fd.append("scenario_mode", payload.scenario_mode || "upload");
    if (payload.video_file) {
      fd.append("video_file", payload.video_file);
    }
    return request<VideoDeepfakeAnalyzeResponse>(
      "/api/agents/video-deepfake-analyze",
      { method: "POST", body: fd },
      token
    );
  },
  getFamilySafeWordChallenge: (token: string) =>
    request<FamilySafeWordChallengeResponse>("/api/family/safeword/challenge", { method: "POST" }, token),
  verifyFamilySafeWord: (token: string, spoken_response: string, caller_claim: string, challenge_hmac = "") =>
    request<FamilySafeWordVerifyResponse>(
      "/api/family/safeword/verify",
      { method: "POST", body: JSON.stringify({ spoken_response, caller_claim, challenge_hmac }) },
      token
    ),
  triggerEmergencyRecovery: (
    token: string,
    payload: {
      incident_type?: string;
      amount_aed?: number;
      impersonated_brand?: string;
      scam_type?: string;
      domains?: string[];
      ibans?: string[];
      crypto_wallets?: string[];
      phone_numbers?: string[];
      threat_dna_id?: string;
    }
  ) =>
    request<EmergencyRecoveryResponse>(
      "/api/agents/emergency-recovery",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  verifyCorporateOffer: (
    token: string,
    payload: {
      company_name: string;
      sender_email?: string;
      company_domain?: string;
      offer_or_invoice_text?: string;
      claimed_founded_year?: number | null;
    }
  ) =>
    request<CorporateVerifyResponse>(
      "/api/agents/corporate-verify",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  runBrandRadar: (
    token: string | null,
    payload: { official_domain: string; phone_handle?: string; brand_name?: string }
  ) =>
    requestWithColdStartFallback<BrandRadarResponse>(
      "/api/agents/brand-radar",
      { method: "POST", body: JSON.stringify(payload) },
      token,
      () => buildClientBrandRadarFallback(payload)
    ),
  sealForensicDossier: (
    token: string | null,
    payload: {
      analyzed_content: string;
      verdict: string;
      risk_score: number;
      scam_type: string;
      impersonated_brand: string;
      speech_act: string;
      threat_dna_id?: string;
      sandbox_summary?: string;
      trace_summary?: string[];
      extracted_entities?: Record<string, unknown>;
    }
  ) =>
    request<import("./types").SealDossierResponse>(
      "/api/agents/seal-dossier",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),
  getResilienceProfile: (token: string | null) =>
    request<import("./types").ResilienceProfileResponse>(
      "/api/agents/resilience-profile",
      { method: "GET" },
      token
    ),
};
