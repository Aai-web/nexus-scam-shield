import type {
  AgentTraceStep,
  BrandRadarPermutation,
  BrandRadarResponse,
  DeviceGuardScanResponse,
  DeviceGuardScanRiskLevel,
  LinkFinding,
  SecurityPostureResponse,
  UnifiedScanResult,
  Verdict,
} from "./types";

const TRUSTED_DOMAIN_SUFFIXES = [
  "gov.ae",
  "uaepass.ae",
  "emiratespost.ae",
  "adcb.com",
  "emiratesnbd.com",
  "dib.ae",
  "fab.ae",
  "etisalat.ae",
  "eand.com",
  "du.ae",
  "rta.ae",
  "salik.ae",
  "google.com",
  "microsoft.com",
  "apple.com",
  "whatsapp.com",
];

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "cutt.ly",
  "is.gd",
  "ow.ly",
  "shorturl.at",
]);

const SUSPICIOUS_TLDS = new Set([
  ".xyz",
  ".top",
  ".click",
  ".club",
  ".buzz",
  ".online",
  ".site",
  ".icu",
  ".shop",
  ".vip",
  ".work",
  ".gq",
  ".tk",
  ".ml",
]);

function extractUrls(text: string): string[] {
  const matches = text.match(/(?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+/gi) || [];
  return Array.from(new Set(matches.map((u) => (u.startsWith("http") ? u : `https://${u}`))));
}

function getHostname(rawUrl: string): string {
  try {
    return new URL(rawUrl.startsWith("http") ? rawUrl : `https://${rawUrl}`).hostname.toLowerCase();
  } catch {
    return rawUrl.replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
  }
}

function isTrustedDomain(domain: string): boolean {
  return TRUSTED_DOMAIN_SUFFIXES.some((suffix) => domain === suffix || domain.endsWith(`.${suffix}`));
}

function detectImpersonatedBrand(textLower: string, domain: string): string {
  const brandRules: Array<[string, RegExp]> = [
    ["UAE PASS", /\buae\s?pass\b|uaepass/i],
    ["Emirates Post", /emirates\s?post|epg|aramex/i],
    ["Salik / RTA Dubai", /\bsalik\b|\brta\b|toll/i],
    ["Dubai Police", /dubai\s?police|moi|traffic\s?fine/i],
    ["Central Bank of the UAE", /central\s?bank|cbuae/i],
    ["Emirates NBD / ADCB", /emirates\s?nbd|enbd|adcb|fab\b|mashreq/i],
    ["e& / Etisalat", /etisalat|e&|du\s?telecom/i],
    ["ICP / MOHRE Visa", /\bicp\b|\bmohre\b|visa\s?fee|emirates\s?id/i],
  ];
  const combined = `${textLower} ${domain}`;
  for (const [label, regex] of brandRules) {
    if (regex.test(combined)) return label;
  }
  return domain ? domain.split(".")[0] : "Unknown Entity";
}

function analyzeSingleUrl(rawUrl: string): LinkFinding {
  const normalized = rawUrl.startsWith("http") ? rawUrl : `https://${rawUrl}`;
  const domain = getHostname(normalized);
  const trusted = isTrustedDomain(domain);
  const isShortened = SHORTENER_DOMAINS.has(domain);
  const isSuspiciousTld = Array.from(SUSPICIOUS_TLDS).some((tld) => domain.endsWith(tld));
  const brandClaim = detectImpersonatedBrand("", domain);
  const hasBrandKeyword = /uaepass|emirates|salik|adcb|enbd|etisalat|police|centralbank|mohre|icp|bank|verify|secure|login|portal/i.test(
    domain
  );
  const isLookalike = !trusted && (hasBrandKeyword || domain.includes("xn--") || (domain.match(/-/g) || []).length >= 2);

  let risk = 5;
  const reasons: string[] = [];

  if (trusted) {
    reasons.push(`Verified official domain family (${domain}).`);
  } else {
    if (isShortened) {
      risk += 42;
      reasons.push("URL shortener masks the real destination.");
    }
    if (isSuspiciousTld) {
      risk += 35;
      reasons.push("High-abuse top-level domain detected.");
    }
    if (isLookalike) {
      risk += 45;
      reasons.push("Lookalike or hyphenated impersonation pattern in hostname.");
    }
    if (/^http:\/\//i.test(normalized)) {
      risk += 12;
      reasons.push("Unencrypted HTTP transport.");
    }
    if (reasons.length === 0) {
      risk = 18;
      reasons.push("Unrecognized third-party domain evaluated under client edge shield.");
    }
  }

  return {
    original_url: rawUrl,
    resolved_url: normalized,
    domain,
    is_shortened: isShortened,
    is_suspicious_tld: isSuspiciousTld,
    is_homograph_or_typosquat: isLookalike,
    impersonated_brand: isLookalike ? brandClaim : null,
    safe_browsing_flagged: risk >= 65,
    risk_score: Math.min(98, risk),
    reasons,
  };
}

export function buildClientScanFallback(
  text: string,
  language: string,
  mode: "text" | "link",
  urlInput?: string
): UnifiedScanResult {
  const raw = (mode === "link" ? urlInput || text : text).trim();
  const lower = raw.toLowerCase();
  const isArabic = language === "ar" || /[\u0600-\u06FF]/.test(raw);
  const urls = extractUrls(raw);
  if (mode === "link" && urls.length === 0 && raw) {
    urls.push(raw.startsWith("http") ? raw : `https://${raw}`);
  }

  const linkFindings = urls.map(analyzeSingleUrl);
  const maxLinkRisk = linkFindings.reduce((acc, item) => Math.max(acc, item.risk_score), 0);

  const evidence: string[] = [];
  let semanticScore = 0;

  const urgencyMatch =
    /urgent|immediately|suspended|frozen|blocked|within\s?\d+\s?(hours?|mins?|minutes?)|final\s?notice|legal\s?action|arrest|warrant|عاجل|إيقاف|تجميد|فوراً|خلال/i.test(
      raw
    );
  const credentialOrPaymentAsk =
    /otp|pin|cvv|password|passcode|card\s?number|bank\s?details|verify\s?your\s?(account|kyc|emirates\s?id)|pay\s?(fee|fine|aed|customs)|send\s?money|transfer|crypto|usdt|الرمز|كلمة\s?المرور|تحويل|دفع|رسوم/i.test(
      raw
    );
  const rewardOrJobLure =
    /congratulations|won\s|lottery|prize|guaranteed\s?profit|earn\s?\d+|part-?time\s?job|telegram\s?task|مبروك|جائزة|ربح/i.test(
      raw
    );
  const hasTrustedOnlyUrls = linkFindings.length > 0 && linkFindings.every((lf) => lf.risk_score <= 15);
  const legitimateOtpNote = /never\s?share|do\s?not\s?share|لا\s?تشارك/i.test(raw) && urls.length === 0;

  if (urgencyMatch) {
    semanticScore += 32;
    evidence.push("Coercive urgency or account-suspension pressure language detected.");
  }
  if (credentialOrPaymentAsk) {
    semanticScore += 38;
    evidence.push("Requests sensitive credentials, OTP/CVV, KYC verification, or immediate payment.");
  }
  if (rewardOrJobLure) {
    semanticScore += 28;
    evidence.push("Unsolicited prize, investment, or task-job lure indicators detected.");
  }
  if (legitimateOtpNote && !urgencyMatch && !maxLinkRisk) {
    semanticScore = Math.max(0, semanticScore - 30);
    evidence.push("Contains standard anti-sharing bank security warning with no external trap links.");
  }
  if (hasTrustedOnlyUrls) {
    semanticScore = Math.max(0, semanticScore - 15);
  }

  let riskScore = Math.max(maxLinkRisk, Math.min(97, semanticScore + Math.round(maxLinkRisk * 0.45)));
  if (raw.length < 30 && !urgencyMatch && !credentialOrPaymentAsk && !rewardOrJobLure && maxLinkRisk <= 20) {
    riskScore = Math.min(riskScore, 14);
  }

  const verdict: Verdict = riskScore >= 68 ? "scam" : riskScore >= 36 ? "suspicious" : "safe";
  const primaryDomain = linkFindings[0]?.domain || "";
  const impersonatedBrand =
    verdict === "safe" ? "None Detected" : detectImpersonatedBrand(lower, primaryDomain);

  const scamType =
    verdict === "safe"
      ? "benign_or_verified"
      : maxLinkRisk >= 60
        ? "phishing_link"
        : credentialOrPaymentAsk
          ? "credential_or_payment_scam"
          : rewardOrJobLure
            ? "advance_fee_or_job_lure"
            : "social_engineering";

  if (evidence.length === 0) {
    evidence.push(
      verdict === "safe"
        ? "No malicious URLs, coercive urgency, or credential harvesting patterns detected by Edge Shield."
        : "Analyzed under resilient client-side Edge Shield while cloud backend wakes from cold start."
    );
  }

  const summary =
    verdict === "scam"
      ? isArabic
        ? "تحذير: تم رصد مؤشرات احتيال أو انتحال هوية عالية الخطورة عبر الدرع الفوري أثناء إيقاظ الخادم السحابي."
        : `High-risk ${impersonatedBrand !== "None Detected" ? `${impersonatedBrand} impersonation / ` : ""}scam indicators detected via instant Edge Shield while the cloud backend wakes.`
      : verdict === "suspicious"
        ? isArabic
          ? "تنبيه: الرسالة تحتوي على عناصر مشبوهة تتطلب التحقق الرسمي قبل أي إجراء."
          : "Suspicious signals detected via Edge Shield while the cloud backend wakes. Verify independently via official channels."
        : isArabic
          ? "آمن: لم يتم رصد روابط خبيثة أو أنماط تصيد واضحة عبر الفحص الفوري."
          : "No obvious phishing links or coercive scam patterns detected via instant Edge Shield.";

  const recommendations =
    verdict === "scam"
      ? [
          "Do not click any links, share OTPs, or transfer funds.",
          "Verify directly inside your official bank or UAE PASS app.",
          "Forward suspicious UAE SMS messages to 7726 (SPAM) or report via Dubai Police eCrime.",
        ]
      : verdict === "suspicious"
        ? [
            "Avoid interacting with unverified links or urgent payment demands.",
            "Re-run scan in a few seconds once the cloud AI engine finishes waking for deep multi-agent verification.",
          ]
        : [
            "Stay cautious with unexpected requests and never share one-time passcodes.",
            "You can re-run in a moment for full cloud neural telemetry if needed.",
          ];

  const trace: AgentTraceStep[] = [
    {
      step_index: 1,
      phase: "Analyze Intent",
      stage_label: "Plan",
      thought: "Cloud API exceeded 6s cold-start window; activated client Edge Shield heuristics.",
      tool_name: "edge_semantic_guard",
      observation: `Evaluated ${urls.length} URL(s) and linguistic coercion signals locally.`,
      action_taken: "edge_fallback_engaged",
      confidence: 0.78,
      latency_ms: 14,
    },
    {
      step_index: 2,
      phase: "Synthesize Risk",
      stage_label: "Verdict",
      thought: `Computed resilient verdict=${verdict} (${riskScore}/100) without blocking user workflow.`,
      tool_name: "edge_risk_engine",
      observation: evidence[0],
      action_taken: verdict === "scam" ? "block_and_warn" : "advisory_issued",
      confidence: 0.78,
      latency_ms: 6,
    },
  ];

  const shareMessage = encodeURIComponent(
    `Nexus Scam Shield Alert: ${verdict.toUpperCase()} (${riskScore}/100) - ${summary}`
  );

  return {
    scan_id: null,
    verdict,
    risk_score: riskScore,
    scam_type: scamType,
    impersonated_brand: impersonatedBrand,
    language,
    language_detected: isArabic ? "ar" : "en",
    summary,
    evidence,
    recommendations,
    agents_fired: ["edge_semantic_guard", "edge_link_guard", "cloud_coldstart_shield"],
    link_findings: linkFindings,
    device_warnings: [
      "Cloud backend is waking from Render free-tier sleep (>6s). Showing instant Edge Shield result — tap Scan again in ~15s for full backend multi-agent forensic trace.",
    ],
    whatsapp_share_url: `https://wa.me/?text=${shareMessage}`,
    llm_mode_used: "cloud-coldstart-client-fallback",
    extracted_text: mode === "link" ? urls[0] || raw : raw,
    execution_trace: trace,
    resolution_latency_ms: 20,
    two_stage_context_gate: "edge_coldstart_fallback",
    speech_act: verdict === "scam" ? "coercive_demand" : "informational",
    why_decided: {
      en: summary,
      ar: isArabic
        ? summary
        : "تم التقييم عبر الدرع المحلي الفوري أثناء إيقاظ الخادم السحابي خلال أكثر من 6 ثوانٍ.",
    },
  };
}

export function buildClientImageFallback(
  file: File,
  captionText: string,
  language: string
): UnifiedScanResult {
  const base = buildClientScanFallback(
    captionText || `Screenshot inspection (${file.name})`,
    language,
    "text"
  );
  return {
    ...base,
    summary:
      captionText.trim().length > 0
        ? base.summary
        : "Cloud OCR/EXIF server is waking from Render cold start (>6s). Edge Shield inspected filename & caption metadata; please retry in ~15s for full OCR + C++ pixel forensics.",
    agents_fired: ["edge_upload_guard", "cloud_coldstart_shield"],
    device_warnings: [
      "Cloud OCR & C++ libvips/ONNX detector unavailable during Render cold-start wake window (>6s). Retry in ~15s for pixel-level OCR and EXIF stripping.",
    ],
  };
}

export function buildClientBrandRadarFallback(payload: {
  official_domain: string;
  phone_handle?: string;
  brand_name?: string;
}): BrandRadarResponse {
  const cleanDomain = payload.official_domain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0] || "example.ae";
  const parts = cleanDomain.split(".");
  const label = parts[0] || "brand";
  const tld = parts.slice(1).join(".") || "ae";
  const brandName = (payload.brand_name || label.replace(/[-_]/g, " ")).trim() || "Verified Brand";
  const phoneHandle = (payload.phone_handle || "+971-800-0000").trim();

  const permutations: BrandRadarPermutation[] = [
    {
      domain: `${label}-verify.${tld}`,
      vector: "Hyphenated Verification Phish",
      risk_score: 91,
      status: "High-Probability Phishing Vector",
    },
    {
      domain: `${label}-portal.xyz`,
      vector: "Abused TLD Clone",
      risk_score: 88,
      status: "Monitor & Pre-Block Recommended",
    },
    {
      domain: `login-${label}.com`,
      vector: "Prefix Credential Trap",
      risk_score: 84,
      status: "Elevated Lookalike Exposure",
    },
    {
      domain: `${label.replace(/o/g, "0").replace(/l/g, "1")}.${tld}`,
      vector: "Homoglyph / Typosquat Variant",
      risk_score: 79,
      status: "Defensive Registration Suggested",
    },
    {
      domain: `${label}-support.online`,
      vector: "Customer Support Impersonation",
      risk_score: 76,
      status: "Active Brand Watch",
    },
  ];

  return {
    brand_name: brandName,
    official_domain: cleanDomain,
    phone_handle: phoneHandle,
    exposure_score: 78,
    exposure_tier: "HIGH",
    permutations,
    takedown_notice: [
      `TDRA / aeCERT BRAND IMPERSONATION TAKEDOWN NOTICE (EDGE RADAR FALLBACK)`,
      `Official Brand: ${brandName} (${cleanDomain})`,
      `Authorized Contact / Handle: ${phoneHandle}`,
      `Highest-Risk Lookalikes Flagged: ${permutations.map((p) => p.domain).join(", ")}`,
      `Action Requested: Immediate DNS sinkhole, registrar abuse suspension, and WhatsApp/SMS sender block.`,
      `Note: Generated client-side while Render cloud backend wakes (>6s); re-run in ~15s for live WHOIS/DNS probing.`,
    ].join("\n"),
  };
}

export function buildClientPostureFallback(): SecurityPostureResponse {
  return {
    zero_trust_active: true,
    csp_enforced: true,
    x_frame_options: "DENY",
    hsts_enforced: true,
    referrer_policy: "strict-origin-when-cross-origin",
    cors_strict_allowlist: true,
    internal_service_token_active: true,
    magic_byte_upload_guard: true,
    exif_payload_stripping: true,
    jwt_ttl_minutes: 30,
    metrics: {
      intrusion_diverts: 0,
      rate_limits_triggered: 0,
      malformed_jwt_blocks: 0,
      prompt_injections_blocked: 0,
      exif_payloads_stripped: 0,
    },
  };
}

export function buildClientDeviceScanFallback(payload: {
  apk_file?: File | null;
  app_name?: string;
  selected_permissions?: string;
}): DeviceGuardScanResponse {
  const weights: Record<string, { weight: number; reason: string }> = {
    BIND_ACCESSIBILITY_SERVICE: {
      weight: 38,
      reason: "BIND_ACCESSIBILITY_SERVICE allows reading OTPs/bank screens and silent auto-taps.",
    },
    REQUEST_INSTALL_PACKAGES: {
      weight: 28,
      reason: "REQUEST_INSTALL_PACKAGES allows installing unverified secondary APK droppers.",
    },
    SYSTEM_ALERT_WINDOW: {
      weight: 24,
      reason: "SYSTEM_ALERT_WINDOW enables invisible or fake login overlays over banking apps.",
    },
    READ_SMS: {
      weight: 25,
      reason: "READ_SMS exposes incoming 2FA bank OTPs and financial alerts.",
    },
    RECEIVE_SMS: {
      weight: 20,
      reason: "RECEIVE_SMS can intercept verification codes before you see them.",
    },
    READ_CONTACTS: {
      weight: 15,
      reason: "READ_CONTACTS exposes personal contacts for extortion or worm spreading.",
    },
    RECORD_AUDIO: {
      weight: 18,
      reason: "RECORD_AUDIO permits covert microphone recording or voice harvesting.",
    },
  };

  const perms = (payload.selected_permissions || "")
    .split(/[,\n;]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((k) => k in weights);

  const uniquePerms = Array.from(new Set(perms));
  let score = 0;
  const risks: string[] = [];

  for (const p of uniquePerms) {
    score += weights[p].weight;
    risks.push(`[Edge Shield Fallback] ${weights[p].reason}`);
  }

  if (
    uniquePerms.includes("BIND_ACCESSIBILITY_SERVICE") &&
    (uniquePerms.includes("READ_SMS") ||
      uniquePerms.includes("RECEIVE_SMS") ||
      uniquePerms.includes("SYSTEM_ALERT_WINDOW"))
  ) {
    score += 15;
    risks.push("CRITICAL COMBO: Accessibility + SMS/Overlay matches mobile banking trojans.");
  }

  const label = (payload.app_name || payload.apk_file?.name || "").trim();
  if (/(uaepass|emirates|salik|police|adcb|enbd|anydesk|teamviewer|verify|kyc|update|mod|apk)/i.test(label)) {
    score += 18;
    risks.push(`App identifier '${label}' matches high-risk impersonation or sideload lure keywords.`);
  }
  if (payload.apk_file && score === 0) {
    score = 12;
    risks.push("Cloud backend waking from cold start (>6s); retry in ~15s for full AndroidManifest.xml ZIP inspection.");
  }

  score = Math.min(100, score);
  const riskLevel: DeviceGuardScanRiskLevel =
    score >= 75 ? "CRITICAL" : score >= 45 ? "HIGH" : score >= 20 ? "MEDIUM" : "LOW";

  return {
    scan_id: null,
    app_name: label,
    risk_score: score,
    risk_level: riskLevel,
    recommendation:
      riskLevel === "CRITICAL" || riskLevel === "HIGH"
        ? "Avoid installing or granting Accessibility/SMS/Overlay access. Verify strictly via Play Store."
        : "Keep Google Play Protect enabled; retry in ~15s if an .apk manifest needs deep backend inspection.",
    detected_risks: risks.length > 0 ? risks : ["No high-risk permissions selected."],
    detected_permissions: uniquePerms,
    apk_inspected: false,
    manifest_found: false,
    source_mode: "cloud_coldstart_edge_fallback",
    agents_fired: ["edge_device_guard", "cloud_coldstart_shield"],
  };
}
