import { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  BarChart3,
  Compass,
  Download,
  History,
  Moon,
  ScanEye,
  SearchCheck,
  Share,
  ShieldCheck,
  Smartphone,
  Sun,
  Type,
  Users,
  X,
} from "lucide-react";
import { api } from "./api";
import { usePwaInstall } from "./hooks/usePwaInstall";
import { AuthPage } from "./components/AuthPage";
import { ConsentScreen } from "./components/ConsentScreen";
import { DeepfakeDetectorScreen } from "./components/DeepfakeDetectorScreen";
import { DeviceScreen } from "./components/DeviceScreen";
import { FamilyScreen } from "./components/FamilyScreen";
import { HomeLanding } from "./components/HomeLanding";
import { PublicLanding } from "./components/PublicLanding";
import { QuickTourModal, type QuickJumpTarget } from "./components/QuickTourModal";
import { ResultScreen } from "./components/ResultScreen";
import { SettingsScreen } from "./components/SettingsScreen";
import { TrendsScreen } from "./components/TrendsScreen";
import { getTranslations, isRtlLanguage, LANGUAGES, type LangCode } from "./i18n";
import type { FamilyAlert, QuarantinedIndicator, UnifiedScanResult, UserProfile } from "./types";

type Tab = "home" | "deepfake" | "device" | "family" | "trends" | "settings" | "auth";

interface SpeechRecLike {
  lang: string;
  interimResults: boolean;
  onresult: ((ev: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}

const SPEECH_LOCALE: Record<LangCode, string> = {
  en: "en-AE",
  hi: "hi-IN",
  mr: "mr-IN",
  ur: "ur-PK",
  ar: "ar-AE",
  tl: "fil-PH",
  ml: "ml-IN",
};

export default function App() {
  const [lang, setLang] = useState<LangCode>(() => (localStorage.getItem("nss_lang") as LangCode) || "en");
  const [consentGiven, setConsentGiven] = useState<boolean>(
    () => localStorage.getItem("nss_consent") === "true"
  );
  const [storeRawOptIn, setStoreRawOptIn] = useState<boolean>(
    () => localStorage.getItem("nss_raw_optin") === "true"
  );
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    const saved = localStorage.getItem("nss_dark");
    return saved === null ? true : saved === "true";
  });
  const [largeText, setLargeText] = useState<boolean>(
    () => localStorage.getItem("nss_large_text") === "true"
  );
  const [token, setToken] = useState<string | null>(() => localStorage.getItem("nss_token"));
  const [user, setUser] = useState<UserProfile | null>(null);

  const [tab, setTab] = useState<Tab>(() => {
    if (typeof window !== "undefined") {
      const p = new URLSearchParams(window.location.search).get("tab");
      if (p === "deepfake" || p === "device" || p === "family" || p === "trends" || p === "settings") {
        return p;
      }
    }
    return "home";
  });
  const pwa = usePwaInstall();
  const [iosGuideOpen, setIosGuideOpen] = useState(false);
  const [quickTourOpen, setQuickTourOpen] = useState(false);
  const [deepfakeInitialTab, setDeepfakeInitialTab] = useState<"image" | "multimodal" | "video">("image");
  const [trendsInitialTab, setTrendsInitialTab] = useState<"impact" | "b2b">("impact");
  const [authInitialMode, setAuthInitialMode] = useState<"login" | "register">("login");
  const [messageText, setMessageText] = useState("");
  const [lastScannedText, setLastScannedText] = useState("");
  const [selectedImage, setSelectedImage] = useState<File | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<UnifiedScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [listening, setListening] = useState(false);
  const [homeError, setHomeError] = useState<string | null>(null);
  const [guardianMode, setGuardianMode] = useState<boolean>(
    () => localStorage.getItem("nss_guardian_mode") === "true"
  );
  const [quarantined, setQuarantined] = useState<QuarantinedIndicator[]>(() => {
    try {
      const raw = localStorage.getItem("nss_quarantined_iocs");
      return raw ? (JSON.parse(raw) as QuarantinedIndicator[]) : [];
    } catch {
      return [];
    }
  });
  const [guardianAutoAlert, setGuardianAutoAlert] = useState<FamilyAlert | null>(null);
  const [commandMode, setCommandMode] = useState<"scanner" | "prepay" | "honeypot" | "corporate">("scanner");
  const [decoyHandoff, setDecoyHandoff] = useState<{
    text: string;
    scamType: string;
    brand: string;
  } | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const speechRef = useRef<SpeechRecLike | null>(null);

  const t = getTranslations(lang);
  const isAuthenticated = Boolean(token && user);

  useEffect(() => {
    localStorage.setItem("nss_lang", lang);
    document.documentElement.lang = lang;
    document.documentElement.dir = isRtlLanguage(lang) ? "rtl" : "ltr";
  }, [lang]);

  useEffect(() => {
    localStorage.setItem("nss_dark", String(darkMode));
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  useEffect(() => {
    localStorage.setItem("nss_large_text", String(largeText));
  }, [largeText]);

  useEffect(() => {
    if (token) {
      api
        .getMe(token)
        .then((u) => {
          setUser(u);
          setConsentGiven(Boolean(u.consent_accepted));
          setStoreRawOptIn(Boolean(u.store_raw_opt_in));
          localStorage.setItem("nss_consent", String(Boolean(u.consent_accepted)));
          localStorage.setItem("nss_raw_optin", String(Boolean(u.store_raw_opt_in)));
        })
        .catch(() => {
          localStorage.removeItem("nss_token");
          setToken(null);
          setUser(null);
        });
    }
  }, [token]);

  function openAuth(mode: "login" | "register") {
    setAuthInitialMode(mode);
    setTab("auth");
  }

  function handleAuthSuccess(tok: string, usr: UserProfile) {
    localStorage.setItem("nss_token", tok);
    localStorage.setItem("nss_consent", String(Boolean(usr.consent_accepted)));
    localStorage.setItem("nss_raw_optin", String(Boolean(usr.store_raw_opt_in)));
    setToken(tok);
    setUser(usr);
    setConsentGiven(Boolean(usr.consent_accepted));
    setStoreRawOptIn(Boolean(usr.store_raw_opt_in));
    setTab("home");
  }

  async function handleAgreeConsent() {
    localStorage.setItem("nss_consent", "true");
    localStorage.setItem("nss_raw_optin", String(storeRawOptIn));
    setConsentGiven(true);
    if (token) {
      await api
        .updateConsent(token, {
          consent_accepted: true,
          store_raw_opt_in: storeRawOptIn,
          preferred_language: lang,
        })
        .then(setUser)
        .catch(() => {});
    }
  }

  async function handleToggleStoreRaw(val: boolean) {
    setStoreRawOptIn(val);
    localStorage.setItem("nss_raw_optin", String(val));
    if (token) {
      await api
        .updateConsent(token, {
          consent_accepted: true,
          store_raw_opt_in: val,
          preferred_language: lang,
        })
        .then(setUser)
        .catch(() => {});
    }
  }

  async function handlePaste() {
    setHomeError(null);
    try {
      const clip = await navigator.clipboard.readText();
      if (clip) setMessageText(clip);
    } catch {
      setHomeError("Clipboard permission denied — please paste directly inside the box.");
    }
  }

  function handleVoiceToggle() {
    setHomeError(null);
    if (listening && speechRef.current) {
      speechRef.current.stop();
      setListening(false);
      return;
    }
    const win = window as unknown as {
      SpeechRecognition?: new () => SpeechRecLike;
      webkitSpeechRecognition?: new () => SpeechRecLike;
    };
    const SpeechRec = win.SpeechRecognition || win.webkitSpeechRecognition;
    if (!SpeechRec) {
      setHomeError(t.home.voiceUnsupported);
      return;
    }
    const rec = new SpeechRec();
    rec.lang = SPEECH_LOCALE[lang] || "en-AE";
    rec.interimResults = false;
    rec.onresult = (ev) => {
      const transcript = ev.results?.[0]?.[0]?.transcript || "";
      if (transcript) {
        setMessageText((prev) => (prev ? `${prev} ${transcript}` : transcript));
      }
    };
    rec.onerror = () => {
      setListening(false);
      setHomeError(t.home.voiceUnsupported);
    };
    rec.onend = () => setListening(false);
    speechRef.current = rec;
    setListening(true);
    rec.start();
  }

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setSelectedImage(file);
    setImagePreviewUrl(URL.createObjectURL(file));
    setHomeError(null);
  }

  function toggleGuardianMode(enabled: boolean) {
    setGuardianMode(enabled);
    localStorage.setItem("nss_guardian_mode", String(enabled));
  }

  function clearQuarantine() {
    setQuarantined([]);
    localStorage.removeItem("nss_quarantined_iocs");
  }

  function propagateIndicatorsToQuarantine(rawIndicators: string[], scamType: string, riskScore = 88) {
    if (rawIndicators.length === 0) return;
    setQuarantined((prev) => {
      const existing = new Set(prev.map((p) => p.indicator));
      const additions: QuarantinedIndicator[] = rawIndicators
        .filter((ind) => !existing.has(ind))
        .map((ind) => ({
          id: `${Date.now()}-${ind}`,
          indicator: ind,
          scam_type: scamType || "high_risk_threat",
          risk_score: riskScore,
          quarantined_at: new Date().toISOString(),
        }));
      const merged = [...additions, ...prev].slice(0, 20);
      localStorage.setItem("nss_quarantined_iocs", JSON.stringify(merged));
      return merged;
    });
  }

  async function applyGuardianProtection(res: UnifiedScanResult) {
    if (!guardianMode || (res.verdict !== "scam" && res.risk_score < 60)) {
      setGuardianAutoAlert(null);
      return;
    }
    const rawIndicators = [
      ...(res.extracted_entities?.domains || []),
      ...(res.extracted_entities?.phone_numbers || []),
      ...(res.extracted_entities?.crypto_wallets || []),
    ].slice(0, 4);

    if (rawIndicators.length > 0) {
      setQuarantined((prev) => {
        const existing = new Set(prev.map((p) => p.indicator));
        const additions: QuarantinedIndicator[] = rawIndicators
          .filter((ind) => !existing.has(ind))
          .map((ind) => ({
            id: `${Date.now()}-${ind}`,
            indicator: ind,
            scam_type: res.scam_type || "high_risk_threat",
            risk_score: res.risk_score,
            quarantined_at: new Date().toISOString(),
          }));
        const merged = [...additions, ...prev].slice(0, 20);
        localStorage.setItem("nss_quarantined_iocs", JSON.stringify(merged));
        return merged;
      });
    }

    if (token) {
      try {
        const alert = await api.sendFamilyAlert(token, {
          scam_type: res.scam_type || "guardian_auto_intercept",
          verdict: res.verdict,
          risk_score: res.risk_score,
          language: lang,
          note: "Auto-intercepted by Elder Guardian Mode",
        });
        setGuardianAutoAlert(alert);
      } catch {
        setGuardianAutoAlert(null);
      }
    }
  }

  async function handleCheckNow(overrideText?: string) {
    setHomeError(null);
    setGuardianAutoAlert(null);
    const activeText = typeof overrideText === "string" ? overrideText : messageText;
    if (!selectedImage && !activeText.trim()) return;
    if (typeof overrideText === "string") {
      setMessageText(overrideText);
    }
    setScanning(true);
    try {
      let res: UnifiedScanResult;
      if (selectedImage && typeof overrideText !== "string") {
        res = await api.scanImage(selectedImage, lang, activeText.trim(), token);
      } else {
        res = await api.scanText(activeText.trim(), lang, token);
      }
      setLastScannedText(res.extracted_text || activeText.trim());
      await applyGuardianProtection(res);
      setScanResult(res);
    } catch (err) {
      setHomeError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanning(false);
    }
  }

  async function handleSimulateElderIntercept() {
    if (!guardianMode) {
      toggleGuardianMode(true);
    }
    const elderSample =
      "Dubai Police & Emirates NBD Alert: Your Emirates ID is blocked! Pay AED 3,500 fine immediately at https://dubaipolice-pay-fine.xyz/clear or call +971509988776.";
    const res = await api.scanText(elderSample, lang, token);
    const indicators = [
      ...(res.extracted_entities?.domains || []),
      ...(res.extracted_entities?.phone_numbers || []),
    ];
    setQuarantined((prev) => {
      const seen = new Set(prev.map((p) => p.indicator));
      const added: QuarantinedIndicator[] = indicators
        .filter((ind) => !seen.has(ind))
        .map((ind) => ({
          id: `${Date.now()}-${ind}`,
          indicator: ind,
          scam_type: res.scam_type || "gov_impersonation",
          risk_score: res.risk_score,
          quarantined_at: new Date().toISOString(),
        }));
      const merged = [...added, ...prev].slice(0, 20);
      localStorage.setItem("nss_quarantined_iocs", JSON.stringify(merged));
      return merged;
    });
    if (token) {
      await api.sendFamilyAlert(token, {
        scam_type: res.scam_type || "elder_guardian_intercept",
        verdict: res.verdict,
        risk_score: res.risk_score,
        language: lang,
        note: "Auto-intercepted by Elder Guardian Mode",
      });
    }
  }

  async function handleAlertFamily(result: UnifiedScanResult): Promise<string | null> {
    if (!token) {
      openAuth("login");
      return null;
    }
    const alert = await api.sendFamilyAlert(token, {
      scam_type: result.scam_type || "suspicious_message",
      verdict: result.verdict,
      risk_score: result.risk_score,
      language: lang,
    });
    if (typeof Notification !== "undefined" && Notification.permission === "granted") {
      new Notification("Nexus Scam Shield Alert", { body: alert.summary_text });
    }
    return t.result.alertSent;
  }

  // Enforce required Privacy Policy permission ONLY for authenticated users who have NOT accepted yet.
  // Existing ("old") users with consent_accepted=true in DB skip this gate completely.
  if (isAuthenticated && user && !user.consent_accepted && !consentGiven) {
    return (
      <ConsentScreen
        t={t}
        lang={lang}
        onChangeLang={setLang}
        storeRawOptIn={storeRawOptIn}
        onToggleStoreRaw={setStoreRawOptIn}
        onAgree={handleAgreeConsent}
      />
    );
  }

  const navItems: { id: Exclude<Tab, "auth">; label: string; icon: typeof SearchCheck }[] = [
    { id: "home", label: t.nav.home, icon: SearchCheck },
    { id: "deepfake", label: t.nav.deepfake, icon: ScanEye },
    { id: "device", label: t.nav.device, icon: Smartphone },
    { id: "family", label: t.nav.family, icon: Users },
    { id: "trends", label: t.nav.trends, icon: BarChart3 },
    { id: "settings", label: t.nav.settings, icon: History },
  ];

  const isFullBleedLanding = tab === "home" && !isAuthenticated;

  return (
    <div
      className={`min-h-screen bg-[#F8FAFC] dark:bg-[#0F0C0A] text-slate-900 dark:text-[#FAF7F2] ${
        isAuthenticated ? "pb-20 md:pb-0" : ""
      } ${largeText ? "text-lg sm:text-xl" : "text-base"}`}
    >
      <input
        ref={fileInputRef}
        type="file"
        accept="image/png,image/jpeg,image/webp"
        onChange={handleFileChange}
        className="hidden"
        aria-label={t.home.screenshotBtn}
      />

      {/* Top Navigation Bar: minimal before login, full modules after login */}
      <header className="sticky top-0 z-30 bg-white/95 dark:bg-[#0F0C0A]/94 backdrop-blur-xl border-b border-amber-600/20 dark:border-[#EAB308]/20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => {
              setTab("home");
              setScanResult(null);
            }}
            className="flex items-center gap-2.5 text-left cursor-pointer shrink-0"
          >
            <div className="w-7 h-7 rounded-lg bg-[#EAB308] text-[#0F0C0A] flex items-center justify-center shadow-[0_0_16px_rgba(234,179,8,0.38)]">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
            </div>
            <span className="font-display font-bold text-sm tracking-tight dark:text-[#FAF7F2]">{t.appName}</span>
          </button>

          {/* Show Scanner, DeviceGuard, Family, Trends, Settings ONLY after Login */}
          {isAuthenticated ? (
            <nav className="hidden md:flex items-center gap-6" aria-label="Main Navigation">
              {navItems.map((item) => {
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setTab(item.id);
                      if (item.id !== "home") setScanResult(null);
                    }}
                    className={`text-xs font-medium transition cursor-pointer ${
                      active
                        ? "text-[#CA8A04] dark:text-[#FACC15] font-semibold"
                        : "text-slate-600 dark:text-[#D6CFC7] hover:text-slate-900 dark:hover:text-[#FAF7F2]"
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </nav>
          ) : (
            <nav className="hidden md:flex items-center gap-6" aria-label="Public Navigation">
              <button
                type="button"
                onClick={() => setTab("home")}
                className="text-xs font-medium text-slate-600 dark:text-[#D6CFC7] hover:text-[#FACC15] cursor-pointer"
              >
                Overview
              </button>
              <a
                href="#how-it-works"
                onClick={() => setTab("home")}
                className="text-xs font-medium text-slate-600 dark:text-[#D6CFC7] hover:text-[#FACC15]"
              >
                How It Works
              </a>
            </nav>
          )}

          <div className="flex items-center gap-2 shrink-0">
            {isAuthenticated && (
              <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#10B981]/15 border border-[#10B981]/35 text-[10px] font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-300">
                <span className="w-1.5 h-1.5 rounded-full bg-[#10B981]" aria-hidden="true" />
                Protected
              </span>
            )}

            {isAuthenticated && (
              <button
                type="button"
                onClick={() => setQuickTourOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-full bg-[#241D18] hover:bg-[#EAB308]/20 border border-[#EAB308]/35 text-[11px] font-bold text-[#FDE68A] transition cursor-pointer"
              >
                <Compass className="w-3.5 h-3.5 text-[#FACC15]" aria-hidden="true" />
                <span className="hidden lg:inline">Quick Tour</span>
              </button>
            )}

            {!pwa.isStandalone && (pwa.canInstallPrompt || pwa.isIos) && (
              <button
                type="button"
                onClick={() => {
                  if (pwa.canInstallPrompt) {
                    void pwa.triggerInstall();
                  } else {
                    setIosGuideOpen((v) => !v);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-full bg-[#EAB308]/15 hover:bg-[#EAB308]/25 border border-[#EAB308]/45 text-[11px] font-bold text-[#CA8A04] dark:text-[#FACC15] transition cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Install App</span>
              </button>
            )}

            <select
              aria-label={t.settings.languageLabel}
              value={lang}
              onChange={(e) => setLang(e.target.value as LangCode)}
              className="px-2 py-1 rounded-full bg-slate-100 dark:bg-[#1A1512] border border-slate-300 dark:border-[#EAB308]/25 font-semibold text-[11px] dark:text-[#FAF7F2]"
            >
              {LANGUAGES.map((l) => (
                <option key={l.code} value={l.code} className="bg-[#1A1512] text-[#FAF7F2]">
                  {l.native}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => setLargeText((v) => !v)}
              aria-label={t.settings.largeText}
              aria-pressed={largeText}
              className={`p-1.5 rounded-full border cursor-pointer ${
                largeText
                  ? "bg-[#EAB308] text-[#0F0C0A] border-[#EAB308]"
                  : "bg-slate-100 dark:bg-[#1A1512] border-slate-300 dark:border-[#EAB308]/25"
              }`}
            >
              <Type className="w-3.5 h-3.5" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={() => setDarkMode((v) => !v)}
              aria-label={t.settings.darkMode}
              className="p-1.5 rounded-full bg-slate-100 dark:bg-[#1A1512] border border-slate-300 dark:border-[#EAB308]/25 cursor-pointer"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5 text-[#FACC15]" /> : <Moon className="w-3.5 h-3.5" />}
            </button>

            {isAuthenticated && user ? (
              <button
                type="button"
                onClick={() => setTab("settings")}
                className="px-3 py-1.5 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/35 text-[#CA8A04] dark:text-[#FDE68A] text-xs font-bold cursor-pointer"
              >
                {user.display_name}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => openAuth("login")}
                className="px-4 py-1.5 rounded-full bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] border border-[#FDE68A]/50 text-xs font-extrabold inline-flex items-center gap-1.5 shadow-[0_0_20px_rgba(234,179,8,0.3)] transition cursor-pointer"
              >
                <span>{t.settings.loginBtn}</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Dismissible Native Mobile App (PWA) Install Banner */}
      {(pwa.showBanner || iosGuideOpen) && !pwa.isStandalone && (
        <div
          role="region"
          aria-label="Install Mobile App"
          className="bg-[#1A1512] border-b border-[#EAB308]/25 px-4 py-2.5 text-xs text-[#FAF7F2]"
        >
          <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-xl bg-[#EAB308] text-[#0F0C0A] flex items-center justify-center shrink-0">
                <Smartphone className="w-4 h-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="font-bold text-[#FAF7F2]">Install Nexus Scam Shield Mobile App</div>
                {pwa.isIos ? (
                  <div className="text-[11px] text-[#D6CFC7] flex items-center gap-1 flex-wrap">
                    <span>iOS Safari: Tap</span>
                    <Share className="w-3 h-3 text-[#FACC15] inline" aria-hidden="true" />
                    <span>Share → Add to Home Screen</span>
                  </div>
                ) : (
                  <div className="text-[11px] text-[#D6CFC7]">
                    Run fullscreen on Android &amp; Desktop with instant offline UAE recovery vault access.
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2">
              {pwa.canInstallPrompt && (
                <button
                  type="button"
                  onClick={() => void pwa.triggerInstall()}
                  className="min-h-[44px] px-4 py-2 rounded-full bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-xs inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Install App</span>
                </button>
              )}
              <button
                type="button"
                aria-label="Dismiss Install Banner"
                onClick={() => {
                  pwa.dismissBanner();
                  setIosGuideOpen(false);
                }}
                className="min-w-[44px] min-h-[44px] p-2 rounded-full text-[#D6CFC7] hover:text-[#FAF7F2] flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className={isFullBleedLanding ? "w-full" : "max-w-6xl mx-auto px-4 sm:px-6 py-8"}>
        {!isAuthenticated ? (
          tab === "auth" ? (
            <AuthPage
              t={t}
              lang={lang}
              initialMode={authInitialMode}
              onBack={() => setTab("home")}
              onAuthSuccess={handleAuthSuccess}
            />
          ) : (
            <PublicLanding
              t={t}
              onOpenLogin={() => openAuth("login")}
              onOpenRegister={() => openAuth("register")}
            />
          )
        ) : (
          <>
            {tab === "auth" && (
              <AuthPage
                t={t}
                lang={lang}
                initialMode={authInitialMode}
                onBack={() => setTab("home")}
                onAuthSuccess={handleAuthSuccess}
              />
            )}

            {tab === "home" && scanResult && (
              <ResultScreen
                t={t}
                token={token}
                result={scanResult}
                onBack={() => setScanResult(null)}
                onAlertFamily={handleAlertFamily}
                guardianMode={guardianMode}
                guardianAutoAlert={guardianAutoAlert}
                quarantinedCount={quarantined.length}
                scannedText={lastScannedText}
                onOpenDecoy={(text, scamType, brand) => {
                  setDecoyHandoff({ text, scamType, brand });
                  setScanResult(null);
                  setCommandMode("honeypot");
                }}
              />
            )}

            {tab === "home" && !scanResult && (
              <HomeLanding
                t={t}
                lang={lang}
                user={user}
                token={token}
                storeRawOptIn={storeRawOptIn}
                guardianMode={guardianMode}
                onToggleGuardianMode={toggleGuardianMode}
                commandMode={commandMode}
                onChangeCommandMode={setCommandMode}
                decoyHandoff={decoyHandoff}
                onPropagateHoneypotIntel={(inds, st) => propagateIndicatorsToQuarantine(inds, st, 92)}
                messageText={messageText}
                onChangeMessage={setMessageText}
                selectedImage={selectedImage}
                imagePreviewUrl={imagePreviewUrl}
                onClearImage={() => {
                  setSelectedImage(null);
                  setImagePreviewUrl(null);
                }}
                onPickScreenshot={() => fileInputRef.current?.click()}
                onPaste={handlePaste}
                onVoiceToggle={handleVoiceToggle}
                listening={listening}
                scanning={scanning}
                homeError={homeError}
                onScanNow={() => handleCheckNow()}
                onRunDemoScenario={(payload) => handleCheckNow(payload)}
                onOpenAuth={() => openAuth("login")}
                onOpenDevice={() => setTab("device")}
                onOpenDeepfake={() => {
                  setDeepfakeInitialTab("image");
                  setTab("deepfake");
                }}
                onOpenMultimodal={() => {
                  setDeepfakeInitialTab("multimodal");
                  setTab("deepfake");
                }}
                onOpenFamily={() => setTab("family")}
                onOpenTrends={() => {
                  setTrendsInitialTab("impact");
                  setTab("trends");
                }}
                onOpenBrandRadar={() => {
                  setTrendsInitialTab("b2b");
                  setTab("trends");
                }}
                onOpenQuickTour={() => setQuickTourOpen(true)}
                onOpenSettings={() => setTab("settings")}
                isSignedIn={isAuthenticated}
              />
            )}

            {tab === "deepfake" && (
              <DeepfakeDetectorScreen token={token} initialTab={deepfakeInitialTab} />
            )}
            {tab === "device" && (
              <DeviceScreen t={t} lang={lang} token={token} initialMessage={lastScannedText} />
            )}
            {tab === "family" && (
              <FamilyScreen
                t={t}
                lang={lang}
                token={token}
                onOpenAuth={() => openAuth("login")}
                guardianMode={guardianMode}
                onToggleGuardianMode={toggleGuardianMode}
                quarantined={quarantined}
                onClearQuarantine={clearQuarantine}
                onSimulateElderIntercept={handleSimulateElderIntercept}
              />
            )}
            {tab === "trends" && <TrendsScreen t={t} token={token} initialTab={trendsInitialTab} />}
            {tab === "settings" && (
              <SettingsScreen
                t={t}
                lang={lang}
                onChangeLang={setLang}
                darkMode={darkMode}
                onToggleDark={() => setDarkMode((v) => !v)}
                largeText={largeText}
                onToggleLargeText={() => setLargeText((v) => !v)}
                storeRawOptIn={storeRawOptIn}
                onToggleStoreRaw={handleToggleStoreRaw}
                token={token}
                user={user}
                onOpenAuth={() => openAuth("login")}
                onLogout={() => {
                  localStorage.removeItem("nss_token");
                  setToken(null);
                  setUser(null);
                  setScanResult(null);
                  setTab("home");
                }}
              />
            )}
          </>
        )}
      </main>

      {/* 15-Second New User Quick Tour Modal */}
      <QuickTourModal
        open={quickTourOpen}
        onClose={() => setQuickTourOpen(false)}
        onJump={(target: QuickJumpTarget) => {
          setScanResult(null);
          if (target === "scanner" || target === "prepay" || target === "honeypot" || target === "corporate") {
            setCommandMode(target);
            setTab("home");
          } else if (target === "device") {
            setTab("device");
          } else if (target === "deepfake") {
            setDeepfakeInitialTab("image");
            setTab("deepfake");
          } else if (target === "multimodal") {
            setDeepfakeInitialTab("multimodal");
            setTab("deepfake");
          } else if (target === "brand_radar") {
            setTrendsInitialTab("b2b");
            setTab("trends");
          } else if (target === "trends") {
            setTrendsInitialTab("impact");
            setTab("trends");
          } else if (target === "family") {
            setTab("family");
          }
        }}
      />

      {/* Mobile Bottom Navigation Bar shown ONLY after Login */}
      {isAuthenticated && (
        <nav
          className="md:hidden fixed bottom-0 inset-x-0 z-30 safe-pb bg-white/95 dark:bg-[#0F0C0A]/95 backdrop-blur border-t border-amber-600/20 dark:border-[#EAB308]/20 grid grid-cols-6"
          aria-label="Mobile Navigation"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setTab(item.id);
                  if (item.id !== "home") setScanResult(null);
                }}
                className={`min-h-[48px] py-2 flex flex-col items-center justify-center gap-1 text-[11px] font-bold cursor-pointer ${
                  active ? "text-[#CA8A04] dark:text-[#FACC15]" : "text-slate-500 dark:text-[#D6CFC7]"
                }`}
              >
                <Icon className="w-5 h-5" aria-hidden="true" />
                <span className="truncate max-w-full px-1">{item.label}</span>
              </button>
            );
          })}
        </nav>
      )}
    </div>
  );
}
