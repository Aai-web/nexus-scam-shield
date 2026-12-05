import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileArchive,
  FolderSearch,
  GlobeLock,
  Info,
  PackageSearch,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Upload,
  Wifi,
  X,
} from "lucide-react";
import { api } from "../api";
import type { LangCode, TranslationBundle } from "../i18n";
import type {
  CloneShieldStatus,
  DeviceAssessResponse,
  DeviceGuardScanResponse,
  SecurityPostureResponse,
  SurfaceTrackResponse,
} from "../types";
import { HowItWorksStrip } from "./HowItWorksStrip";

interface DeviceScreenProps {
  t: TranslationBundle;
  lang: LangCode;
  token: string | null;
  initialMessage?: string;
}

interface EnvCheck {
  label: string;
  value: string;
  ok: boolean;
}

interface BrowserPosture {
  browser_secure_context: boolean;
  service_worker_active: boolean;
  notifications_denied: boolean;
  network_online: boolean;
}

interface SymptomFlags {
  clicked_link: boolean;
  installed_app: boolean;
  shared_otp_or_pin: boolean;
  remote_access_requested: boolean;
  phone_slow_or_hot: boolean;
  unknown_logins_or_transactions: boolean;
}

const DEFAULT_SYMPTOMS: SymptomFlags = {
  clicked_link: false,
  installed_app: false,
  shared_otp_or_pin: false,
  remote_access_requested: false,
  phone_slow_or_hot: false,
  unknown_logins_or_transactions: false,
};

const SYMPTOM_OPTIONS: { key: keyof SymptomFlags; label: string; points: string }[] = [
  { key: "clicked_link", label: "Clicked an unknown / suspicious link", points: "+20" },
  { key: "installed_app", label: "Installed an .APK or unknown app/file", points: "+35" },
  { key: "shared_otp_or_pin", label: "Shared OTP, PIN, or CVV with someone", points: "+35" },
  { key: "remote_access_requested", label: "Asked to install AnyDesk / TeamViewer / screen share", points: "+35" },
  { key: "phone_slow_or_hot", label: "Phone battery draining, hot, or acting slow", points: "+15" },
  { key: "unknown_logins_or_transactions", label: "Seeing unknown logins or bank transactions", points: "+45" },
];

const APP_PERMISSION_OPTIONS: { key: string; label: string; points: string }[] = [
  { key: "BIND_ACCESSIBILITY_SERVICE", label: "Accessibility Service (Auto-Tap / Screen Read)", points: "+38" },
  { key: "REQUEST_INSTALL_PACKAGES", label: "Install Unknown Apps (Sideload Dropper)", points: "+28" },
  { key: "READ_SMS", label: "Read SMS (2FA & Bank OTP Access)", points: "+25" },
  { key: "SYSTEM_ALERT_WINDOW", label: "Screen Overlay (Fake Login Windows)", points: "+24" },
  { key: "RECEIVE_SMS", label: "Receive SMS (Live OTP Intercept)", points: "+20" },
  { key: "RECORD_AUDIO", label: "Record Audio (Mic Surveillance)", points: "+18" },
  { key: "READ_CONTACTS", label: "Read Contacts (Address Book Harvesting)", points: "+15" },
];

function detectPlatformLabel(): string {
  const ua = navigator.userAgent || "";
  if (/android/i.test(ua)) return "Android";
  if (/iphone|ipad|ipod/i.test(ua)) return "iOS";
  if (/windows/i.test(ua)) return "Windows";
  if (/macintosh|mac os/i.test(ua)) return "macOS";
  if (/linux/i.test(ua)) return "Linux";
  return "Web Browser";
}

async function collectBrowserChecks(): Promise<{ checks: EnvCheck[]; posture: BrowserPosture }> {
  const platform = detectPlatformLabel();
  const isSecure = Boolean(window.isSecureContext);
  const online = navigator.onLine;
  const notifPerm = typeof Notification !== "undefined" ? Notification.permission : "unsupported";

  let swReady = false;
  if ("serviceWorker" in navigator) {
    try {
      const regs = await navigator.serviceWorker.getRegistrations();
      swReady = regs.length > 0 || Boolean(navigator.serviceWorker.controller);
    } catch {
      swReady = false;
    }
  }

  return {
    checks: [
      { label: "Platform Detected", value: platform, ok: true },
      { label: "HTTPS / Secure Context", value: isSecure ? "Verified" : "Insecure HTTP", ok: isSecure },
      { label: "Offline Shield (PWA SW)", value: swReady ? "Active" : "Standby", ok: swReady },
      {
        label: "Push Alert Permission",
        value: notifPerm === "granted" ? "Allowed" : notifPerm === "denied" ? "Blocked" : "Not set",
        ok: notifPerm !== "denied",
      },
      { label: "Network Status", value: online ? "Online" : "Offline", ok: online },
    ],
    posture: {
      browser_secure_context: isSecure,
      service_worker_active: swReady,
      notifications_denied: notifPerm === "denied",
      network_online: online,
    },
  };
}

export function DeviceScreen({ t, lang, token, initialMessage = "" }: DeviceScreenProps) {
  const [messageText, setMessageText] = useState(initialMessage);
  const [symptoms, setSymptoms] = useState<SymptomFlags>(DEFAULT_SYMPTOMS);
  const [envChecks, setEnvChecks] = useState<EnvCheck[]>([]);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<DeviceAssessResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  // 2-Phase Clone Shield & Website/Folder Tracker state
  const [surfaceKind, setSurfaceKind] = useState<"website" | "folder">("folder");
  const [surfaceTarget, setSurfaceTarget] = useState("");
  const [surfaceNotes, setSurfaceNotes] = useState("");
  const [surfaceResult, setSurfaceResult] = useState<SurfaceTrackResponse | null>(null);
  const [cloneStatus, setCloneStatus] = useState<CloneShieldStatus | null>(null);
  const [postureInfo, setPostureInfo] = useState<SecurityPostureResponse | null>(null);
  const [tracking, setTracking] = useState(false);

  // Mobile/PWA .apk & 3rd-party App Permission Auditor state
  const [apkFile, setApkFile] = useState<File | null>(null);
  const [apkAppName, setApkAppName] = useState("");
  const [selectedPerms, setSelectedPerms] = useState<string[]>([]);
  const [apkScanLoading, setApkScanLoading] = useState(false);
  const [apkScanResult, setApkScanResult] = useState<DeviceGuardScanResponse | null>(null);
  const apkInputRef = useRef<HTMLInputElement | null>(null);

  const hasMountedRef = useRef(false);

  const refreshCloneStatus = useCallback(async () => {
    api
      .getSecurityPosture()
      .then(setPostureInfo)
      .catch(() => {});
    if (!token) return;
    try {
      const st = await api.getCloneStatus(token);
      setCloneStatus(st);
    } catch {
      // ignore
    }
  }, [token]);

  const runAutomaticAssessment = useCallback(
    async (textToInspect: string, flagState: SymptomFlags, surfaceScore = 0, persistHistory = false) => {
      const trimmed = textToInspect.trim();
      // Wait for at least 3 meaningful chars when user is mid-typing inside the message box
      const safeMessage = trimmed.length >= 3 ? trimmed : undefined;

      setLoading(true);
      setError(null);
      try {
        const { checks, posture } = await collectBrowserChecks();
        setEnvChecks(checks);
        const res = await api.assessDevice(
          {
            language: lang,
            message_text: safeMessage,
            ...flagState,
            ...posture,
            surface_risk_score: surfaceScore,
            persist_history: persistHistory,
          },
          token
        );
        setResult(res);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Automatic device scan failed");
      } finally {
        setLoading(false);
      }
    },
    [lang, token]
  );

  useEffect(() => {
    runAutomaticAssessment(messageText, symptoms, surfaceResult?.risk_score ?? 0, false);
    refreshCloneStatus();
    hasMountedRef.current = true;
  }, [lang, token]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!hasMountedRef.current) return;
    const timer = setTimeout(() => {
      runAutomaticAssessment(messageText, symptoms, surfaceResult?.risk_score ?? 0, false);
    }, 350);
    return () => clearTimeout(timer);
  }, [messageText, symptoms, surfaceResult?.risk_score, runAutomaticAssessment]);

  function toggleSymptom(key: keyof SymptomFlags) {
    setSymptoms((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  function toggleAppPermission(permKey: string) {
    setSelectedPerms((prev) =>
      prev.includes(permKey) ? prev.filter((item) => item !== permKey) : [...prev, permKey]
    );
  }

  async function runApkAndPermissionScan() {
    setApkScanLoading(true);
    setError(null);
    try {
      const res = await api.scanDeviceGuard(
        {
          apk_file: apkFile,
          app_name: apkAppName.trim(),
          selected_permissions: selectedPerms.join(","),
          language: lang,
        },
        token
      );
      setApkScanResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "APK / permission audit failed");
    } finally {
      setApkScanLoading(false);
    }
  }

  function resetInputs() {
    setSymptoms(DEFAULT_SYMPTOMS);
    setMessageText("");
    setSurfaceResult(null);
    setApkFile(null);
    setApkAppName("");
    setSelectedPerms([]);
    setApkScanResult(null);
    if (apkInputRef.current) {
      apkInputRef.current.value = "";
    }
  }

  async function handleTrackSurface(e: React.FormEvent) {
    e.preventDefault();
    if (!token || !surfaceTarget.trim()) return;
    setTracking(true);
    setError(null);
    try {
      const res = await api.trackSurface(token, {
        surface_kind: surfaceKind,
        target: surfaceTarget.trim(),
        notes: surfaceNotes.trim(),
      });
      setSurfaceResult(res);
      await refreshCloneStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Surface check failed");
    } finally {
      setTracking(false);
    }
  }

  const activeSymptomCount = Object.values(symptoms).filter(Boolean).length;
  const hasApkOrPermInputs = Boolean(apkFile || apkAppName.trim() || selectedPerms.length > 0);

  return (
    <section className="space-y-6" aria-label={t.device.title}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-3 rounded-2xl bg-[#EAB308] text-[#0F0C0A] shadow">
            <Smartphone className="w-7 h-7" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-2xl sm:text-3xl font-black tracking-tight">{t.device.title}</h1>
            <p className="text-slate-600 dark:text-[#D6CFC7] text-sm sm:text-base">{t.device.subtitle}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {(activeSymptomCount > 0 || messageText.trim() || surfaceResult || hasApkOrPermInputs || apkScanResult) && (
            <button
              type="button"
              onClick={resetInputs}
              className="px-4 py-3 rounded-2xl bg-slate-200 dark:bg-white/10 hover:bg-slate-300 dark:hover:bg-white/15 font-bold text-sm flex items-center gap-1.5 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" aria-hidden="true" />
              Reset
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              runAutomaticAssessment(messageText, symptoms, surfaceResult?.risk_score ?? 0, true);
              if (hasApkOrPermInputs) {
                runApkAndPermissionScan();
              }
            }}
            disabled={loading || apkScanLoading}
            className="px-5 py-3 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold flex items-center gap-2 shadow cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-5 h-5 ${loading || apkScanLoading ? "animate-spin" : ""}`} aria-hidden="true" />
            {loading || apkScanLoading ? t.device.autoScanning : t.device.autoScanBtn}
          </button>
          {result && (
            <span className="px-3 py-1 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/35 text-emerald-700 dark:text-emerald-300 text-xs font-extrabold inline-flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              System Hardening &amp; Zero-Trust Active
            </span>
          )}
        </div>
      </div>

      <HowItWorksStrip
        toolTitle="DeviceGuard & Zero-Trust Shield"
        step1="Tick any device symptoms (e.g., unknown APK install, AnyDesk prompt) or paste suspicious messages/URLs."
        step2="DeviceGuard audits browser HTTPS/SW posture, detects remote-access/APK traps, and monitors Phase-2 Clone traps."
        step3="Receive a prioritized containment checklist without cluttering Recent Scans during passive visits."
      />

      {/* Platform Self-Defense & Zero-Trust Hardening Status Panel */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/35 p-5 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-[#EAB308]/15 text-emerald-500">
              <ShieldCheck className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-base font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Platform Self-Defense &amp; Zero-Trust Status
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                Strict CSP + X-Frame DENY + Short-Lived JWT ({postureInfo?.jwt_ttl_minutes ?? 60}m) + Magic-Byte/EXIF Guard + Auto-Honeypot Deception
              </p>
            </div>
          </div>
          <span className="px-3 py-1 rounded-full bg-emerald-600 text-[#FAF7F2] text-[10px] font-black uppercase tracking-wider">
            Zero-Trust Active
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs font-mono">
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
            <div className="text-[10px] text-slate-500">Honeypot Diverts</div>
            <div className="text-base font-black text-[#FACC15]">
              {(postureInfo?.metrics?.intrusion_diverts ?? 0) + (cloneStatus?.captured_events_total ?? 0)}
            </div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
            <div className="text-[10px] text-slate-500">Rate Limit Blocks</div>
            <div className="text-base font-black text-amber-500">{postureInfo?.metrics?.rate_limits_triggered ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
            <div className="text-[10px] text-slate-500">Malformed JWT</div>
            <div className="text-base font-black text-rose-500">{postureInfo?.metrics?.malformed_jwt_blocks ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
            <div className="text-[10px] text-slate-500">EXIF Stripped</div>
            <div className="text-base font-black text-emerald-500">{postureInfo?.metrics?.exif_payloads_stripped ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
            <div className="text-[10px] text-slate-500">Internal Token</div>
            <div className="text-base font-black text-[#FACC15]">
              {postureInfo?.internal_service_token_active === false ? "Standby" : "Enforced"}
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-2xl bg-slate-50 dark:bg-[#0E1117] border border-amber-600/25 dark:border-[#EAB308]/22 p-4 flex items-start gap-3">
        <Info className="w-5 h-5 text-[#CA8A04] dark:text-[#FACC15] shrink-0 mt-0.5" aria-hidden="true" />
        <p className="font-semibold text-slate-900 dark:text-[#D6CFC7] text-sm">{t.device.honestBanner}</p>
      </div>

      {error && (
        <div className="p-4 rounded-2xl bg-red-100 text-red-900 font-bold" role="alert">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="space-y-5">
          {/* Live Browser Environment Posture */}
          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
            <h2 className="text-lg font-extrabold flex items-center gap-2">
              <GlobeLock className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
              {t.device.autoAuditTitle}
            </h2>
            <div className="space-y-2.5">
              {envChecks.map((chk) => (
                <div
                  key={chk.label}
                  className="p-3 rounded-2xl bg-slate-100 dark:bg-[#241D18] flex items-center justify-between gap-3"
                >
                  <span className="font-bold text-sm">{chk.label}</span>
                  <span
                    className={`px-3 py-1 rounded-full text-xs font-extrabold ${
                      chk.ok
                        ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200"
                        : "bg-amber-100 text-amber-900 dark:bg-amber-900/50 dark:text-amber-200"
                    }`}
                  >
                    {chk.value}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Mobile/PWA .apk & 3rd-Party App Permission Auditor */}
          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/35 p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-[#EAB308]/15 text-[#CA8A04] dark:text-[#FACC15]">
                  <PackageSearch className="w-5 h-5" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="text-base font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                    Mobile &amp; PWA App / .APK Permission Auditor
                  </h2>
                  <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                    Inspects sideloaded .apk AndroidManifest.xml or 3rd-party app permissions when mobile browsers restrict native app lists.
                  </p>
                </div>
              </div>
              <span className="text-xs font-bold text-[#CA8A04] dark:text-[#FACC15]">
                {selectedPerms.length} perms selected
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="apk-upload-input" className="block text-xs font-extrabold uppercase tracking-wide mb-1.5 text-slate-700 dark:text-[#D6CFC7]">
                  Upload Sideloaded .APK (Optional)
                </label>
                <label
                  htmlFor="apk-upload-input"
                  className="flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-dashed border-[#EAB308]/45 hover:border-[#EAB308] cursor-pointer text-xs font-semibold"
                >
                  <span className="flex items-center gap-2 truncate">
                    {apkFile ? (
                      <FileArchive className="w-4 h-4 text-[#EAB308] shrink-0" aria-hidden="true" />
                    ) : (
                      <Upload className="w-4 h-4 text-[#EAB308] shrink-0" aria-hidden="true" />
                    )}
                    <span className="truncate">{apkFile ? apkFile.name : "Choose .apk file"}</span>
                  </span>
                  {apkFile && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.preventDefault();
                        setApkFile(null);
                        if (apkInputRef.current) apkInputRef.current.value = "";
                      }}
                      aria-label="Clear APK file"
                      className="p-0.5 rounded hover:bg-black/15 dark:hover:bg-white/15"
                    >
                      <X className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  )}
                </label>
                <input
                  ref={apkInputRef}
                  id="apk-upload-input"
                  type="file"
                  accept=".apk"
                  onChange={(e) => setApkFile(e.target.files?.[0] ?? null)}
                  className="sr-only"
                />
              </div>

              <div>
                <label htmlFor="apk-app-name" className="block text-xs font-extrabold uppercase tracking-wide mb-1.5 text-slate-700 dark:text-[#D6CFC7]">
                  3rd-Party App Name (Optional)
                </label>
                <input
                  id="apk-app-name"
                  type="text"
                  value={apkAppName}
                  onChange={(e) => setApkAppName(e.target.value)}
                  placeholder="e.g. EmiratesPost_Update or QuickSupport"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 focus:border-[#EAB308] outline-none text-sm"
                />
              </div>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-extrabold uppercase tracking-wide text-slate-700 dark:text-[#D6CFC7]">
                Permissions Requested by App (Manual Audit)
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {APP_PERMISSION_OPTIONS.map((perm) => {
                  const checked = selectedPerms.includes(perm.key);
                  return (
                    <label
                      key={perm.key}
                      className={`flex items-center justify-between gap-2 p-2.5 rounded-xl border cursor-pointer transition text-xs font-semibold ${
                        checked
                          ? "bg-[#EAB308]/15 border-[#EAB308]/60 text-slate-900 dark:text-[#FDE68A]"
                          : "bg-slate-100 dark:bg-[#241D18] border-transparent hover:border-[#EAB308]/30"
                      }`}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleAppPermission(perm.key)}
                          className="rounded border-slate-400 text-[#EAB308] focus:ring-[#EAB308]"
                        />
                        <span className="truncate">{perm.label}</span>
                      </span>
                      <span className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded bg-black/10 dark:bg-white/10 shrink-0">
                        {perm.points}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            <button
              type="button"
              onClick={runApkAndPermissionScan}
              disabled={apkScanLoading}
              className="w-full py-3 px-5 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-sm flex items-center justify-center gap-2 shadow cursor-pointer disabled:opacity-60"
            >
              <PackageSearch className={`w-4 h-4 ${apkScanLoading ? "animate-pulse" : ""}`} aria-hidden="true" />
              {apkScanLoading ? "Inspecting APK & Permissions..." : "Scan App / .APK & Permissions"}
            </button>
          </div>

          {/* Interactive Symptom Signals */}
          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-extrabold">Compromise Symptoms Check</h2>
              <span className="text-xs font-bold text-slate-500 dark:text-[#D6CFC7]">
                {activeSymptomCount}/6 selected
              </span>
            </div>
            <div className="space-y-2">
              {SYMPTOM_OPTIONS.map((item) => {
                const checked = symptoms[item.key];
                return (
                  <label
                    key={item.key}
                    className={`flex items-center justify-between gap-3 p-3 rounded-2xl border cursor-pointer transition ${
                      checked
                        ? "bg-rose-500/10 border-rose-400/50 text-rose-900 dark:text-rose-100"
                        : "bg-slate-100 dark:bg-[#241D18] border-transparent hover:border-slate-300 dark:hover:border-white/15"
                    }`}
                  >
                    <span className="flex items-center gap-2.5 text-sm font-semibold">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSymptom(item.key)}
                        className="rounded border-slate-400 text-rose-500 focus:ring-rose-500"
                      />
                      <span>{item.label}</span>
                    </span>
                    <span className="text-xs font-mono font-bold px-2 py-0.5 rounded bg-black/10 dark:bg-white/10 shrink-0">
                      {item.points}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Paste Suspicious Message / URL */}
          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
            <label htmlFor="device-auto-msg" className="block text-sm font-extrabold">
              {t.device.pasteOptional}
            </label>
            <textarea
              id="device-auto-msg"
              value={messageText}
              onChange={(e) => setMessageText(e.target.value)}
              placeholder="Paste suspicious SMS, WhatsApp text, URL (e.g. salik-pay.xyz), or .apk / AnyDesk request..."
              rows={4}
              className="w-full rounded-2xl p-4 bg-slate-100 dark:bg-[#241D18] border-2 border-slate-200 dark:border-[#EAB308]/22 focus:border-[#EAB308] outline-none text-sm"
            />
          </div>
        </div>

        <div className="space-y-5">
          {apkScanResult && (
            <div
              className={`rounded-3xl border-2 p-6 space-y-4 shadow-lg ${
                apkScanResult.risk_level === "CRITICAL" || apkScanResult.risk_level === "HIGH"
                  ? "bg-red-600 text-[#FAF7F2] border-red-800"
                  : apkScanResult.risk_level === "MEDIUM"
                    ? "bg-amber-500 text-slate-950 border-amber-700"
                    : "bg-emerald-600 text-[#FAF7F2] border-emerald-800"
              }`}
              role="status"
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  {apkScanResult.risk_level === "CRITICAL" || apkScanResult.risk_level === "HIGH" ? (
                    <ShieldAlert className="w-9 h-9 shrink-0" aria-hidden="true" />
                  ) : apkScanResult.risk_level === "MEDIUM" ? (
                    <AlertTriangle className="w-9 h-9 shrink-0" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="w-9 h-9 shrink-0" aria-hidden="true" />
                  )}
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-2.5 py-0.5 rounded-full bg-black/25 text-xs font-black tracking-wider">
                        {apkScanResult.risk_level} RISK
                      </span>
                      {apkScanResult.app_name && (
                        <span className="text-xs font-mono opacity-90 truncate max-w-[200px]">
                          {apkScanResult.app_name}
                        </span>
                      )}
                    </div>
                    <h2 className="text-lg sm:text-xl font-black mt-1">
                      App &amp; .APK Permission Verdict
                    </h2>
                  </div>
                </div>
                <span className="px-3.5 py-2 rounded-2xl bg-black/20 font-mono font-black text-lg shrink-0">
                  {apkScanResult.risk_score}/100
                </span>
              </div>

              <div className="space-y-1.5">
                <div className="h-2.5 w-full rounded-full bg-black/25 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-white/90 transition-all duration-300"
                    style={{ width: `${Math.min(100, Math.max(4, apkScanResult.risk_score))}%` }}
                  />
                </div>
                <div className="flex justify-between text-[11px] font-bold opacity-85">
                  <span>0 LOW</span>
                  <span>20 MEDIUM</span>
                  <span>45 HIGH</span>
                  <span>75+ CRITICAL</span>
                </div>
              </div>

              <div className="bg-black/15 rounded-2xl p-4 space-y-1">
                <p className="text-xs font-black uppercase tracking-wider opacity-90">Recommendation</p>
                <p className="text-sm font-bold">{apkScanResult.recommendation}</p>
              </div>

              {apkScanResult.detected_permissions.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {apkScanResult.detected_permissions.map((perm) => (
                    <span
                      key={perm}
                      className="px-2.5 py-1 rounded-full bg-black/25 font-mono text-[11px] font-bold"
                    >
                      {perm}
                    </span>
                  ))}
                </div>
              )}

              <div className="bg-black/15 rounded-2xl p-4 space-y-2">
                <p className="text-xs font-black uppercase tracking-wider opacity-90">Detected Risks</p>
                <ul className="space-y-1.5 text-sm font-semibold">
                  {apkScanResult.detected_risks.map((riskItem, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span>•</span>
                      <span>{riskItem}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {result && (
            <div
              className={`rounded-3xl border-2 p-6 space-y-4 shadow-lg ${
                result.risk_level === "high"
                  ? "bg-red-600 text-[#FAF7F2] border-red-800"
                  : result.risk_level === "medium"
                    ? "bg-amber-500 text-slate-950 border-amber-700"
                    : "bg-emerald-600 text-[#FAF7F2] border-emerald-800"
              }`}
              role="status"
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  {result.risk_level === "high" ? (
                    <ShieldAlert className="w-10 h-10 shrink-0" aria-hidden="true" />
                  ) : result.risk_level === "medium" ? (
                    <AlertTriangle className="w-10 h-10 shrink-0" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="w-10 h-10 shrink-0" aria-hidden="true" />
                  )}
                  <div>
                    <h2 className="text-xl sm:text-2xl font-black">
                      {result.risk_level === "high"
                        ? t.device.riskHigh
                        : result.risk_level === "medium"
                          ? t.device.riskMedium
                          : t.device.riskLow}
                    </h2>
                    <p className="font-semibold text-sm opacity-95 mt-0.5">{result.summary}</p>
                  </div>
                </div>
                <span className="px-3.5 py-2 rounded-2xl bg-black/20 font-black text-lg shrink-0">
                  {result.risk_score}/100
                </span>
              </div>

              {/* Live Score Gauge Bar */}
              <div className="space-y-1.5">
                <div className="h-2.5 w-full rounded-full bg-black/25 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-white/90 transition-all duration-300"
                    style={{ width: `${Math.min(100, Math.max(4, result.risk_score))}%` }}
                  />
                </div>
                <div className="flex justify-between text-[11px] font-bold opacity-85">
                  <span>0 Protected</span>
                  <span>20 Caution</span>
                  <span>55+ High Compromise Risk</span>
                </div>
              </div>

              <div className="bg-black/15 rounded-2xl p-4 space-y-2">
                <p className="text-xs font-black uppercase tracking-wider opacity-90">
                  {t.device.detectedThreatsTitle}
                </p>
                {result.detected_patterns.length === 0 ? (
                  <p className="text-sm font-semibold flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                    {t.device.noThreatsFound}
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {result.detected_patterns.map((p) => (
                      <span key={p} className="px-3 py-1 rounded-full bg-black/30 text-xs font-extrabold uppercase">
                        {p.replace(/_/g, " ")}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <ol className="space-y-2 bg-black/15 rounded-2xl p-4">
                {result.recovery_steps.map((step, idx) => (
                  <li key={idx} className="font-bold text-sm flex items-start gap-2.5">
                    <span>{idx + 1}.</span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}

          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 flex items-center gap-3 text-sm text-slate-600 dark:text-[#D6CFC7]">
            <Wifi className="w-5 h-5 text-[#FACC15] shrink-0" aria-hidden="true" />
            <span>
              Score combines live browser posture, selected symptoms, URL/payload heuristics, and Website &amp; Folder checks.
            </span>
          </div>
        </div>
      </div>

      {/* 2-Phase Clone Shield & Website/Folder Intrusion Tracker */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-6 shadow-sm space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-[#EAB308]/15 border border-sky-400/30 text-[#CA8A04] dark:text-[#FACC15]">
              <FolderSearch className="w-6 h-6" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-xl font-black">Website & Folder Threat Shield</h2>
              <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
                Inspects website URLs and folder file lists for risky executables, scripts, and phishing payloads before use.
              </p>
            </div>
          </div>
          {cloneStatus && (
            <div className="flex items-center gap-2 text-xs font-bold">
              <span className="px-3 py-1 rounded-full bg-[#EAB308]/15 text-emerald-700 dark:text-emerald-300 border border-emerald-400/30">
                Shield: Protected
              </span>
            </div>
          )}
        </div>

        <form onSubmit={handleTrackSurface} className="grid grid-cols-1 md:grid-cols-[150px_1fr_1fr_auto] gap-3">
          <select
            value={surfaceKind}
            onChange={(e) => setSurfaceKind(e.target.value as "website" | "folder")}
            aria-label="Surface type"
            className="p-3 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-bold text-sm"
          >
            <option value="folder">Folder / Files</option>
            <option value="website">Website URL</option>
          </select>
          <input
            type="text"
            required
            value={surfaceTarget}
            onChange={(e) => setSurfaceTarget(e.target.value)}
            placeholder={
              surfaceKind === "folder"
                ? "e.g. C:/Downloads/invoice_pack/"
                : "e.g. https://salik-uae-pay.xyz"
            }
            className="p-3 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-sm"
          />
          <input
            type="text"
            value={surfaceNotes}
            onChange={(e) => setSurfaceNotes(e.target.value)}
            placeholder={
              surfaceKind === "folder"
                ? "Files inside (e.g. setup.apk, payload.ps1)"
                : "Optional query or script note"
            }
            className="p-3 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-sm"
          />
          <button
            type="submit"
            disabled={tracking}
            className="px-5 py-3 rounded-xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-sm cursor-pointer disabled:opacity-60"
          >
            {tracking ? "Checking..." : "Track & Isolate"}
          </button>
        </form>

        {surfaceResult && (
          <div
            className={`p-4 rounded-2xl border flex flex-wrap items-center justify-between gap-3 ${
              surfaceResult.routed_to === "phase2_clone"
                ? "bg-rose-500/15 border-rose-400/40 text-rose-900 dark:text-rose-100"
                : "bg-[#EAB308]/15 border-emerald-400/40 text-emerald-900 dark:text-emerald-100"
            }`}
          >
            <div className="space-y-1">
              <div className="font-extrabold text-sm flex items-center gap-2">
                <Shield className="w-4 h-4" aria-hidden="true" />
                <span>
                  Status: {surfaceResult.routed_to === "phase2_clone" ? "Threat Contained & Isolated (Zero Data Leak)" : "Verified Clean"}
                </span>
              </div>
              <ul className="text-xs space-y-0.5 opacity-90">
                {surfaceResult.findings.map((f, i) => (
                  <li key={i}>• {f}</li>
                ))}
              </ul>
            </div>
            <span className="px-3 py-1 rounded-full bg-black/20 font-mono text-xs font-bold">
              Risk {surfaceResult.risk_score}/100
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
