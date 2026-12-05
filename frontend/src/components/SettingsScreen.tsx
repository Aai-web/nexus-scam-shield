import { useEffect, useState } from "react";
import { Download, History, LogIn, LogOut, Moon, Share, ShieldAlert, Smartphone, Sun, Trash2, Type } from "lucide-react";
import { api } from "../api";
import { usePwaInstall } from "../hooks/usePwaInstall";
import { LANGUAGES, type LangCode, type TranslationBundle } from "../i18n";
import type { HistoryItem, UserProfile } from "../types";
import { ResilienceProfileCard } from "./ResilienceProfileCard";

interface OfflineVault {
  title: string;
  emergency_contacts: { authority: string; channel: string }[];
  checklist: { sla: string; action: string }[];
}

interface SettingsScreenProps {
  t: TranslationBundle;
  lang: LangCode;
  onChangeLang: (l: LangCode) => void;
  darkMode: boolean;
  onToggleDark: () => void;
  largeText: boolean;
  onToggleLargeText: () => void;
  storeRawOptIn: boolean;
  onToggleStoreRaw: (v: boolean) => void;
  token: string | null;
  user: UserProfile | null;
  onOpenAuth: () => void;
  onLogout: () => void;
}

export function SettingsScreen({
  t,
  lang,
  onChangeLang,
  darkMode,
  onToggleDark,
  largeText,
  onToggleLargeText,
  storeRawOptIn,
  onToggleStoreRaw,
  token,
  user,
  onOpenAuth,
  onLogout,
}: SettingsScreenProps) {
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [offlineVault, setOfflineVault] = useState<OfflineVault | null>(null);
  const pwa = usePwaInstall();

  useEffect(() => {
    fetch("/offline-recovery.json")
      .then((r) => (r.ok ? (r.json() as Promise<OfflineVault>) : null))
      .then((data) => {
        if (data) setOfflineVault(data);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (token) {
      api.getHistory(token).then(setHistory).catch(() => {});
    } else {
      setHistory([]);
    }
  }, [token]);

  async function handleDeleteData() {
    if (!token) return;
    await api.deleteMyData(token);
    setHistory([]);
    setStatusMsg(t.settings.deleteConfirm);
  }

  return (
    <section className="space-y-6" aria-label={t.settings.title}>
      <h1 className="text-2xl sm:text-3xl font-black">{t.settings.title}</h1>

      {statusMsg && (
        <div className="p-4 rounded-2xl bg-emerald-100 dark:bg-emerald-900/40 text-emerald-900 dark:text-emerald-200 font-bold">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Clean Account Status Bar (Login/Register lives on its own dedicated page!) */}
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm flex flex-col justify-between gap-4">
          <div>
            <h2 className="text-xl font-extrabold">{t.settings.accountTitle}</h2>
            {user ? (
              <div className="mt-3">
                <p className="font-extrabold text-lg">{user.display_name}</p>
                <p className="text-sm text-slate-600 dark:text-[#D6CFC7]">{user.identifier}</p>
              </div>
            ) : (
              <p className="text-sm text-slate-600 dark:text-[#D6CFC7] mt-2">{t.home.signInBanner}</p>
            )}
          </div>

          {user ? (
            <button
              type="button"
              onClick={onLogout}
              className="self-start px-5 py-2.5 rounded-xl bg-slate-200 dark:bg-[#1A1512] font-bold flex items-center gap-2 cursor-pointer"
            >
              <LogOut className="w-4 h-4" aria-hidden="true" />
              {t.settings.logoutBtn}
            </button>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="self-start px-5 py-3 rounded-xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold flex items-center gap-2 cursor-pointer"
            >
              <LogIn className="w-4 h-4" aria-hidden="true" />
              {t.home.openAuthBtn}
            </button>
          )}
        </div>

        {/* Accessibility & Language */}
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-4">
          <h2 className="text-xl font-extrabold">{t.settings.accessibilityTitle}</h2>
          <div>
            <label className="block text-sm font-bold mb-2">{t.settings.languageLabel}</label>
            <div className="flex flex-wrap gap-2">
              {LANGUAGES.map((l) => (
                <button
                  key={l.code}
                  type="button"
                  onClick={() => onChangeLang(l.code)}
                  className={`px-3.5 py-2 rounded-xl font-bold border-2 cursor-pointer ${
                    lang === l.code
                      ? "bg-[#EAB308] text-[#0F0C0A] border-sky-600"
                      : "bg-slate-100 dark:bg-[#241D18] border-slate-300 dark:border-[#EAB308]/22"
                  }`}
                >
                  {l.native}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              onClick={onToggleDark}
              className="px-4 py-3 rounded-xl bg-slate-200 dark:bg-[#1A1512] font-bold flex items-center gap-2 cursor-pointer"
            >
              {darkMode ? <Sun className="w-5 h-5 text-amber-400" /> : <Moon className="w-5 h-5" />}
              {t.settings.darkMode}
            </button>
            <button
              type="button"
              onClick={onToggleLargeText}
              aria-pressed={largeText}
              className={`px-4 py-3 rounded-xl font-bold flex items-center gap-2 border-2 cursor-pointer ${
                largeText
                  ? "bg-[#EAB308] text-[#0F0C0A] border-sky-600"
                  : "bg-slate-200 dark:bg-[#1A1512] border-transparent"
              }`}
            >
              <Type className="w-5 h-5" aria-hidden="true" />
              {t.settings.largeText}
            </button>
          </div>

          <label className="flex items-center gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={storeRawOptIn}
              onChange={(e) => onToggleStoreRaw(e.target.checked)}
              className="w-5 h-5 accent-sky-600"
            />
            <span className="font-semibold text-sm">{t.settings.rawOptIn}</span>
          </label>
        </div>
      </div>

      {/* Privacy & Delete My Data */}
      {token && (
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border-2 border-rose-300 dark:border-rose-900 p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-xl font-extrabold text-rose-700 dark:text-rose-400">{t.settings.privacyTitle}</h2>
            <p className="text-sm text-slate-600 dark:text-[#D6CFC7]">{t.consent.point3}</p>
          </div>
          <button
            type="button"
            onClick={handleDeleteData}
            className="px-5 py-3.5 rounded-2xl bg-rose-600 hover:bg-rose-700 text-[#FAF7F2] font-extrabold flex items-center gap-2 cursor-pointer"
          >
            <Trash2 className="w-5 h-5" aria-hidden="true" />
            {t.settings.deleteBtn}
          </button>
        </div>
      )}

      {/* Mobile App (PWA) Install & Offline Recovery Card */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/25 p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-[#EAB308]/15 border border-[#EAB308]/35 text-[#FACC15] shrink-0">
              <Smartphone className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold">Install Mobile App (Standalone PWA)</h2>
              <p className="text-xs text-slate-600 dark:text-[#D6CFC7]">
                {pwa.isStandalone
                  ? "Running in Standalone Native App mode with offline UAE recovery checklist cached."
                  : pwa.isIos
                    ? "On iPhone/iPad Safari: tap Share → Add to Home Screen for standalone protection."
                    : "Install Nexus Scam Shield directly onto your phone or desktop home screen."}
              </p>
            </div>
          </div>

          {pwa.isStandalone ? (
            <span className="px-3 py-1.5 rounded-full bg-emerald-600 text-[#FAF7F2] text-xs font-extrabold">
              Installed (Standalone)
            </span>
          ) : pwa.canInstallPrompt ? (
            <button
              type="button"
              onClick={() => void pwa.triggerInstall()}
              className="min-h-[44px] px-4 py-2.5 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-xs inline-flex items-center gap-2 cursor-pointer"
            >
              <Download className="w-4 h-4" aria-hidden="true" />
              Install Mobile App
            </button>
          ) : (
            <span className="px-3 py-1.5 rounded-xl bg-[#241D18] border border-[#EAB308]/25 text-[11px] font-mono text-[#FDE68A] inline-flex items-center gap-1.5">
              <Share className="w-3.5 h-3.5 text-[#FACC15]" aria-hidden="true" />
              {pwa.isIos ? "Share → Add to Home Screen" : "Browser Menu → Install App"}
            </span>
          )}
        </div>

        {offlineVault && (
          <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-[#EAB308]/20 p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-extrabold text-[#CA8A04] dark:text-[#FACC15]">
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
              <span>{offlineVault.title}</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
              {offlineVault.checklist.map((c) => (
                <div key={c.sla} className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/15">
                  <span className="font-mono font-bold text-[#F97316] mr-1.5">[{c.sla}]</span>
                  <span className="text-slate-700 dark:text-[#D6CFC7]">{c.action}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Personal Cyber Resilience Profiler */}
      <ResilienceProfileCard token={token} />

      {/* History List */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
        <h2 className="text-xl font-extrabold flex items-center gap-2">
          <History className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
          {t.settings.historyTitle}
        </h2>
        {history.length === 0 ? (
          <p className="text-sm text-slate-500">No saved scans yet.</p>
        ) : (
          <div className="space-y-2.5">
            {history.map((item) => (
              <div
                key={item.id}
                className="p-3.5 rounded-2xl bg-slate-100 dark:bg-[#241D18] flex flex-wrap items-center justify-between gap-2"
              >
                <div>
                  <span
                    className={`inline-block px-2.5 py-0.5 rounded-full text-xs font-black uppercase mr-2 ${
                      item.verdict === "scam"
                        ? "bg-red-600 text-[#FAF7F2]"
                        : item.verdict === "suspicious"
                          ? "bg-amber-500 text-slate-950"
                          : "bg-emerald-600 text-[#FAF7F2]"
                    }`}
                  >
                    {item.verdict}
                  </span>
                  <span className="font-bold">
                    {item.scam_type !== "none" ? item.scam_type : item.scan_kind}
                    {item.impersonated_brand !== "none" ? ` • ${item.impersonated_brand}` : ""}
                  </span>
                  {item.raw_snippet && (
                    <p className="text-xs text-slate-600 dark:text-[#D6CFC7] mt-1">{item.raw_snippet}</p>
                  )}
                </div>
                <span className="font-mono text-xs font-bold">{item.risk_score}/100</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
