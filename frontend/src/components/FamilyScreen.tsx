import { useEffect, useState } from "react";
import {
  Bell,
  BellRing,
  CheckCircle2,
  KeyRound,
  Lock,
  LogIn,
  RefreshCw,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { api } from "../api";
import type { LangCode, TranslationBundle } from "../i18n";
import type {
  FamilyAlert,
  FamilyMember,
  FamilySafeWordChallengeResponse,
  FamilySafeWordVerifyResponse,
  QuarantinedIndicator,
} from "../types";
import { HowItWorksStrip } from "./HowItWorksStrip";
import { ResilienceProfileCard } from "./ResilienceProfileCard";

interface FamilyScreenProps {
  t: TranslationBundle;
  lang: LangCode;
  token: string | null;
  onOpenAuth: () => void;
  guardianMode: boolean;
  onToggleGuardianMode: (v: boolean) => void;
  quarantined: QuarantinedIndicator[];
  onClearQuarantine: () => void;
  onSimulateElderIntercept?: () => Promise<void>;
}

export function FamilyScreen({
  t,
  lang,
  token,
  onOpenAuth,
  guardianMode,
  onToggleGuardianMode,
  quarantined,
  onClearQuarantine,
  onSimulateElderIntercept,
}: FamilyScreenProps) {
  const [members, setMembers] = useState<FamilyMember[]>([]);
  const [alerts, setAlerts] = useState<FamilyAlert[]>([]);
  const [name, setName] = useState("");
  const [contact, setContact] = useState("");
  const [relation, setRelation] = useState("Mother");
  const [pushEnabled, setPushEnabled] = useState(
    typeof Notification !== "undefined" && Notification.permission === "granted"
  );
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [simulating, setSimulating] = useState(false);
  const [safeWordData, setSafeWordData] = useState<FamilySafeWordChallengeResponse | null>(null);
  const [callerClaim, setCallerClaim] = useState("Urgent hospital wire request claiming to be son/daughter");
  const [spokenResponse, setSpokenResponse] = useState("");
  const [verifyResult, setVerifyResult] = useState<FamilySafeWordVerifyResponse | null>(null);
  const [verifyingCaller, setVerifyingCaller] = useState(false);

  async function refreshSafeWord() {
    if (!token) return;
    try {
      const ch = await api.getFamilySafeWordChallenge(token);
      setSafeWordData(ch);
      setVerifyResult(null);
    } catch {
      // ignore if signed out
    }
  }

  async function handleVerifyCaller(overrideResponse?: string) {
    if (!token) return;
    const text = (overrideResponse ?? spokenResponse).trim();
    if (!text) return;
    setVerifyingCaller(true);
    try {
      const res = await api.verifyFamilySafeWord(
        token,
        text,
        callerClaim,
        safeWordData?.hmac_signature || ""
      );
      setVerifyResult(res);
      if (!res.verified && res.auto_alert_dispatched) {
        await refresh();
      }
    } finally {
      setVerifyingCaller(false);
    }
  }

  async function refresh() {
    if (!token) return;
    const [m, a] = await Promise.all([api.listFamily(token), api.listAlerts(token)]);
    setMembers(m);
    setAlerts(a);
  }

  useEffect(() => {
    refresh().catch(() => {});
    refreshSafeWord();
  }, [token]);

  async function handleInvite(e: React.FormEvent) {
    e.preventDefault();
    if (!token || !name.trim() || !contact.trim()) return;
    await api.inviteFamily(token, {
      member_name: name.trim(),
      contact_value: contact.trim(),
      relationship_label: relation.trim() || "Family",
    });
    setName("");
    setContact("");
    await refresh();
  }

  async function handleEnablePush() {
    if (!token) return;
    if (typeof Notification !== "undefined") {
      const perm = await Notification.requestPermission();
      setPushEnabled(perm === "granted");
    }
    await api.subscribePush(token, `https://webpush.local/subscription/${Date.now()}`);
    setStatusMsg(t.family.pushEnabled);
  }

  async function handleSendAlert() {
    if (!token) return;
    const alert = await api.sendFamilyAlert(token, {
      scam_type: "phishing_warning",
      verdict: "scam",
      risk_score: 90,
      language: lang,
    });
    setAlerts((prev) => [alert, ...prev]);
    if (typeof Notification !== "undefined" && Notification.permission === "granted") {
      new Notification("Nexus Scam Shield Alert", { body: alert.summary_text });
    }
    setStatusMsg(t.result.alertSent);
  }

  async function handleSimulateElder() {
    if (!onSimulateElderIntercept) return;
    setSimulating(true);
    try {
      await onSimulateElderIntercept();
      await refresh();
      setStatusMsg("Elder Guardian Mode auto-locked suspicious indicators and dispatched a Family Admin alert.");
    } finally {
      setSimulating(false);
    }
  }

  if (!token) {
    return (
      <section className="max-w-lg mx-auto rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-8 text-center shadow-sm space-y-5">
        <div className="w-14 h-14 mx-auto rounded-2xl bg-[#EAB308]/15 text-[#CA8A04] dark:text-[#FACC15] flex items-center justify-center">
          <Users className="w-8 h-8" aria-hidden="true" />
        </div>
        <div className="space-y-1.5">
          <h1 className="text-2xl font-black">{t.family.title}</h1>
          <p className="text-sm text-slate-600 dark:text-[#D6CFC7]">{t.family.signInNeeded}</p>
        </div>
        <button
          type="button"
          onClick={onOpenAuth}
          className="px-6 py-3.5 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold inline-flex items-center gap-2 shadow-lg cursor-pointer"
        >
          <LogIn className="w-5 h-5" aria-hidden="true" />
          {t.home.openAuthBtn}
        </button>
      </section>
    );
  }

  return (
    <section className="space-y-6" aria-label={t.family.title}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-black">{t.family.title}</h1>
          <p className="text-slate-600 dark:text-[#D6CFC7]">{t.family.subtitle}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handleEnablePush}
            className="px-4 py-3 rounded-2xl bg-slate-200 dark:bg-[#1A1512] font-bold flex items-center gap-2 cursor-pointer"
          >
            <Bell className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
            {pushEnabled ? t.family.pushEnabled : t.family.enablePushBtn}
          </button>
          <button
            type="button"
            onClick={handleSendAlert}
            className="px-4 py-3 rounded-2xl bg-rose-600 hover:bg-rose-700 text-[#FAF7F2] font-extrabold flex items-center gap-2 cursor-pointer"
          >
            <BellRing className="w-5 h-5" aria-hidden="true" />
            {t.family.sendTestAlert}
          </button>
        </div>
      </div>

      {/* New Feature 3: Autonomous Elder Guardian Mode Control & Auto-Quarantine */}
      <HowItWorksStrip
        toolTitle="Family & Elder Safe-Word Shield"
        step1="Generate a rotating Dynamic Safe-Word + PIN and share it privately with trusted relatives."
        step2="If a panicked caller asks for money, ask them for the Safe-Word; our verifier checks the HMAC handshake in 3 seconds."
        step3="Mismatches trigger an AI Voice-Clone Impostor alert across your Family Circle while Elder Guardian auto-locks risky links."
      />
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/35 p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-[#EAB308]/15 text-emerald-500 shrink-0">
              <ShieldCheck className="w-6 h-6" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold flex items-center gap-2">
                Elder Guardian Mode (Autonomous Auto-Lock &amp; Family Alert)
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-black uppercase ${
                    guardianMode ? "bg-emerald-600 text-[#FAF7F2]" : "bg-slate-600 text-[#FAF7F2]"
                  }`}
                >
                  {guardianMode ? "ACTIVE" : "OFF"}
                </span>
              </h2>
              <p className="text-xs text-slate-600 dark:text-[#D6CFC7] mt-0.5">
                When a protected senior encounters a High-Risk scam, the agent automatically locks links/numbers locally and dispatches a live Family Admin alert.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onToggleGuardianMode(!guardianMode)}
              className={`px-4 py-2.5 rounded-xl text-xs font-extrabold cursor-pointer ${
                guardianMode
                  ? "bg-emerald-600 text-[#FAF7F2]"
                  : "bg-slate-200 dark:bg-white/10 text-slate-800 dark:text-[#FAF7F2]"
              }`}
            >
              {guardianMode ? "Guardian Mode ON" : "Enable Guardian Mode"}
            </button>
            {onSimulateElderIntercept && (
              <button
                type="button"
                disabled={simulating}
                onClick={handleSimulateElder}
                className="px-4 py-2.5 rounded-xl bg-gradient-to-r from-rose-500 to-amber-500 text-[#FAF7F2] text-xs font-extrabold cursor-pointer disabled:opacity-50"
              >
                {simulating ? "Simulating..." : "1-Click Demo: Elder Scam Auto-Intercept"}
              </button>
            )}
          </div>
        </div>

        {/* Local Quarantined IOC Vault */}
        <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-extrabold uppercase tracking-wider text-rose-500 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              Auto-Quarantined Links &amp; Numbers ({quarantined.length})
            </span>
            {quarantined.length > 0 && (
              <button
                type="button"
                onClick={onClearQuarantine}
                className="text-[11px] font-bold text-slate-500 hover:text-rose-400 inline-flex items-center gap-1 cursor-pointer"
              >
                <Trash2 className="w-3 h-3" aria-hidden="true" />
                Clear Vault
              </button>
            )}
          </div>
          {quarantined.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
              No locked links or numbers yet. Enable Guardian Mode and scan a high-risk threat (or click Demo above) to see auto-quarantine in action.
            </p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {quarantined.map((q) => (
                <div
                  key={q.id}
                  className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-rose-400/30 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <p className="font-mono font-bold text-rose-500 truncate">{q.indicator}</p>
                    <p className="text-[10px] text-slate-500">
                      {q.scam_type.replace(/_/g, " ")} • Risk {q.risk_score}/100
                    </p>
                  </div>
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-600 text-[#FAF7F2] text-[10px] font-bold shrink-0">
                    <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                    LOCKED
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {statusMsg && (
        <div className="p-3.5 rounded-2xl bg-emerald-100 dark:bg-emerald-900/40 text-emerald-900 dark:text-emerald-200 font-bold">
          {statusMsg}
        </div>
      )}

      {/* Anti-Voice-Clone Dynamic Family Safe-Word Handshake */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/30 p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-[#EAB308]/15 text-[#FACC15] shrink-0">
              <KeyRound className="w-6 h-6" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold flex flex-wrap items-center gap-2">
                Anti-Voice-Clone &ldquo;Dynamic Family Safe-Word&rdquo; Handshake
                {safeWordData && (
                  <span className="px-2.5 py-0.5 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/30 font-mono text-[10px] text-[#FACC15]">
                    {safeWordData.zero_knowledge_token}
                  </span>
                )}
              </h2>
              <p className="text-xs text-slate-600 dark:text-[#D6CFC7] mt-0.5">
                Zero-knowledge rotating family verification code to defeat AI voice-cloning emergency scams in 3 seconds.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={refreshSafeWord}
            className="px-3.5 py-2 rounded-xl bg-[#EAB308]/15 hover:bg-[#EAB308]/25 border border-[#EAB308]/30 text-[#CA8A04] dark:text-[#FACC15] text-xs font-extrabold inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            One-Tap Challenge Code
          </button>
        </div>

        {safeWordData && (
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-center font-mono">
            <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
              <div className="text-[10px] text-slate-500 uppercase">Active Safe-Word</div>
              <div className="text-xl font-black text-[#FACC15] mt-0.5">{safeWordData.safe_word}</div>
            </div>
            <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
              <div className="text-[10px] text-slate-500 uppercase">6-Digit Backup PIN</div>
              <div className="text-xl font-black text-[#FACC15] mt-0.5">{safeWordData.six_digit_pin}</div>
            </div>
            <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
              <div className="text-[10px] text-slate-500 uppercase">Zero-Knowledge Window</div>
              <div className="text-xl font-black text-emerald-400 mt-0.5">{safeWordData.expires_in_seconds}s</div>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <input
            type="text"
            value={callerClaim}
            onChange={(e) => setCallerClaim(e.target.value)}
            placeholder="Caller claim context"
            className="p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22"
          />
          <div className="flex gap-2">
            <input
              type="text"
              value={spokenResponse}
              onChange={(e) => setSpokenResponse(e.target.value)}
              placeholder="Enter word or PIN caller spoke..."
              className="flex-1 p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono"
            />
            <button
              type="button"
              disabled={verifyingCaller || !spokenResponse.trim()}
              onClick={() => handleVerifyCaller()}
              className="px-4 py-2 rounded-xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold cursor-pointer disabled:opacity-50"
            >
              Verify
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {safeWordData && (
            <button
              type="button"
              onClick={() => {
                setSpokenResponse(safeWordData.safe_word);
                handleVerifyCaller(safeWordData.safe_word);
              }}
              className="px-3 py-1.5 rounded-lg bg-[#EAB308]/15 border border-[#EAB308]/35 text-emerald-700 dark:text-emerald-200 text-[11px] font-bold cursor-pointer"
            >
              1-Click Demo: Authentic Family Reply ({safeWordData.safe_word})
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setSpokenResponse("WRONG_CODE_999");
              handleVerifyCaller("WRONG_CODE_999");
            }}
            className="px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-200 text-[11px] font-bold cursor-pointer"
          >
            1-Click Demo: AI Voice Clone Wrong Guess
          </button>
        </div>

        {verifyResult && (
          <div
            className={`p-3.5 rounded-2xl border-2 text-xs font-bold flex items-center gap-2.5 ${
              verifyResult.verified
                ? "bg-[#EAB308]/15 border-[#EAB308]/45 text-emerald-700 dark:text-emerald-300"
                : "bg-rose-500/15 border-rose-400/45 text-rose-700 dark:text-rose-200"
            }`}
            role="status"
          >
            {verifyResult.verified ? (
              <CheckCircle2 className="w-5 h-5 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldAlert className="w-5 h-5 shrink-0" aria-hidden="true" />
            )}
            <div>
              <div className="uppercase font-black">{verifyResult.status_label.replace(/_/g, " ")}</div>
              <div>{verifyResult.message}</div>
              {verifyResult.auto_alert_dispatched && (
                <div className="mt-1 font-mono text-[11px] text-rose-400">
                  ✓ Emergency Family Alert #{verifyResult.alert_id} auto-dispatched to Family Circle!
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      <form
        onSubmit={handleInvite}
        className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-4"
      >
        <h2 className="text-xl font-extrabold flex items-center gap-2">
          <UserPlus className="w-6 h-6 text-[#FACC15]" aria-hidden="true" />
          {t.family.inviteTitle}
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t.family.namePlaceholder}
            className="p-3.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22"
          />
          <input
            type="text"
            required
            value={contact}
            onChange={(e) => setContact(e.target.value)}
            placeholder={t.family.contactPlaceholder}
            className="p-3.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22"
          />
          <input
            type="text"
            value={relation}
            onChange={(e) => setRelation(e.target.value)}
            placeholder={t.family.relationPlaceholder}
            className="p-3.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22"
          />
        </div>
        <button
          type="submit"
          className="px-6 py-3.5 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold cursor-pointer"
        >
          {t.family.inviteBtn}
        </button>
      </form>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
          <h2 className="text-xl font-extrabold">{t.family.membersTitle}</h2>
          {members.length === 0 ? (
            <p className="text-slate-500 text-sm">No members yet.</p>
          ) : (
            members.map((m) => (
              <div
                key={m.id}
                className="p-3.5 rounded-2xl bg-slate-100 dark:bg-[#241D18] flex items-center justify-between"
              >
                <div>
                  <p className="font-extrabold">{m.member_name}</p>
                  <p className="text-xs text-slate-600 dark:text-[#D6CFC7]">
                    {m.relationship_label} • {m.contact_value}
                  </p>
                </div>
                <span className="px-3 py-1 rounded-full text-xs font-bold bg-emerald-600 text-[#FAF7F2]">
                  {m.status}
                </span>
              </div>
            ))
          )}
        </div>

        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
          <h2 className="text-xl font-extrabold">{t.family.alertsTitle}</h2>
          {alerts.length === 0 ? (
            <p className="text-slate-500 text-sm">No alerts sent yet.</p>
          ) : (
            alerts.map((a) => (
              <div key={a.id} className="p-3.5 rounded-2xl bg-slate-100 dark:bg-[#241D18] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-extrabold text-rose-600 dark:text-rose-400 uppercase text-sm">
                    {a.scam_type} ({a.risk_score}/100)
                  </span>
                  <a
                    href={a.whatsapp_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-bold px-2.5 py-1 rounded-lg bg-emerald-600 text-[#FAF7F2]"
                  >
                    <Share2 className="w-3.5 h-3.5" aria-hidden="true" />
                    WhatsApp
                  </a>
                </div>
                <p className="text-sm">{a.summary_text}</p>
              </div>
            ))
          )}
        </div>
      </div>
      {/* Personal Cyber Resilience Profiler */}
      <ResilienceProfileCard token={token} />
    </section>
  );
}
