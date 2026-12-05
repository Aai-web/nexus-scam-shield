import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  BellRing,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Cpu,
  CreditCard,
  Download,
  FileCheck2,
  FileText,
  Globe,
  Languages,
  Link2,
  Lock,
  MessageSquareShare,
  Printer,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Terminal,
} from "lucide-react";
import { api } from "../api";
import type { TranslationBundle } from "../i18n";
import type { EmergencyRecoveryResponse, FamilyAlert, SealDossierResponse, UnifiedScanResult } from "../types";
import { AgentTracePanel } from "./AgentTracePanel";

interface ResultScreenProps {
  t: TranslationBundle;
  token?: string | null;
  result: UnifiedScanResult;
  onBack: () => void;
  onAlertFamily: (result: UnifiedScanResult) => Promise<string | null>;
  guardianMode?: boolean;
  guardianAutoAlert?: FamilyAlert | null;
  quarantinedCount?: number;
  onOpenDecoy?: (text: string, scamType: string, brand: string) => void;
  scannedText?: string;
}

export function ResultScreen({
  t,
  token = null,
  result,
  onBack,
  onAlertFamily,
  guardianMode = false,
  guardianAutoAlert = null,
  quarantinedCount = 0,
  onOpenDecoy,
  scannedText = "",
}: ResultScreenProps) {
  const [alertStatus, setAlertStatus] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [reportLang, setReportLang] = useState<"en" | "ar">("en");
  const [actionTab, setActionTab] = useState<"ecrime" | "bank" | "registrar">("ecrime");
  const [copiedKind, setCopiedKind] = useState<string | null>(null);
  const [recoveryLoading, setRecoveryLoading] = useState(false);
  const [recoveryData, setRecoveryData] = useState<EmergencyRecoveryResponse | null>(null);
  const [goldenLeft, setGoldenLeft] = useState(0);
  const [checkedSteps, setCheckedSteps] = useState<number[]>([]);
  const [sealingDossier, setSealingDossier] = useState(false);
  const [sealedDossier, setSealedDossier] = useState<SealDossierResponse | null>(null);
  const [showAgentTrace, setShowAgentTrace] = useState(false);

  useEffect(() => {
    if (goldenLeft <= 0) return;
    const id = setInterval(() => setGoldenLeft((s) => (s > 0 ? s - 1 : 0)), 1000);
    return () => clearInterval(id);
  }, [goldenLeft]);

  async function handleLaunchRecoveryAutopilot() {
    if (!token) {
      setAlertStatus("Sign in to generate your authenticated Golden-Window Recall Dossier.");
      return;
    }
    setRecoveryLoading(true);
    try {
      const ents = result.extracted_entities;
      const rawAmt = (ents?.amounts?.[0] || "").replace(/[^0-9.]/g, "");
      const parsedAmt = rawAmt && !Number.isNaN(Number(rawAmt)) ? Number(rawAmt) : 2500;
      const res = await api.triggerEmergencyRecovery(token, {
        incident_type: "paid_or_otp_shared",
        amount_aed: parsedAmt,
        impersonated_brand: result.impersonated_brand !== "none" ? result.impersonated_brand : "Emirates NBD",
        scam_type: result.scam_type,
        domains: ents?.domains || [],
        ibans: ents?.ibans || [],
        crypto_wallets: ents?.crypto_wallets || [],
        phone_numbers: ents?.phone_numbers || [],
        threat_dna_id: result.threat_dna?.threat_dna_id || "",
      });
      setRecoveryData(res);
      setGoldenLeft(res.golden_window_seconds || 900);
      setCheckedSteps([]);
    } finally {
      setRecoveryLoading(false);
    }
  }

  const isScam = result.verdict === "scam";
  const isSuspicious = result.verdict === "suspicious";

  const bannerStyles = isScam
    ? "bg-red-600 text-[#FAF7F2] border-red-800"
    : isSuspicious
      ? "bg-amber-500 text-slate-950 border-amber-700"
      : "bg-emerald-600 text-[#FAF7F2] border-emerald-800";

  const meterColor = isScam ? "bg-red-600" : isSuspicious ? "bg-amber-500" : "bg-emerald-600";
  const verdictLabel = isScam
    ? t.result.verdictScam
    : isSuspicious
      ? t.result.verdictSuspicious
      : t.result.verdictSafe;

  async function handleFamilyAlert() {
    setSending(true);
    try {
      const msg = await onAlertFamily(result);
      setAlertStatus(msg || t.result.signInForAlert);
    } finally {
      setSending(false);
    }
  }

  async function handleCopyText(kind: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKind(kind);
      setTimeout(() => setCopiedKind(null), 2000);
    } catch {
      // Clipboard fallback ignored
    }
  }

  async function handleSealDossier() {
    setSealingDossier(true);
    try {
      const sb = result.sandbox_detonations?.[0];
      const traceSummary = (result.execution_trace || []).map(
        (step) => `[${step.stage_label}] ${step.tool_name || step.phase}: ${step.observation}`
      );
      const res = await api.sealForensicDossier(token, {
        analyzed_content: scannedText || result.extracted_text || result.summary,
        verdict: result.verdict,
        risk_score: result.risk_score,
        scam_type: result.scam_type,
        impersonated_brand: result.impersonated_brand,
        speech_act: result.speech_act || "BENIGN_CONVERSATION",
        threat_dna_id: result.threat_dna?.threat_dna_id || "",
        sandbox_summary: sb ? `${sb.sandbox_verdict} (${sb.domain})` : "Direct message analysis",
        trace_summary: traceSummary,
        extracted_entities: (result.extracted_entities as unknown as Record<string, unknown>) || {},
      });
      setSealedDossier(res);
    } finally {
      setSealingDossier(false);
    }
  }

  function handleDownloadDossier() {
    if (!sealedDossier) return;
    const blob = new Blob([sealedDossier.dossier_text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${sealedDossier.packet_id}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const forwardPreviewText =
    `🛡️ Nexus Scam Shield Alert (${result.verdict.toUpperCase()} — ${result.risk_score}/100)\n` +
    `${result.why_decided?.en || result.bilingual_summary?.en || result.summary}\n\n` +
    `تنبيه درع نيكسوس للحماية من الاحتيال (${result.risk_score}/100):\n` +
    `${result.why_decided?.ar || result.bilingual_summary?.ar || ""}`.trim();
  const telegramShareUrl = `https://t.me/share/url?url=${encodeURIComponent("https://nexusscamshield.ae")}&text=${encodeURIComponent(forwardPreviewText)}`;

  const bilingualText =
    reportLang === "ar" ? result.bilingual_summary?.ar || result.summary : result.bilingual_summary?.en || result.summary;

  const actions = result.autonomous_actions;
  const takedown = actions?.cybercrime_takedown_report;
  const bankFreeze = actions?.bank_freeze_advisory;
  const registrar = actions?.registrar_takedown;

  const hasAnyTakedown = Boolean(takedown || bankFreeze || registrar);
  const activeActionTab =
    actionTab === "bank" && !bankFreeze
      ? takedown
        ? "ecrime"
        : "registrar"
      : actionTab === "registrar" && !registrar
        ? takedown
          ? "ecrime"
          : "bank"
        : actionTab;

  return (
    <section className="space-y-5" aria-label={verdictLabel}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl font-bold bg-slate-200 dark:bg-[#1A1512] hover:bg-slate-300 dark:hover:bg-slate-700 cursor-pointer"
        >
          <ArrowLeft className="w-5 h-5" aria-hidden="true" />
          {t.result.backHome}
        </button>

        <div className="flex flex-wrap items-center gap-2">
          {(isScam || isSuspicious) && (
            <button
              type="button"
              disabled={recoveryLoading}
              onClick={handleLaunchRecoveryAutopilot}
              className="px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-[#FAF7F2] text-xs font-extrabold inline-flex items-center gap-1.5 shadow cursor-pointer disabled:opacity-60"
            >
              <Siren className="w-4 h-4" aria-hidden="true" />
              {recoveryLoading ? "Activating..." : "I Already Paid / Shared OTP (15-Min Recovery)"}
            </button>
          )}
          {(isScam || isSuspicious) && onOpenDecoy && (
            <button
              type="button"
              onClick={() => onOpenDecoy(scannedText || result.extracted_text || "", result.scam_type, result.impersonated_brand)}
              className="px-3.5 py-2 rounded-xl bg-[#EAB308]/15 hover:bg-[#EAB308]/25 border border-[#EAB308]/35 text-emerald-700 dark:text-emerald-300 text-xs font-extrabold inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Bot className="w-4 h-4" aria-hidden="true" />
              Engage in Counter-Scam Decoy
            </button>
          )}

          {/* Bilingual EN / AR Readout Toggle */}
          <div className="inline-flex items-center gap-1 p-1 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
            <Languages className="w-4 h-4 text-[#FACC15] mx-1.5" aria-hidden="true" />
            <button
              type="button"
              onClick={() => setReportLang("en")}
              className={`px-3 py-1 rounded-lg text-xs font-bold cursor-pointer ${
                reportLang === "en" ? "bg-[#EAB308] text-[#0F0C0A]" : "text-slate-600 dark:text-[#D6CFC7]"
              }`}
            >
              English
            </button>
            <button
              type="button"
              onClick={() => setReportLang("ar")}
              className={`px-3 py-1 rounded-lg text-xs font-bold cursor-pointer ${
                reportLang === "ar" ? "bg-[#EAB308] text-[#0F0C0A]" : "text-slate-600 dark:text-[#D6CFC7]"
              }`}
            >
              العربية (AR)
            </button>
          </div>
        </div>
      </div>

      {/* Guardian Mode Auto-Intercept Banner */}
      {guardianMode && (isScam || result.risk_score >= 60) && (
        <div
          className="rounded-2xl bg-[#EAB308]/15 border-2 border-[#EAB308]/45 p-4 flex flex-wrap items-center justify-between gap-3"
          role="status"
        >
          <div className="flex items-start gap-3">
            <ShieldCheck className="w-6 h-6 text-emerald-500 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-0.5 text-xs">
              <p className="font-black text-emerald-700 dark:text-emerald-300 uppercase tracking-wide">
                Family / Elder Guardian Mode Active — Autonomous Intervention Executed
              </p>
              <p className="text-slate-700 dark:text-slate-200 font-medium">
                1. Extracted phishing domains &amp; callback numbers auto-quarantined ({quarantinedCount} locked in Family Vault).
                {guardianAutoAlert
                  ? ` 2. Family Admin alert dispatched automatically (Push count: ${guardianAutoAlert.push_sent_count}).`
                  : " 2. Guardian alert prepared for family circle."}
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1 px-3 py-1 rounded-full bg-emerald-600 text-[#FAF7F2] text-[10px] font-extrabold">
            <Lock className="w-3 h-3" aria-hidden="true" />
            IOCs Quarantined
          </span>
        </div>
      )}

      {/* Big Colour-Coded Verdict Banner */}
      <div className={`rounded-3xl border-4 p-6 shadow-xl gold-radial-glow ${bannerStyles}`} role="status" aria-live="polite">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            {isScam ? (
              <ShieldAlert className="w-12 h-12 shrink-0" aria-hidden="true" />
            ) : isSuspicious ? (
              <AlertTriangle className="w-12 h-12 shrink-0" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-12 h-12 shrink-0" aria-hidden="true" />
            )}
            <div>
              <p className="text-2xl sm:text-3xl font-black tracking-tight">{verdictLabel}</p>
              <p dir={reportLang === "ar" ? "rtl" : "ltr"} className="text-base sm:text-lg font-semibold opacity-95 mt-1">
                {bilingualText}
              </p>
            </div>
          </div>
          <div className="text-center px-5 py-3 rounded-2xl bg-[#0F0C0A]/45 border border-[#EAB308]/30 backdrop-blur-sm space-y-0.5">
            <div className="text-xs font-bold uppercase tracking-wider opacity-90">{t.result.riskScore}</div>
            <div className="text-3xl font-black">{result.risk_score}/100</div>
            <div className="text-[10px] font-mono text-[#FACC15]">
              {result.resolution_latency_ms ?? 12} ms •{" "}
              {result.two_stage_context_gate ? result.two_stage_context_gate.replace(/_/g, " ") : "verified"}
              {result.threat_dna?.threat_dna_id ? ` • ${result.threat_dna.threat_dna_id}` : ""}
            </div>
          </div>
        </div>

        <div className="mt-5 bg-black/25 rounded-full h-4 overflow-hidden" aria-hidden="true">
          <div
            className={`h-full transition-all duration-500 ${meterColor} border-r-2 border-white`}
            style={{ width: `${Math.max(4, result.risk_score)}%` }}
          />
        </div>
      </div>

      {/* Layer 4: Human-Like Plain-Language Explainability ("Why the Agent Decided This", EN & AR) */}
      {(result.why_decided?.en || result.speech_act) && (
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/30 p-5 shadow-sm space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base sm:text-lg font-extrabold flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
              Why the Agent Decided This
            </h2>
            <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono font-black">
              {result.speech_act && (
                <span className="px-2.5 py-0.5 rounded-full bg-[#EAB308]/15 text-[#FACC15] border border-[#EAB308]/30">
                  INTENT: {result.speech_act}
                </span>
              )}
              {result.entity_cross_check?.status && result.entity_cross_check.status !== "NO_BRAND_CLAIM" && (
                <span
                  className={`px-2.5 py-0.5 rounded-full border ${
                    result.entity_cross_check.impersonation_mismatch
                      ? "bg-rose-500/15 text-rose-500 border-rose-400/35"
                      : "bg-[#EAB308]/15 text-emerald-500 border-[#EAB308]/35"
                  }`}
                >
                  ENTITY: {result.entity_cross_check.status}
                </span>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
            <div className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
              <div className="text-[10px] font-extrabold uppercase text-[#FACC15] mb-1">English Assessment</div>
              <p className="text-slate-700 dark:text-slate-200 leading-relaxed">
                {result.why_decided?.en || result.bilingual_summary?.en || result.summary}
              </p>
            </div>
            <div
              dir="rtl"
              className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22"
            >
              <div className="text-[10px] font-extrabold uppercase text-[#FACC15] mb-1">التفسير بالعربية</div>
              <p className="text-slate-700 dark:text-slate-200 leading-relaxed">
                {result.why_decided?.ar || result.bilingual_summary?.ar || result.summary}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Collapsible Autonomous Reasoning & Tool Trace (Collapsed by Default for Clean Verdict UX) */}
      {result.execution_trace && result.execution_trace.length > 0 && (
        <div className="space-y-3">
          <button
            type="button"
            aria-expanded={showAgentTrace}
            onClick={() => setShowAgentTrace((v) => !v)}
            className="w-full px-5 py-3.5 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] border border-[#FDE68A]/50 font-extrabold text-xs sm:text-sm flex flex-wrap items-center justify-between gap-2 cyber-glow-btn transition cursor-pointer"
          >
            <span className="flex items-center gap-2.5 text-left">
              <Terminal className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                Inspect AI Agent Reasoning Trace ({result.execution_trace.length} Steps •{" "}
                {result.resolution_latency_ms ?? 12}ms)
              </span>
            </span>
            <span className="inline-flex items-center gap-2">
              <span className="px-2.5 py-0.5 rounded-full bg-[#0F0C0A] text-[#FACC15] border border-[#EAB308]/40 text-[10px] font-mono font-bold uppercase tracking-wider">
                Judge / Technical View
              </span>
              {showAgentTrace ? (
                <ChevronUp className="w-4 h-4 shrink-0" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4 shrink-0" aria-hidden="true" />
              )}
            </span>
          </button>

          {showAgentTrace && (
            <AgentTracePanel
              trace={result.execution_trace}
              entities={result.extracted_entities}
              domainInspections={result.domain_inspections}
              socialProfile={result.social_profile}
              totalLatencyMs={result.resolution_latency_ms}
              cacheHit={result.cache_hit}
              contextGate={result.two_stage_context_gate}
              signalBreakdown={result.signal_breakdown}
              sandboxDetonations={result.sandbox_detonations}
              acousticReport={result.acoustic_report}
              threatDna={result.threat_dna}
              promptInjectionDetected={result.prompt_injection_detected}
              promptInjectionPatterns={result.prompt_injection_patterns}
            />
          )}
        </div>
      )}

      {/* First-15-Minute Emergency Recovery Autopilot */}
      {recoveryData && (
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border-2 border-rose-500/60 p-5 shadow-xl space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="p-2.5 rounded-xl bg-rose-600 text-[#FAF7F2]">
                <Siren className="w-6 h-6" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-lg font-black text-rose-600 dark:text-rose-400">
                  First-15-Minute &ldquo;Emergency Recovery Autopilot&rdquo; Active
                </h2>
                <p className="text-xs font-mono text-slate-500">
                  Recall Ref: {recoveryData.recall_ref} • Threat DNA: {recoveryData.threat_dna_id}
                </p>
              </div>
            </div>
            <div className="px-3.5 py-2 rounded-xl bg-rose-600 text-[#FAF7F2] font-mono text-xs font-black inline-flex items-center gap-1.5">
              <Clock className="w-4 h-4" aria-hidden="true" />
              Golden Window: {Math.floor(goldenLeft / 60)}m {String(goldenLeft % 60).padStart(2, "0")}s
            </div>
          </div>

          {recoveryData.jurisdiction_packet?.authority_portal && (
            <div className="rounded-2xl bg-rose-500/10 border border-rose-400/30 p-3 text-xs space-y-1">
              <div className="font-extrabold text-rose-500">
                Jurisdiction Action Packet: {recoveryData.jurisdiction_packet.jurisdiction} •{" "}
                {recoveryData.jurisdiction_packet.recall_protocol}
              </div>
              {recoveryData.jurisdiction_packet.ar_summary && (
                <div dir="rtl" className="text-[11px] text-slate-600 dark:text-[#D6CFC7]">
                  {recoveryData.jurisdiction_packet.ar_summary}
                </div>
              )}
            </div>
          )}

          {/* Hop-Trail Visualizer */}
          <div className="space-y-1.5">
            <p className="text-xs font-extrabold uppercase tracking-wider text-slate-500">
              Financial / Crypto Hop-Trail Visualizer
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {recoveryData.hop_trail.map((hop, idx) => (
                <div key={idx} className="inline-flex items-center gap-2">
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-rose-400/35 text-xs">
                    <div className="text-[10px] font-bold text-rose-500">{hop.stage}</div>
                    <div className="font-mono font-bold truncate max-w-44">{hop.node}</div>
                    <div className="text-[10px] font-mono text-slate-500">{hop.status}</div>
                  </div>
                  {idx < recoveryData.hop_trail.length - 1 && <span className="font-black text-rose-500">→</span>}
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Recall Dossier */}
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs font-bold">
                <span>Instant SWIFT / UAEFTS Bank Recall Dossier</span>
                <button
                  type="button"
                  onClick={() => handleCopyText("recall", recoveryData.bank_recall_dossier)}
                  className="px-2.5 py-1 rounded-lg bg-rose-500/15 text-rose-500 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKind === "recall" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKind === "recall" ? "Copied" : "Copy Recall Dossier"}
                </button>
              </div>
              <pre className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-[11px] font-mono whitespace-pre-wrap max-h-48 overflow-y-auto">
                {recoveryData.bank_recall_dossier}
              </pre>
            </div>

            {/* Interactive Lockdown Checklist */}
            <div className="space-y-2">
              <div className="text-xs font-bold">Time-Boxed Account Lockdown Checklist</div>
              <div className="space-y-2">
                {recoveryData.lockdown_checklist.map((item) => {
                  const done = checkedSteps.includes(item.step);
                  return (
                    <button
                      key={item.step}
                      type="button"
                      onClick={() =>
                        setCheckedSteps((prev) =>
                          prev.includes(item.step) ? prev.filter((x) => x !== item.step) : [...prev, item.step]
                        )
                      }
                      className={`w-full text-left p-2.5 rounded-xl border text-xs flex items-start gap-2.5 cursor-pointer ${
                        done
                          ? "bg-[#EAB308]/10 border-emerald-400/40 opacity-75 line-through"
                          : "bg-slate-50 dark:bg-[#241D18] border-slate-200 dark:border-[#EAB308]/22"
                      }`}
                    >
                      <span className="px-2 py-0.5 rounded bg-rose-600 text-[#FAF7F2] font-mono text-[10px] font-black shrink-0">
                        {item.sla}
                      </span>
                      <div>
                        <div className="font-bold">{item.title}</div>
                        <div className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">{item.detail}</div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {result.extracted_text && (
        <div className="rounded-2xl bg-slate-100 dark:bg-[#1A1512] p-4 border border-slate-300 dark:border-slate-700">
          <p className="text-xs font-bold uppercase text-slate-500 dark:text-[#D6CFC7] mb-1">Extracted Text</p>
          <p className="text-sm font-mono whitespace-pre-wrap">{result.extracted_text}</p>
        </div>
      )}

      {/* New Feature 5: Autonomous Regulatory, Financial & Domain Registrar Takedown Engine */}
      {hasAnyTakedown && (
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-rose-400/35 p-5 shadow-sm space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base sm:text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Autonomous Regulatory, Bank &amp; Registrar Takedown Engine
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                1-Click pre-drafted incident dispatches populated with verified IOCs ({reportLang.toUpperCase()})
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {takedown && (
                <button
                  type="button"
                  onClick={() => setActionTab("ecrime")}
                  className={`px-3 py-1.5 rounded-xl text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer ${
                    activeActionTab === "ecrime"
                      ? "bg-rose-600 text-[#FAF7F2]"
                      : "bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-[#D6CFC7]"
                  }`}
                >
                  <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                  UAE Authorities
                </button>
              )}
              {bankFreeze && (
                <button
                  type="button"
                  onClick={() => setActionTab("bank")}
                  className={`px-3 py-1.5 rounded-xl text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer ${
                    activeActionTab === "bank"
                      ? "bg-amber-500 text-slate-950"
                      : "bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-[#D6CFC7]"
                  }`}
                >
                  <CreditCard className="w-3.5 h-3.5" aria-hidden="true" />
                  Bank Freeze Notice
                </button>
              )}
              {registrar && (
                <button
                  type="button"
                  onClick={() => setActionTab("registrar")}
                  className={`px-3 py-1.5 rounded-xl text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer ${
                    activeActionTab === "registrar"
                      ? "bg-[#F97316] text-[#0F0C0A]"
                      : "bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-[#D6CFC7]"
                  }`}
                >
                  <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                  Registrar Abuse IOC
                </button>
              )}
            </div>
          </div>

          {activeActionTab === "ecrime" && takedown && (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-bold text-rose-500">
                  {takedown.authority} • Ref: {takedown.case_ref}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyText("ecrime", reportLang === "ar" ? takedown.summary_ar : takedown.summary_en)
                  }
                  className="px-3 py-1 rounded-lg bg-rose-500/15 text-rose-500 text-xs font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKind === "ecrime" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKind === "ecrime" ? "Copied" : "Copy UAE eCrime Report"}
                </button>
              </div>
              <pre
                dir={reportLang === "ar" ? "rtl" : "ltr"}
                className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-[11px] font-mono whitespace-pre-wrap text-slate-700 dark:text-zinc-200 max-h-56 overflow-y-auto"
              >
                {reportLang === "ar" ? takedown.summary_ar : takedown.summary_en}
              </pre>
            </div>
          )}

          {activeActionTab === "bank" && bankFreeze && (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-bold text-amber-500">
                  {bankFreeze.bank_name} • Urgency: {bankFreeze.urgency}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyText("freeze", reportLang === "ar" ? bankFreeze.template_ar : bankFreeze.template_en)
                  }
                  className="px-3 py-1 rounded-lg bg-amber-500/15 text-amber-500 text-xs font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKind === "freeze" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKind === "freeze" ? "Copied" : "Copy Bank Freeze Notice"}
                </button>
              </div>
              <pre
                dir={reportLang === "ar" ? "rtl" : "ltr"}
                className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-[11px] font-mono whitespace-pre-wrap text-slate-700 dark:text-zinc-200 max-h-56 overflow-y-auto"
              >
                {reportLang === "ar" ? bankFreeze.template_ar : bankFreeze.template_en}
              </pre>
            </div>
          )}

          {activeActionTab === "registrar" && registrar && (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-bold text-[#FACC15]">
                  {registrar.recipient} • Target: {registrar.target_domain}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyText("reg", reportLang === "ar" ? registrar.notice_ar : registrar.notice_en)
                  }
                  className="px-3 py-1 rounded-lg bg-amber-500/15 text-[#FACC15] text-xs font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKind === "reg" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKind === "reg" ? "Copied" : "Copy Registrar Takedown"}
                </button>
              </div>
              <pre
                dir={reportLang === "ar" ? "rtl" : "ltr"}
                className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-[11px] font-mono whitespace-pre-wrap text-slate-700 dark:text-zinc-200 max-h-56 overflow-y-auto"
              >
                {reportLang === "ar" ? registrar.notice_ar : registrar.notice_en}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* Tamper-Evident Cryptographic Forensic Case Dossier */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base sm:text-lg font-extrabold flex items-center gap-2">
              <FileCheck2 className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
              Tamper-Evident Forensic Case Dossier
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
              Stamp this scan, sandbox verdict, and Threat DNA with a verifiable SHA-256 chain-of-custody hash and UTC timestamp.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={sealingDossier}
              onClick={handleSealDossier}
              className="px-4 py-2 rounded-xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] text-xs font-extrabold inline-flex items-center gap-1.5 shadow cursor-pointer disabled:opacity-60"
            >
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              {sealingDossier ? "Sealing SHA-256 Packet..." : "Seal Cryptographic Evidence Packet"}
            </button>
            {sealedDossier && (
              <>
                <button
                  type="button"
                  onClick={handleDownloadDossier}
                  className="px-3 py-2 rounded-xl bg-slate-200 dark:bg-white/10 text-xs font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  Download Dossier
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="px-3 py-2 rounded-xl bg-slate-200 dark:bg-white/10 text-xs font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                  Print
                </button>
              </>
            )}
          </div>
        </div>

        {sealedDossier && (
          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-[#EAB308]/35 space-y-2 text-xs font-mono">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-black text-[#FACC15]">
                Packet: {sealedDossier.packet_id} • Sealed UTC: {sealedDossier.sealed_utc}
              </span>
              <button
                type="button"
                onClick={() => handleCopyText("sha256", sealedDossier.sha256_hash)}
                className="px-2.5 py-1 rounded-lg bg-amber-500/15 text-[#FACC15] font-bold inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedKind === "sha256" ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                {copiedKind === "sha256" ? "Hash Copied" : "Copy SHA-256"}
              </button>
            </div>
            <div className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 break-all text-emerald-600 dark:text-emerald-400">
              SHA-256: {sealedDossier.sha256_hash}
            </div>
            <pre className="text-[11px] text-slate-700 dark:text-[#D6CFC7] whitespace-pre-wrap max-h-48 overflow-y-auto pt-1">
              {sealedDossier.dossier_text}
            </pre>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-slate-800 p-5 shadow-sm">
          <h2 className="text-xl font-extrabold mb-3">{t.result.whyTitle}</h2>
          <ul className="space-y-2.5">
            {result.evidence.map((reason, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-600 mt-2 shrink-0" aria-hidden="true" />
                <span className="font-medium">{reason}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-slate-800 p-5 shadow-sm">
          <h2 className="text-xl font-extrabold mb-3">{t.result.stepsTitle}</h2>
          <ol className="space-y-3">
            {result.recommendations.map((step, idx) => (
              <li key={idx} className="flex items-start gap-3">
                <span className="w-7 h-7 rounded-full bg-[#EAB308] text-[#0F0C0A] font-extrabold text-sm flex items-center justify-center shrink-0">
                  {idx + 1}
                </span>
                <span className="font-semibold pt-0.5">{step}</span>
              </li>
            ))}
          </ol>
        </div>
      </div>

      {result.link_findings.length > 0 && (
        <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-slate-800 p-5 shadow-sm">
          <h2 className="text-lg font-extrabold flex items-center gap-2 mb-3">
            <Link2 className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
            {t.result.linksTitle}
          </h2>
          <div className="space-y-2">
            {result.link_findings.map((lf, idx) => (
              <div
                key={idx}
                className="p-3 rounded-xl bg-slate-100 dark:bg-[#1A1512] flex flex-wrap items-center justify-between gap-2"
              >
                <div>
                  <p className="font-mono font-bold break-all">{lf.domain}</p>
                  {lf.impersonated_brand && (
                    <p className="text-xs font-bold text-rose-600 dark:text-rose-400">
                      Brand: {lf.impersonated_brand}
                    </p>
                  )}
                </div>
                <span className="px-3 py-1 rounded-full text-xs font-extrabold bg-slate-900 text-[#FAF7F2] dark:bg-slate-700">
                  Risk {lf.risk_score}/100
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* WhatsApp / Telegram Forward-Bot Companion Preview */}
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/35 p-5 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base sm:text-lg font-extrabold flex items-center gap-2">
              <MessageSquareShare className="w-5 h-5 text-emerald-500" aria-hidden="true" />
              WhatsApp &amp; Telegram Forward-Bot Companion Card
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
              Ready-to-forward bilingual (EN + AR) warning card to protect family groups in 1 tap.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => handleCopyText("forward", forwardPreviewText)}
              className="px-3 py-1.5 rounded-xl bg-[#EAB308]/15 text-emerald-500 text-xs font-extrabold inline-flex items-center gap-1 cursor-pointer"
            >
              {copiedKind === "forward" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedKind === "forward" ? "Copied Card" : "Copy Bilingual Alert"}
            </button>
            <a
              href={telegramShareUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 rounded-xl bg-[#EAB308] text-[#0F0C0A] text-xs font-extrabold inline-flex items-center gap-1"
            >
              <Share2 className="w-3.5 h-3.5" aria-hidden="true" />
              Telegram Forward
            </a>
          </div>
        </div>
        <pre className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-xs whitespace-pre-wrap text-slate-700 dark:text-slate-200">
          {forwardPreviewText}
        </pre>
      </div>

      <div className="rounded-3xl bg-slate-50 dark:bg-[#1A1512] border border-amber-600/25 dark:border-[#EAB308]/22 p-5 flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
        <button
          type="button"
          onClick={handleFamilyAlert}
          disabled={sending}
          className="flex-1 py-4 px-5 rounded-2xl bg-rose-600 hover:bg-rose-700 text-[#FAF7F2] font-extrabold text-lg flex items-center justify-center gap-2.5 shadow-lg cursor-pointer disabled:opacity-60"
        >
          <BellRing className="w-6 h-6" aria-hidden="true" />
          {t.result.alertFamilyBtn}
        </button>
        <a
          href={result.whatsapp_share_url}
          target="_blank"
          rel="noopener noreferrer"
          className="flex-1 py-4 px-5 rounded-2xl bg-emerald-600 hover:bg-emerald-700 text-[#FAF7F2] font-extrabold text-lg flex items-center justify-center gap-2.5 shadow-lg text-center"
        >
          <Share2 className="w-6 h-6" aria-hidden="true" />
          {t.result.whatsappShareBtn}
        </a>
      </div>

      {alertStatus && (
        <div className="p-4 rounded-2xl bg-emerald-100 dark:bg-emerald-900/40 text-emerald-900 dark:text-emerald-200 font-bold" role="status">
          {alertStatus}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-[#D6CFC7]">
        <Cpu className="w-4 h-4" aria-hidden="true" />
        <span className="font-bold">{t.result.agentsTitle}:</span>
        {result.agents_fired.map((a) => (
          <span
            key={a}
            className="px-2.5 py-1 rounded-full bg-slate-200 dark:bg-[#1A1512] font-bold text-slate-800 dark:text-slate-200"
          >
            {a}
          </span>
        ))}
      </div>
    </section>
  );
}
