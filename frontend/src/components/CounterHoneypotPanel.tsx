import { useState } from "react";
import { Bot, Check, Clock, Copy, Lock, ShieldAlert, Sparkles } from "lucide-react";
import { api } from "../api";
import type { HoneypotEngageResponse } from "../types";
import { AgentTracePanel } from "./AgentTracePanel";
import { HowItWorksStrip } from "./HowItWorksStrip";

interface CounterHoneypotPanelProps {
  token: string | null;
  initialScamText?: string;
  initialScamType?: string;
  initialBrand?: string;
  onPropagateToVault?: (indicators: string[], scamType: string) => void;
}

export function CounterHoneypotPanel({
  token,
  initialScamText = "",
  initialScamType = "bank_impersonation",
  initialBrand = "Emirates NBD",
  onPropagateToVault,
}: CounterHoneypotPanelProps) {
  const [scamText, setScamText] = useState(
    initialScamText ||
      "Emirates NBD Alert: Your card is restricted! Update UAE Pass immediately at https://enbd-uae-verify.xyz/kyc."
  );
  const [scamType, setScamType] = useState(initialScamType || "bank_impersonation");
  const [persona, setPersona] = useState("Busy Dubai Resident");
  const [scammerReply, setScammerReply] = useState("");
  const [simulateFollowup, setSimulateFollowup] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<HoneypotEngageResponse | null>(null);
  const [copied, setCopied] = useState(false);

  async function runEngage(overrideText?: string, overrideType?: string) {
    if (!token) {
      setError("Sign in to activate Counter-Scam Safe-Engage mode.");
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await api.honeypotEngage(token, {
        initial_scam_text: overrideText ?? scamText,
        decoy_persona: persona,
        scam_type: overrideType ?? scamType,
        impersonated_brand: initialBrand,
        scammer_reply: scammerReply,
        simulate_scammer_probe: simulateFollowup,
      });
      setResult(res);
      if (onPropagateToVault) {
        const harvested = [
          ...(res.extracted_intel?.domains || []),
          ...(res.extracted_intel?.ibans || []),
          ...(res.extracted_intel?.crypto_wallets || []),
          ...(res.extracted_intel?.phone_numbers || []),
        ];
        if (harvested.length > 0) {
          onPropagateToVault(harvested, overrideType ?? scamType);
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Honeypot engagement failed");
    } finally {
      setLoading(false);
    }
  }

  async function copyDecoy(txt: string) {
    try {
      await navigator.clipboard.writeText(txt);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  }

  return (
    <div className="space-y-4">
      <HowItWorksStrip
        toolTitle="Counter-Scam AI Decoy (Honeypot)"
        step1="Choose a synthetic persona and paste the scammer's phishing message or click 'Continue in Counter-Scam Decoy' after a scan."
        step2="The sandboxed Decoy Agent replies safely with zero real PII to bait the scammer into revealing their mule IBAN, crypto wallet, or secondary URL."
        step3="Extracted threat intelligence displays in a Threat Intel Card and automatically syncs into your Autonomous Threat Mesh."
      />
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/25 p-5 sm:p-6 shadow-xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br bg-[#EAB308] text-[#0F0C0A] flex items-center justify-center shadow">
              <Bot className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Counter-Scam Honeypot &amp; Baiting Agent
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                Safe-Engage AI Decoy wastes scammer time and extracts hidden mule IBANs, wallets &amp; backup links
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[#EAB308]/15 border border-emerald-400/30 text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
            <Lock className="w-3 h-3" aria-hidden="true" />
            Zero-PII Sandbox
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Synthetic Decoy Persona</span>
            <select
              value={persona}
              onChange={(e) => setPersona(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-semibold"
            >
              <option value="Busy Dubai Resident">Busy Dubai Resident</option>
              <option value="Curious Investor">Curious Investor</option>
              <option value="Unfamiliar Senior">Unfamiliar Senior (Elder Bait)</option>
            </select>
          </label>

          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Campaign Type</span>
            <select
              value={scamType}
              onChange={(e) => setScamType(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-semibold"
            >
              <option value="bank_impersonation">Bank / UAE Pass Phishing</option>
              <option value="toll_utility_scam">Salik / RTA / Courier Fee</option>
              <option value="job_task_scam">WhatsApp Visa / Task Job</option>
              <option value="investment_crypto_scam">Crypto VIP Arbitrage</option>
            </select>
          </label>
        </div>

        <label className="block space-y-1 text-xs">
          <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Suspicious Scam Message</span>
          <textarea
            rows={3}
            value={scamText}
            onChange={(e) => setScamText(e.target.value)}
            className="w-full p-3 rounded-2xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-xs"
          />
        </label>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center text-xs">
          <input
            type="text"
            value={scammerReply}
            onChange={(e) => setScammerReply(e.target.value)}
            placeholder="Optional: paste actual scammer reply to analyze..."
            className="p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-xs"
          />
          <label className="flex items-center gap-2 font-semibold text-slate-600 dark:text-[#D6CFC7] cursor-pointer">
            <input
              type="checkbox"
              checked={simulateFollowup}
              onChange={(e) => setSimulateFollowup(e.target.checked)}
              className="rounded"
            />
            Simulate scammer follow-up lure to test IOC extraction
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || !scamText.trim()}
            onClick={() => runEngage()}
            className="px-5 py-3 rounded-2xl bg-gradient-to-r bg-[#EAB308] text-[#0F0C0A] font-extrabold text-xs inline-flex items-center gap-1.5 shadow cursor-pointer disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4" aria-hidden="true" />
            {loading ? "Engaging Decoy..." : "Generate Safe Decoy & Extract Intel"}
          </button>

          <button
            type="button"
            onClick={() => {
              const txt = "UAE Visa & Work From Home Job Offer: Earn 600 AED daily liking YouTube videos on WhatsApp!";
              setScamText(txt);
              setScamType("job_task_scam");
              runEngage(txt, "job_task_scam");
            }}
            className="px-3 py-2 rounded-xl bg-amber-500/15 border border-amber-400/35 text-amber-700 dark:text-amber-300 text-[11px] font-bold cursor-pointer"
          >
            1-Click Demo: WhatsApp Job Bait
          </button>

          <button
            type="button"
            onClick={() => {
              const txt = "Salik Fine Alert: Pay AED 250 within 12 hours at https://salik-uae-pay.xyz to avoid court notice.";
              setScamText(txt);
              setScamType("toll_utility_scam");
              runEngage(txt, "toll_utility_scam");
            }}
            className="px-3 py-2 rounded-xl bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-300 text-[11px] font-bold cursor-pointer"
          >
            1-Click Demo: Salik Mule Trap
          </button>
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-amber-500/15 border border-amber-400/35 text-xs font-bold text-amber-300">
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* AI Decoy Safe Reply Card */}
            <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/35 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-extrabold uppercase tracking-wider text-emerald-500">
                  AI Safe-Engage Reply ({result.decoy_persona})
                </span>
                <button
                  type="button"
                  onClick={() => copyDecoy(result.decoy_reply_en)}
                  className="px-2.5 py-1 rounded-lg bg-[#EAB308]/15 text-emerald-600 dark:text-emerald-300 text-[11px] font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copied ? "Copied" : "Copy Bait Reply"}
                </button>
              </div>
              <p className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-xs font-medium">
                {result.decoy_reply_en}
              </p>
              <p
                dir="rtl"
                className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-xs text-slate-600 dark:text-zinc-300"
              >
                {result.decoy_reply_ar}
              </p>
              {result.simulated_scammer_followup && (
                <div className="p-3 rounded-2xl bg-rose-500/10 border border-rose-400/30 space-y-1">
                  <span className="text-[10px] font-extrabold uppercase text-rose-400">
                    Scammer Hooked — Follow-Up Reply Captured:
                  </span>
                  <p className="text-xs font-mono text-slate-800 dark:text-rose-100">
                    {result.simulated_scammer_followup}
                  </p>
                </div>
              )}
            </div>

            {/* Extracted Threat Intel Card */}
            <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/30 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-extrabold uppercase tracking-wider text-[#FACC15] flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                  Extracted Threat Intel Card ({result.session_ref})
                </span>
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-amber-500/15 text-[#FACC15] text-[10px] font-bold">
                  <Clock className="w-3 h-3" aria-hidden="true" />
                  {result.extracted_intel.estimated_scammer_time_wasted_mins || 10}m wasted
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  <span className="block text-[10px] text-slate-500">Mule IBANs</span>
                  <span className="font-bold text-rose-500 break-all">
                    {(result.extracted_intel.ibans || []).join(", ") || "None exposed yet"}
                  </span>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  <span className="block text-[10px] text-slate-500">Crypto Wallets</span>
                  <span className="font-bold text-amber-400 break-all">
                    {(result.extracted_intel.crypto_wallets || []).join(", ") || "None exposed yet"}
                  </span>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  <span className="block text-[10px] text-slate-500">Secondary Phishing Domains</span>
                  <span className="font-bold text-[#FACC15] break-all">
                    {(result.extracted_intel.domains || []).join(", ") || "None"}
                  </span>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  <span className="block text-[10px] text-slate-500">Scammer Callback Numbers</span>
                  <span className="font-bold text-slate-800 dark:text-[#FAF7F2] break-all">
                    {(result.extracted_intel.phone_numbers || []).join(", ") || "None"}
                  </span>
                </div>
              </div>

              <div className="text-[11px] text-emerald-600 dark:text-emerald-300 space-y-0.5">
                {result.safety_guarantees.map((g, i) => (
                  <div key={i}>✓ {g}</div>
                ))}
                {(result.extracted_intel.mesh_propagated_count ?? 0) > 0 && (
                  <div className="pt-1 font-extrabold text-[#FACC15]">
                    ⚡ Threat Mesh Synced: Propagated {result.extracted_intel.mesh_propagated_count} IOC(s) to Pre-Transaction Guardian, Family Vault &amp; B2B Gate ({result.extracted_intel.threat_dna_id})
                  </div>
                )}
              </div>
            </div>
          </div>

          <AgentTracePanel trace={result.execution_trace} />
        </div>
      )}
    </div>
  );
}
