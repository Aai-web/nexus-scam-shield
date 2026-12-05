import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, CreditCard, ShieldAlert, Wallet } from "lucide-react";
import { api } from "../api";
import type { PreTransactionCheckResponse } from "../types";
import { HowItWorksStrip } from "./HowItWorksStrip";
import { AgentTracePanel } from "./AgentTracePanel";

export function PreTransactionGuardianPanel({ token }: { token: string | null }) {
  const [target, setTarget] = useState("TJ9v8xK2pLmN4qRsT7uVwXyZ123456789a");
  const [amountAed, setAmountAed] = useState("4500");
  const [rail, setRail] = useState("Crypto / USDT Wallet");
  const [merchantLabel, setMerchantLabel] = useState("Salik Traffic Fine Portal");
  const [contextText, setContextText] = useState(
    "Salik Final Warning: Pay AED 4,500 fine to USDT wallet within 2 hours to avoid court action!"
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PreTransactionCheckResponse | null>(null);
  const [coolOffLeft, setCoolOffLeft] = useState(0);

  useEffect(() => {
    if (coolOffLeft <= 0) return;
    const timer = setInterval(() => {
      setCoolOffLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [coolOffLeft]);

  async function runCheck(override?: {
    target: string;
    amount: string;
    rail: string;
    merchant: string;
    ctx: string;
  }) {
    if (!token) {
      setError("Sign in to run live Pre-Transaction Guardian checks.");
      return;
    }
    const payload = override || {
      target,
      amount: amountAed,
      rail,
      merchant: merchantLabel,
      ctx: contextText,
    };
    setError(null);
    setLoading(true);
    try {
      const res = await api.preTransactionCheck(token, {
        payment_target: payload.target,
        amount_aed: Math.max(0, Number(payload.amount) || 0),
        payment_rail: payload.rail,
        merchant_label: payload.merchant,
        conversation_context: payload.ctx,
      });
      setResult(res);
      setCoolOffLeft(res.cool_off_seconds || 0);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Pre-transaction check failed");
    } finally {
      setLoading(false);
    }
  }

  const gateBanner =
    result?.gate_color === "RED"
      ? "bg-rose-600 text-[#FAF7F2] border-rose-800"
      : result?.gate_color === "AMBER"
        ? "bg-amber-500 text-slate-950 border-amber-700"
        : "bg-emerald-600 text-[#FAF7F2] border-emerald-800";

  return (
    <div className="space-y-4">
      <HowItWorksStrip
        toolTitle="Pre-Payment Guardian (Payment & QR Interceptor)"
        step1="Enter the payee IBAN, TRON/EVM wallet, UPI ID, or QR payment URL, transfer amount, and chat context."
        step2="The agent validates IBAN MOD-97 checksums, inspects QR links, checks Threat Mesh history, and scores urgency coercion."
        step3="Outputs a GREEN / AMBER / RED payment gate with a cool-off timer before any money leaves your account."
      />
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/25 p-5 sm:p-6 shadow-xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-amber-400 to-rose-500 text-slate-950 flex items-center justify-center shadow">
              <Wallet className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Pre-Transaction Guardian (Payment &amp; QR Interceptor)
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                Verify IBAN, crypto wallet, QR URL, and chat urgency before releasing money
              </p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-amber-500/15 border border-[#EAB308]/35 text-[10px] font-bold text-[#FACC15]">
            Green / Amber / Red Gate
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="space-y-1 md:col-span-2">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">
              Payment Target (IBAN / Wallet / QR URL / UPI)
            </span>
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Transfer Amount (AED)</span>
            <input
              type="number"
              value={amountAed}
              onChange={(e) => setAmountAed(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Payment Rail</span>
            <select
              value={rail}
              onChange={(e) => setRail(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-semibold"
            >
              <option value="Bank Transfer / IBAN">Bank Transfer / IBAN</option>
              <option value="Payment Link / QR">Payment Link / QR</option>
              <option value="Crypto / USDT Wallet">Crypto / USDT Wallet</option>
              <option value="Instant Wallet / Aani">Instant Wallet / Aani</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Claimed Merchant / Authority</span>
            <input
              type="text"
              value={merchantLabel}
              onChange={(e) => setMerchantLabel(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22"
            />
          </label>
        </div>

        <label className="block space-y-1 text-xs">
          <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Chat / SMS Context Before Paying</span>
          <textarea
            rows={2}
            value={contextText}
            onChange={(e) => setContextText(e.target.value)}
            className="w-full p-3 rounded-2xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-xs"
          />
        </label>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || !target.trim()}
            onClick={() => runCheck()}
            className="px-5 py-3 rounded-2xl bg-gradient-to-r from-[#EAB308] via-[#FACC15] to-[#F97316] text-[#FAF7F2] font-extrabold text-xs inline-flex items-center gap-1.5 shadow cursor-pointer disabled:opacity-50"
          >
            <CreditCard className="w-4 h-4" aria-hidden="true" />
            {loading ? "Inspecting Intent..." : "Inspect Payment Before Paying"}
          </button>

          <button
            type="button"
            onClick={() => {
              const p = {
                target: "TJ9v8xK2pLmN4qRsT7uVwXyZ123456789a",
                amount: "4500",
                rail: "Crypto / USDT Wallet",
                merchant: "Salik Traffic Fine Portal",
                ctx: "Salik Final Warning: Pay AED 4,500 fine to USDT wallet within 2 hours to avoid court action!",
              };
              setTarget(p.target);
              setAmountAed(p.amount);
              setRail(p.rail);
              setMerchantLabel(p.merchant);
              setContextText(p.ctx);
              runCheck(p);
            }}
            className="px-3 py-2 rounded-xl bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: Blocked Crypto Fine (RED)
          </button>

          <button
            type="button"
            onClick={() => {
              const p = {
                target: "AE070331234567890123456",
                amount: "750",
                rail: "Bank Transfer / IBAN",
                merchant: "Visa Desk Agent",
                ctx: "Pay AED 750 processing fee to verify work visa.",
              };
              setTarget(p.target);
              setAmountAed(p.amount);
              setRail(p.rail);
              setMerchantLabel(p.merchant);
              setContextText(p.ctx);
              runCheck(p);
            }}
            className="px-3 py-2 rounded-xl bg-amber-500/15 border border-amber-400/35 text-amber-700 dark:text-amber-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: Unverified Fee IBAN
          </button>

          <button
            type="button"
            onClick={() => {
              const p = {
                target: "https://salik.ae",
                amount: "120",
                rail: "Payment Link / QR",
                merchant: "Salik Official",
                ctx: "Monthly Salik auto-topup balance AED 120.",
              };
              setTarget(p.target);
              setAmountAed(p.amount);
              setRail(p.rail);
              setMerchantLabel(p.merchant);
              setContextText(p.ctx);
              runCheck(p);
            }}
            className="px-3 py-2 rounded-xl bg-[#EAB308]/15 border border-[#EAB308]/35 text-emerald-700 dark:text-emerald-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: Official Salik.ae (GREEN)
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
          <div className={`rounded-3xl border-4 p-5 shadow-xl space-y-3 ${gateBanner}`} role="status">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                {result.gate_color === "RED" ? (
                  <ShieldAlert className="w-10 h-10 shrink-0" aria-hidden="true" />
                ) : result.gate_color === "AMBER" ? (
                  <AlertTriangle className="w-10 h-10 shrink-0" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="w-10 h-10 shrink-0" aria-hidden="true" />
                )}
                <div>
                  <p className="text-xl sm:text-2xl font-black">
                    {result.gate_color} GATE: {result.decision_label}
                  </p>
                  <p className="text-xs font-semibold opacity-90">
                    AED {result.amount_aed.toLocaleString()} (≈ USD ${result.amount_usd.toLocaleString()}) • Manipulation Index:{" "}
                    {result.manipulation_index}/100
                  </p>
                </div>
              </div>
              <div className="px-4 py-2 rounded-2xl bg-black/25 text-center">
                <div className="text-[10px] font-bold uppercase">Fraud Risk</div>
                <div className="text-2xl font-black">{result.risk_score}/100</div>
              </div>
            </div>

            {result.cool_off_seconds > 0 && (
              <div className="p-3 rounded-2xl bg-black/30 flex flex-wrap items-center justify-between gap-2 text-xs font-bold">
                <span className="flex items-center gap-2">
                  <Clock className="w-4 h-4" aria-hidden="true" />
                  Mandatory Manipulation Cool-Off Lock Active — Do NOT confirm transfer under pressure.
                </span>
                <span className="px-3 py-1 rounded-full bg-white text-slate-950 font-mono font-black">
                  {coolOffLeft > 0 ? `Locked ${coolOffLeft}s` : "Cool-Off Complete"}
                </span>
              </div>
            )}

            <ul className="space-y-1 text-xs font-semibold">
              {result.reasons.map((r, i) => (
                <li key={i}>• {r}</li>
              ))}
            </ul>
          </div>

          <AgentTracePanel
            trace={result.execution_trace}
            entities={result.extracted_entities}
            domainInspections={result.domain_inspections}
          />
        </div>
      )}
    </div>
  );
}
