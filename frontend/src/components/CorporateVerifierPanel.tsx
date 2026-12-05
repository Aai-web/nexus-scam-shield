import { useState } from "react";
import { Building2, CheckCircle2, Globe, MailCheck, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { CorporateVerifyResponse } from "../types";
import { AgentTracePanel } from "./AgentTracePanel";
import { HowItWorksStrip } from "./HowItWorksStrip";

export function CorporateVerifierPanel({ token }: { token: string | null }) {
  const [companyName, setCompanyName] = useState("Dubai Holdings Global Recruitment");
  const [senderEmail, setSenderEmail] = useState("dubaiholding.hr.visadesk@gmail.com");
  const [companyDomain, setCompanyDomain] = useState("dubaiholding-visadesk.xyz");
  const [foundedYear, setFoundedYear] = useState("1999");
  const [offerText, setOfferText] = useState(
    "Congratulations! Selected since 1999 prestigious hospitality group. WhatsApp interview only. Pay AED 650 visa processing fee before offer letter activation."
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CorporateVerifyResponse | null>(null);

  async function runVerify(override?: {
    company: string;
    email: string;
    domain: string;
    year: string;
    text: string;
  }) {
    if (!token) {
      setError("Sign in to run Autonomous Corporate & Visa Due-Diligence.");
      return;
    }
    const p = override || {
      company: companyName,
      email: senderEmail,
      domain: companyDomain,
      year: foundedYear,
      text: offerText,
    };
    setError(null);
    setLoading(true);
    try {
      const res = await api.verifyCorporateOffer(token, {
        company_name: p.company,
        sender_email: p.email,
        company_domain: p.domain,
        offer_or_invoice_text: p.text,
        claimed_founded_year: p.year ? Number(p.year) : null,
      });
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Due-diligence audit failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <HowItWorksStrip
        toolTitle="Company, Job/Visa & Invoice Verifier"
        step1="Enter the claimed company name, recruiter email, domain, claimed founded year, and job offer or invoice text."
        step2="The agent runs live async SPF/DKIM/DMARC DNS audits, checks domain age against claimed heritage, and flags MOHRE visa-fee traps."
        step3="Outputs a Corporate Trust Score (0–100), DNS authentication breakdown, and bilingual due-diligence findings."
      />
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/25 p-5 sm:p-6 shadow-xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#EAB308] text-[#0F0C0A] flex items-center justify-center shadow">
              <Building2 className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Autonomous Company, Job/Visa &amp; Invoice Due-Diligence Verifier
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                Audits SPF/DKIM/DMARC DNS posture, domain age vs claimed heritage, and UAE MOHRE visa-fee forgery
              </p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/35 text-[10px] font-bold text-[#FACC15]">
            Corporate Trust Score
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Claimed Company / Entity</span>
            <input
              type="text"
              value={companyName}
              onChange={(e) => setCompanyName(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22"
            />
          </label>
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Sender Email</span>
            <input
              type="text"
              value={senderEmail}
              onChange={(e) => setSenderEmail(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Portal / Invoice Domain</span>
            <input
              type="text"
              value={companyDomain}
              onChange={(e) => setCompanyDomain(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Claimed Founded Year</span>
            <input
              type="number"
              value={foundedYear}
              onChange={(e) => setFoundedYear(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono"
            />
          </label>
        </div>

        <label className="block space-y-1 text-xs">
          <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Offer Letter / Visa Agent / B2B Invoice Text</span>
          <textarea
            rows={3}
            value={offerText}
            onChange={(e) => setOfferText(e.target.value)}
            className="w-full p-3 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-xs"
          />
        </label>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || !companyName.trim()}
            onClick={() => runVerify()}
            className="px-5 py-3 rounded-2xl bg-gradient-to-r from-sky-500 via-indigo-500 to-violet-600 text-[#FAF7F2] font-extrabold text-xs cursor-pointer disabled:opacity-50"
          >
            {loading ? "Auditing Corporate Trust..." : "Verify Company & Visa Offer"}
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              const p = {
                company: "Dubai Holdings Global Recruitment",
                email: "dubaiholding.hr.visadesk@gmail.com",
                domain: "dubaiholding-visadesk.xyz",
                year: "1999",
                text: "Established 1999. WhatsApp interview only. Pay AED 650 visa processing fee before onboarding.",
              };
              setCompanyName(p.company);
              setSenderEmail(p.email);
              setCompanyDomain(p.domain);
              setFoundedYear(p.year);
              setOfferText(p.text);
              runVerify(p);
            }}
            className="px-3 py-2 rounded-xl bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: Fake Visa Agent
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              const p = {
                company: "Emirates NBD Corporate",
                email: "vendors@emiratesnbd.com",
                domain: "emiratesnbd.com",
                year: "1963",
                text: "Official supplier onboarding verification via registered corporate portal.",
              };
              setCompanyName(p.company);
              setSenderEmail(p.email);
              setCompanyDomain(p.domain);
              setFoundedYear(p.year);
              setOfferText(p.text);
              runVerify(p);
            }}
            className="px-3 py-2 rounded-xl bg-[#EAB308]/15 border border-[#EAB308]/35 text-emerald-700 dark:text-emerald-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: Verified Corporate Domain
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
          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                {result.verdict_label === "VERIFIED_CORPORATE" ? (
                  <CheckCircle2 className="w-7 h-7 text-emerald-500" aria-hidden="true" />
                ) : (
                  <ShieldAlert
                    className={`w-7 h-7 ${result.verdict_label === "FRAUDULENT_IMPERSONATION" ? "text-rose-500" : "text-amber-500"}`}
                    aria-hidden="true"
                  />
                )}
                <div>
                  <h3 className="text-lg font-black">
                    {result.verdict_label.replace(/_/g, " ")} — Trust Score {result.corporate_trust_score}/100
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
                    Domain: <span className="font-mono">{result.domain_checked}</span> • {result.domain_age_profile}
                  </p>
                </div>
              </div>
              {result.threat_dna && (
                <span className="px-3 py-1 rounded-full bg-slate-100 dark:bg-white/10 font-mono text-xs font-bold">
                  {result.threat_dna.threat_dna_id}
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs font-mono">
              <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                <span className="text-[10px] text-slate-500 flex items-center gap-1">
                  <MailCheck className="w-3 h-3 text-[#FACC15]" /> SPF AUTH
                </span>
                <div className="font-bold mt-1">{result.dns_auth.spf}</div>
              </div>
              <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                <span className="text-[10px] text-slate-500 flex items-center gap-1">
                  <MailCheck className="w-3 h-3 text-[#FACC15]" /> DKIM SIGNER
                </span>
                <div className="font-bold mt-1">{result.dns_auth.dkim}</div>
              </div>
              <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                <span className="text-[10px] text-slate-500 flex items-center gap-1">
                  <Globe className="w-3 h-3 text-[#FACC15]" /> DMARC POLICY
                </span>
                <div className="font-bold mt-1">{result.dns_auth.dmarc}</div>
              </div>
            </div>

            {result.bilingual_summary && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                <div className="p-2.5 rounded-xl bg-[#EAB308]/12 border border-[#EAB308]/25 font-medium">
                  {result.bilingual_summary.en}
                </div>
                <div dir="rtl" className="p-2.5 rounded-xl bg-[#EAB308]/12 border border-[#EAB308]/25 font-medium">
                  {result.bilingual_summary.ar}
                </div>
              </div>
            )}

            <ul className="space-y-1.5 text-xs">
              {result.findings.map((f, i) => (
                <li key={i} className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  • {f}
                </li>
              ))}
            </ul>
          </div>

          <AgentTracePanel trace={result.execution_trace} threatDna={result.threat_dna} />
        </div>
      )}
    </div>
  );
}
