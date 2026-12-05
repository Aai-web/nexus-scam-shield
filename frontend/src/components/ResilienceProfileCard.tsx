import { useEffect, useState } from "react";
import { ShieldCheck, Sparkles } from "lucide-react";
import { api } from "../api";
import type { ResilienceProfileResponse } from "../types";

export function ResilienceProfileCard({ token }: { token: string | null }) {
  const [profile, setProfile] = useState<ResilienceProfileResponse | null>(null);

  useEffect(() => {
    api
      .getResilienceProfile(token)
      .then(setProfile)
      .catch(() => {});
  }, [token]);

  if (!profile) {
    return null;
  }

  return (
    <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/30 p-5 shadow-sm space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-[#EAB308]/15 text-[#FACC15] shrink-0">
            <ShieldCheck className="w-6 h-6" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-lg font-extrabold flex flex-wrap items-center gap-2">
              Personal Cyber Resilience Profiler
              <span className="px-2.5 py-0.5 rounded-full text-[10px] font-black uppercase bg-[#EAB308]/15 text-[#FACC15] border border-[#EAB308]/30">
                {profile.resilience_tier}
              </span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-[#D6CFC7]">
              Privacy-safe vulnerability defense readiness scored from anonymized scan categories (zero raw message PII).
            </p>
          </div>
        </div>

        <div className="px-4 py-2 rounded-2xl bg-slate-100 dark:bg-[#241D18] border border-[#EAB308]/30 text-center font-mono">
          <div className="text-[10px] uppercase text-slate-500">Resilience Index</div>
          <div className="text-2xl font-black text-[#FACC15]">{profile.overall_score}/100</div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {profile.categories.map((cat) => (
          <div
            key={cat.category}
            className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 space-y-2"
          >
            <div className="flex items-center justify-between text-xs font-bold">
              <span>{cat.label}</span>
              <span className="font-mono text-[#FACC15] font-black">{cat.score}/100</span>
            </div>
            <div className="h-2 rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
              <div
                className={`h-full rounded-full ${
                  cat.score >= 80
                    ? "bg-emerald-500"
                    : cat.score >= 60
                      ? "bg-amber-500"
                      : "bg-rose-500"
                }`}
                style={{ width: `${Math.max(8, cat.score)}%` }}
              />
            </div>
            <p className="text-[11px] text-slate-600 dark:text-[#D6CFC7] leading-snug">{cat.tip}</p>
          </div>
        ))}
      </div>

      {profile.top_tips.length > 0 && (
        <div className="rounded-2xl bg-[#EAB308]/10 border border-[#EAB308]/20 p-3 flex items-start gap-2 text-xs text-slate-700 dark:text-[#D6CFC7]">
          <Sparkles className="w-4 h-4 text-[#FACC15] shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <span className="font-extrabold">Priority Action Tip: </span>
            <span>{profile.top_tips[0]}</span>
            <span className="ml-2 font-mono text-[10px] text-slate-500">
              ({profile.total_scans_analyzed} anonymized scans • {profile.threats_intercepted} threats blocked)
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
