import { useState } from "react";
import { ChevronDown, ChevronUp, Info, X } from "lucide-react";

interface HowItWorksStripProps {
  toolTitle: string;
  step1: string;
  step2: string;
  step3: string;
  defaultOpen?: boolean;
}

export function HowItWorksStrip({
  toolTitle,
  step1,
  step2,
  step3,
  defaultOpen = true,
}: HowItWorksStripProps) {
  const [open, setOpen] = useState(defaultOpen);
  const [dismissed, setDismissed] = useState(false);

  if (dismissed) {
    return null;
  }

  return (
    <div className="rounded-2xl bg-white dark:bg-[#1A1512] border border-amber-600/25 dark:border-[#EAB308]/25 overflow-hidden">
      <div className="px-4 py-2 flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          className="flex-1 flex items-center justify-between gap-2 text-left text-xs font-bold text-slate-800 dark:text-[#FAF7F2] hover:text-[#CA8A04] dark:hover:text-[#FACC15] transition cursor-pointer"
        >
          <span className="flex items-center gap-2">
            <Info className="w-4 h-4 text-[#CA8A04] dark:text-[#FACC15] shrink-0" aria-hidden="true" />
            <span>How It Works (3-Step Guide)</span>
            <span className="hidden sm:inline font-normal text-slate-500 dark:text-[#D6CFC7]">
              — {toolTitle}
            </span>
          </span>
          <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#CA8A04] dark:text-[#FACC15]">
            {open ? "Collapse" : "Expand"}
            {open ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </span>
        </button>
        <button
          type="button"
          onClick={() => setDismissed(true)}
          aria-label={`Dismiss ${toolTitle} guide`}
          className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:text-[#D6CFC7] dark:hover:text-[#FAF7F2] cursor-pointer"
        >
          <X className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      </div>

      {open && (
        <div className="px-4 pb-3 pt-1.5 grid grid-cols-1 md:grid-cols-3 gap-2 text-xs border-t border-amber-600/15 dark:border-[#EAB308]/15">
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/15">
            <div className="font-mono text-[10px] font-extrabold uppercase text-[#CA8A04] dark:text-[#FACC15]">
              1. Input
            </div>
            <p className="text-slate-700 dark:text-[#D6CFC7] mt-0.5 leading-snug">{step1}</p>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/15">
            <div className="font-mono text-[10px] font-extrabold uppercase text-[#F97316]">
              2. AI Agent Check
            </div>
            <p className="text-slate-700 dark:text-[#D6CFC7] mt-0.5 leading-snug">{step2}</p>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/15">
            <div className="font-mono text-[10px] font-extrabold uppercase text-emerald-600 dark:text-emerald-400">
              3. Protection Output
            </div>
            <p className="text-slate-700 dark:text-[#D6CFC7] mt-0.5 leading-snug">{step3}</p>
          </div>
        </div>
      )}
    </div>
  );
}
