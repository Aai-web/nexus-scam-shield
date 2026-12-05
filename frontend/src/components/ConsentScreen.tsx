import { ShieldCheck, Lock, Trash2, CheckCircle2 } from "lucide-react";
import { LANGUAGES, type LangCode, type TranslationBundle } from "../i18n";

interface ConsentScreenProps {
  t: TranslationBundle;
  lang: LangCode;
  onChangeLang: (lang: LangCode) => void;
  storeRawOptIn: boolean;
  onToggleStoreRaw: (val: boolean) => void;
  onAgree: () => void;
}

export function ConsentScreen({
  t,
  lang,
  onChangeLang,
  storeRawOptIn,
  onToggleStoreRaw,
  onAgree,
}: ConsentScreenProps) {
  return (
    <div
      className="min-h-screen flex items-center justify-center p-4 bg-[#0F0C0A] text-[#FAF7F2] relative overflow-hidden"
      role="main"
      aria-label={t.consent.title}
    >
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(circle at 50% 25%, rgba(234, 179, 8, 0.16), rgba(15, 12, 10, 0) 68%)",
        }}
      />

      <div className="relative z-10 max-w-xl w-full rounded-3xl cyber-glass border border-[#EAB308]/25 shadow-2xl p-6 sm:p-8 space-y-6">
        <div className="flex items-center gap-4">
          <div className="p-3.5 rounded-2xl bg-[#EAB308] text-[#0F0C0A] shrink-0 shadow-[0_0_24px_rgba(234,179,8,0.35)]">
            <ShieldCheck className="w-9 h-9" aria-hidden="true" />
          </div>
          <div>
            <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-[#FAF7F2]">{t.consent.title}</h1>
            <p className="text-[#D6CFC7] mt-1 text-[14px] leading-[1.55]">{t.consent.subtitle}</p>
          </div>
        </div>

        <div>
          <label
            htmlFor="consent-lang"
            className="block font-bold mb-2 text-xs uppercase tracking-wider text-[#FACC15]"
          >
            {t.consent.chooseLang}
          </label>
          <div id="consent-lang" className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            {LANGUAGES.map((l) => (
              <button
                key={l.code}
                type="button"
                onClick={() => onChangeLang(l.code)}
                className={`px-3 py-2.5 rounded-xl font-bold border transition cursor-pointer ${
                  lang === l.code
                    ? "bg-[#EAB308] text-[#0F0C0A] border-[#FDE68A] shadow"
                    : "bg-[#1A1512] border-[#EAB308]/22 text-[#D6CFC7] hover:border-[#EAB308]/60"
                }`}
              >
                {l.native}
              </button>
            ))}
          </div>
        </div>

        <ul className="space-y-3 bg-[#1A1512] border border-[#EAB308]/22 rounded-2xl p-4 text-[14px]">
          <li className="flex items-start gap-3">
            <Lock className="w-5 h-5 text-[#10B981] shrink-0 mt-0.5" aria-hidden="true" />
            <span className="font-medium text-[#D6CFC7]">{t.consent.point1}</span>
          </li>
          <li className="flex items-start gap-3">
            <CheckCircle2 className="w-5 h-5 text-[#FACC15] shrink-0 mt-0.5" aria-hidden="true" />
            <span className="font-medium text-[#D6CFC7]">{t.consent.point2}</span>
          </li>
          <li className="flex items-start gap-3">
            <Trash2 className="w-5 h-5 text-[#EF4444] shrink-0 mt-0.5" aria-hidden="true" />
            <span className="font-medium text-[#D6CFC7]">{t.consent.point3}</span>
          </li>
        </ul>

        <label className="flex items-start gap-3 p-3.5 rounded-xl border border-[#EAB308]/22 bg-[#1A1512] cursor-pointer">
          <input
            type="checkbox"
            checked={storeRawOptIn}
            onChange={(e) => onToggleStoreRaw(e.target.checked)}
            className="mt-1 w-5 h-5 accent-[#EAB308]"
          />
          <span className="text-[14px] font-medium text-[#D6CFC7]">{t.consent.optInLabel}</span>
        </label>

        <button
          type="button"
          onClick={onAgree}
          className="w-full py-4 px-6 rounded-2xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-lg cyber-glow-btn transition cursor-pointer"
        >
          {t.consent.agreeBtn}
        </button>
      </div>
    </div>
  );
}
