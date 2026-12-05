import en from "./en.json";
import hi from "./hi.json";
import mr from "./mr.json";
import ur from "./ur.json";
import ar from "./ar.json";
import tl from "./tl.json";
import ml from "./ml.json";

export type LangCode = "en" | "hi" | "mr" | "ur" | "ar" | "tl" | "ml";

export const LANGUAGES: { code: LangCode; label: string; native: string; rtl?: boolean }[] = [
  { code: "en", label: "English", native: "English" },
  { code: "hi", label: "Hindi", native: "हिन्दी" },
  { code: "mr", label: "Marathi", native: "मराठी" },
  { code: "ur", label: "Urdu", native: "اردو", rtl: true },
  { code: "ar", label: "Arabic", native: "العربية", rtl: true },
  { code: "tl", label: "Tagalog", native: "Tagalog" },
  { code: "ml", label: "Malayalam", native: "മലയാളം" },
];

export type TranslationBundle = typeof en;

const BUNDLES: Record<LangCode, TranslationBundle> = {
  en,
  hi,
  mr,
  ur: ur as TranslationBundle,
  ar: ar as TranslationBundle,
  tl: tl as TranslationBundle,
  ml: ml as TranslationBundle,
};

export function getTranslations(lang: LangCode): TranslationBundle {
  return BUNDLES[lang] ?? en;
}

export function isRtlLanguage(lang: LangCode): boolean {
  return lang === "ar" || lang === "ur";
}
