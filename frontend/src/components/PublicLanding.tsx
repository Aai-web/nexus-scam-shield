import { useState } from "react";
import {
  Activity,
  ArrowRight,
  Check,
  Cpu,
  Globe,
  Layers,
  Link2,
  Lock,
  SearchCheck,
  Shield,
  ShieldCheck,
  Smartphone,
  Sparkles,
} from "lucide-react";
import { WorldThreatMap } from "./WorldThreatMap";
import { HeroNeuralCanvas } from "./HeroNeuralCanvas";
import type { TranslationBundle } from "../i18n";

interface PublicLandingProps {
  t: TranslationBundle;
  onOpenLogin: () => void;
  onOpenRegister: () => void;
}

type ArchTab = "agents" | "boundary" | "privacy";

const ARCH_TABS: Record<
  ArchTab,
  {
    badge: string;
    title: string;
    subtitle: string;
    points: { label: string; detail: string }[];
    metrics: { label: string; value: string; accent: string }[];
  }
> = {
  agents: {
    badge: "01 · Multi-Agent AI Core",
    title: "Six specialized defence agents working in parallel",
    subtitle:
      "Every message, URL, screenshot, or voice transcript is cross-examined by ScamGuard, LinkGuard, DeviceGuard, ResponseGuard, NetworkGuard, and UnifiedRiskEngine while safeguarding real bank OTPs.",
    points: [
      {
        label: "Genuine OTP Safeguard",
        detail: "Recognizes real UAE bank/government OTP delivery messages without false alarms.",
      },
      {
        label: "Brand & Link Forensics",
        detail: "Catches shortened URLs, suspicious TLDs, homographs, and Emirati brand lookalikes.",
      },
      {
        label: "Hybrid Deterministic + Vision AI",
        detail: "Combines fast local multilingual rules with Gemini / Claude screenshot reasoning.",
      },
    ],
    metrics: [
      { label: "Held-Out Eval Accuracy", value: "97.58%", accent: "text-[#FACC15]" },
      { label: "False Positive Rate", value: "0.00%", accent: "text-[#10B981]" },
      { label: "Protected Languages", value: "7 + RTL", accent: "text-[#FDE68A]" },
    ],
  },
  boundary: {
    badge: "02 · Zero-Trust Boundary",
    title: "Strict server-side isolation & threat containment",
    subtitle:
      "Every request passes strict schema validation, rate limiting, and owner-scoped database enforcement—keeping API keys, user records, and backend telemetry sealed behind Admin-only controls.",
    points: [
      {
        label: "Row-Level Ownership",
        detail: "Authenticated users can access only their own scan logs and family alerts.",
      },
      {
        label: "Server-Only Secrets",
        detail: "AI keys, JWT signing secrets, and safe-browsing tokens never leave the backend.",
      },
      {
        label: "Admin-ID Only Controls",
        detail: "Internal backend diagnostics and API documentation stay locked strictly to Admin ID.",
      },
    ],
    metrics: [
      { label: "User Row Isolation", value: "Enforced", accent: "text-[#10B981]" },
      { label: "Backend Gate", value: "Admin ID", accent: "text-[#FACC15]" },
      { label: "Frontend Secrets", value: "Zero", accent: "text-[#F97316]" },
    ],
  },
  privacy: {
    badge: "03 · Privacy Policy & Zero-Raw",
    title: "Explicit first-time permission & instant data control",
    subtitle:
      "New users review and grant Privacy Policy permission once during onboarding; returning accounts sign straight into their workspace with zero repetitive prompts and default zero raw message storage.",
    points: [
      {
        label: "Zero Raw Storage Default",
        detail: "Raw SMS/WhatsApp message text stays NULL unless you explicitly opt in.",
      },
      {
        label: "Salted SHA-256 Trends",
        detail: "Community threat trends store irreversible salted hashes, never personal numbers.",
      },
      {
        label: "Instant One-Tap Wipe",
        detail: "Delete scan history, family circle records, alerts, and push endpoints anytime.",
      },
    ],
    metrics: [
      { label: "Old User Re-Consent", value: "Skipped", accent: "text-[#10B981]" },
      { label: "New User Policy Gate", value: "Required", accent: "text-[#FACC15]" },
      { label: "Raw SMS Retention", value: "Opt-In Only", accent: "text-[#FDE68A]" },
    ],
  },
};

export function PublicLanding({ t, onOpenLogin, onOpenRegister }: PublicLandingProps) {
  const [activeArch, setActiveArch] = useState<ArchTab>("agents");
  const arch = ARCH_TABS[activeArch];

  return (
    <div className="space-y-0 bg-[#0F0C0A]">
      {/* 1. SEAMLESS FULL-BLEED AI WIREFRAME & LIVE NEURAL CANVAS HERO */}
      <section
        className="relative overflow-hidden bg-[#0F0C0A] text-[#FAF7F2] border-b border-[#EAB308]/20 min-h-[580px] lg:min-h-[640px] flex items-center"
        aria-label={t.appName}
      >
        {/* Full-Bleed AI Wireframe Mesh harmonized in Sovereign Gold over Warm Espresso Carbon */}
        <div
          aria-hidden="true"
          className="pointer-events-none select-none absolute inset-y-0 right-0 w-full lg:w-[76%] z-[1] overflow-hidden"
          style={{
            maskImage:
              "linear-gradient(to right, transparent 0%, rgba(0,0,0,0.28) 20%, rgba(0,0,0,0.85) 48%, black 75%, rgba(0,0,0,0.35) 98%, transparent 100%), linear-gradient(to bottom, transparent 0%, rgba(0,0,0,0.75) 14%, black 30%, black 74%, rgba(0,0,0,0.4) 88%, transparent 100%)",
            WebkitMaskImage:
              "linear-gradient(to right, transparent 0%, rgba(0,0,0,0.28) 20%, rgba(0,0,0,0.85) 48%, black 75%, rgba(0,0,0,0.35) 98%, transparent 100%), linear-gradient(to bottom, transparent 0%, rgba(0,0,0,0.75) 14%, black 30%, black 74%, rgba(0,0,0,0.4) 88%, transparent 100%)",
            WebkitMaskComposite: "source-in",
            maskComposite: "intersect",
          }}
        >
          <img
            src="/hero-cyber-ai.jpg"
            alt=""
            className="w-full h-full object-cover object-[70%_24%] opacity-70 lg:opacity-95 mix-blend-screen"
            style={{
              filter: "sepia(0.85) hue-rotate(8deg) saturate(1.9) contrast(1.26) brightness(0.92)",
            }}
          />
        </div>

        {/* Live Animated Canvas Extending Binary Code & Wireframe Mesh Across Whole Hero */}
        <HeroNeuralCanvas />

        {/* Subtle Warm Carbon & Radial Gold Glow behind Hero Copy */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-[3]"
          style={{
            background:
              "radial-gradient(ellipse 52% 85% at 22% 50%, rgba(15,12,10,0.84) 0%, rgba(15,12,10,0.42) 55%, transparent 88%), radial-gradient(ellipse 65% 45% at 62% 20%, rgba(234,179,8,0.12) 0%, transparent 72%), linear-gradient(to top, #0F0C0A 0%, transparent 18%)",
          }}
        />

        {/* Subtle Editorial Watermark */}
        <div
          aria-hidden="true"
          className="pointer-events-none select-none absolute inset-x-0 -bottom-3 z-[3] text-center font-display font-extrabold tracking-[0.09em] text-[4rem] sm:text-[8.5rem] xl:text-[11.5rem] leading-[0.82] text-[#EAB308]/[0.04] whitespace-nowrap overflow-hidden"
        >
          NEXUS SHIELD
        </div>

        <div className="relative z-10 w-full max-w-7xl mx-auto px-4 sm:px-6 pt-14 pb-16 lg:py-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-8 items-end">
            {/* LEFT (7 cols): Editorial Headline, Status Pill, Auth CTAs & Protected Channels */}
            <div className="lg:col-span-7 space-y-7">
              <div className="inline-flex flex-wrap items-center gap-2.5 px-3.5 py-1.5 rounded-full bg-[#1A1512]/90 border border-[#EAB308]/25 text-[11px] font-medium text-[#D6CFC7] backdrop-blur-md">
                <Sparkles className="w-3.5 h-3.5 text-[#FACC15]" aria-hidden="true" />
                <span>Autonomous UAE Cyber Defence Platform</span>
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#10B981]/15 text-[#10B981] border border-[#10B981]/35 text-[10px] font-bold tracking-wider uppercase">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#10B981] animate-pulse" aria-hidden="true" />
                  Zero-Trust Active
                </span>
              </div>

              <div className="space-y-4">
                <h1 className="font-display text-4xl sm:text-5xl xl:text-[3.85rem] font-semibold tracking-[-0.03em] leading-[1.04] text-[#FAF7F2] drop-shadow-[0_4px_24px_rgba(15,12,10,0.9)]">
                  Autonomous{" "}
                  <span className="bg-gradient-to-r from-[#EAB308] via-[#FDE68A] to-[#F97316] bg-clip-text text-transparent font-bold">
                    AI Defence
                  </span>
                  <br />
                  For Every Message &amp; Link
                </h1>
                <p className="text-sm sm:text-base text-[#D6CFC7] leading-[1.55] max-w-xl drop-shadow-[0_2px_12px_rgba(15,12,10,0.9)]">
                  Built for{" "}
                  <span className="text-[#FACC15] font-semibold">Dubai &amp; UAE residents</span> to stop bank
                  phishing, fake Salik/RTA links, WhatsApp scams, and remote-access APK traps across 7 languages —
                  backed by zero-trust boundary enforcement and strict user privacy.
                </p>
              </div>

              {/* Action Row */}
              <div className="flex flex-wrap items-center gap-3.5">
                <button
                  type="button"
                  onClick={onOpenLogin}
                  className="px-6 py-3.5 rounded-full bg-[#EAB308] hover:bg-[#CA8A04] text-xs sm:text-sm font-extrabold text-[#0F0C0A] inline-flex items-center gap-2.5 cyber-glow-btn transition cursor-pointer"
                >
                  <span>{t.settings.loginBtn} to Command Center</span>
                  <ArrowRight className="w-4 h-4" aria-hidden="true" />
                </button>

                <button
                  type="button"
                  onClick={onOpenRegister}
                  className="px-6 py-3.5 rounded-full bg-[#1A1512]/90 hover:bg-[#241D18] border border-[#EAB308]/35 text-xs sm:text-sm font-semibold text-[#FDE68A] inline-flex items-center gap-2 backdrop-blur-md transition cursor-pointer"
                >
                  <span>1st-Time New User</span>
                </button>

                <a
                  href="#architecture"
                  className="px-4 py-3 text-xs font-semibold text-[#D6CFC7] hover:text-[#FACC15] transition"
                >
                  Explore Architecture ↓
                </a>
              </div>

              {/* Trust Strip */}
              <div className="pt-2 grid grid-cols-3 sm:grid-cols-6 gap-2 max-w-xl">
                {["SMS", "WhatsApp", "Phishing URL", "Screenshots", "Voice", "APK / QR"].map((ch) => (
                  <div
                    key={ch}
                    className="px-2.5 py-2 rounded-xl bg-[#1A1512]/90 backdrop-blur-md border border-[#EAB308]/20 text-center text-[11px] font-semibold text-[#D6CFC7]"
                  >
                    {ch}
                  </div>
                ))}
              </div>
            </div>

            {/* RIGHT (5 cols): Open Neural Visual Stage + Clean Corner Telemetry Dock */}
            <div className="lg:col-span-5 flex flex-col items-end justify-end gap-3 min-h-[220px] lg:min-h-[380px]">
              <div className="flex flex-wrap justify-end gap-2">
                <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full cyber-glass border border-[#EAB308]/30 text-[11px] text-[#FAF7F2] backdrop-blur-md">
                  <Cpu className="w-3.5 h-3.5 text-[#FACC15]" aria-hidden="true" />
                  <span className="font-semibold">6 Defence Agents</span>
                </div>
                <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full cyber-glass border border-[#F97316]/35 text-[11px] text-[#FDE68A] backdrop-blur-md">
                  <Lock className="w-3.5 h-3.5 text-[#F97316]" aria-hidden="true" />
                  <span className="font-semibold">Zero-Trust Boundary</span>
                </div>
              </div>

              <div className="w-full sm:w-72 rounded-2xl cyber-glass border border-[#EAB308]/25 p-4 shadow-[0_20px_55px_rgba(0,0,0,0.72)]">
                <div className="flex items-center justify-between text-[11px] text-[#D6CFC7] mb-1.5">
                  <div className="flex items-center gap-2">
                    <span className="w-6 h-6 rounded-lg bg-[#EAB308]/15 border border-[#EAB308]/40 flex items-center justify-center text-[#FACC15]">
                      <Shield className="w-3.5 h-3.5" aria-hidden="true" />
                    </span>
                    <span className="font-semibold text-[#FAF7F2]">UAE Test Benchmark</span>
                  </div>
                  <span className="px-2 py-0.5 rounded-full bg-[#10B981]/15 border border-[#10B981]/35 text-[10px] text-[#10B981] font-mono font-bold">
                    0.00% FPR
                  </span>
                </div>
                <div className="flex items-baseline justify-between">
                  <span className="font-display text-3xl font-bold tracking-tight text-[#FAF7F2]">97.58%</span>
                  <span className="text-[11px] font-mono text-[#FACC15]">Sign-in protected</span>
                </div>
                <div className="mt-2.5 h-1.5 rounded-full bg-[#241D18] overflow-hidden">
                  <div className="h-full w-[97%] rounded-full bg-gradient-to-r from-[#EAB308] via-[#FACC15] to-[#F97316]" />
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 2. HORIZONTAL 4-COLUMN TELEMETRY STRIP */}
      <section className="bg-[#0F0C0A] border-b border-[#EAB308]/20" aria-label="Security Overview">
        <div className="max-w-7xl mx-auto grid grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#EAB308]/15">
          {[
            { icon: Globe, value: "7", label: "Multilingual Engines", pill: "AR / UR RTL Supported", tone: "bg-[#EAB308]/15 border-[#EAB308]/35 text-[#FACC15]" },
            { icon: Lock, value: "SHA-256", label: "Salted Trend Telemetry", pill: "Zero Raw Logs", tone: "bg-[#F97316]/15 border-[#F97316]/40 text-[#F97316]" },
            { icon: Layers, value: "Zero-Trust", label: "Row-Level Security", pill: "Admin-ID Locked", tone: "bg-[#EAB308]/15 border-[#EAB308]/35 text-[#FDE68A]" },
            { icon: Activity, value: "97.58 %", label: "Offline Eval Accuracy", pill: "100% Precision", tone: "bg-[#10B981]/15 border-[#10B981]/35 text-[#10B981]" },
          ].map((stat) => {
            const Icon = stat.icon;
            return (
              <div key={stat.label} className="px-6 py-8 flex flex-col items-center text-center gap-2">
                <div className={`w-8 h-8 rounded-lg border flex items-center justify-center mb-1 ${stat.tone}`}>
                  <Icon className="w-4 h-4" aria-hidden="true" />
                </div>
                <div className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-[#FAF7F2]">
                  {stat.value}
                </div>
                <div className="text-[12px] text-[#D6CFC7]">{stat.label}</div>
                <span className="mt-1 px-2.5 py-0.5 rounded-full bg-[#1A1512] border border-[#EAB308]/20 text-[10px] font-mono text-[#FDE68A] font-medium">
                  {stat.pill}
                </span>
              </div>
            );
          })}
        </div>
      </section>

      {/* 3. INTERACTIVE ARCHITECTURE EXPLORER */}
      <section id="architecture" className="bg-[#14100D] border-b border-[#EAB308]/20 py-16 px-4 sm:px-6" aria-label="Security Architecture">
        <div className="max-w-6xl mx-auto space-y-10">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
            <div className="space-y-2.5 max-w-xl">
              <span className="inline-block px-3 py-1 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/40 text-[10px] font-bold uppercase tracking-widest text-[#FACC15]">
                Interactive System Blueprint
              </span>
              <h2 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-[#FAF7F2]">
                How{" "}
                <span className="bg-gradient-to-r from-[#EAB308] via-[#FDE68A] to-[#F97316] bg-clip-text text-transparent font-bold">
                  Nexus Scam Shield
                </span>{" "}
                defends your device &amp; data
              </h2>
            </div>

            <div className="inline-flex flex-wrap gap-1.5 p-1 rounded-2xl bg-[#0F0C0A] border border-[#EAB308]/20">
              {(
                [
                  { id: "agents", label: "01 · Multi-Agent AI" },
                  { id: "boundary", label: "02 · Zero-Trust Boundary" },
                  { id: "privacy", label: "03 · Privacy Policy" },
                ] as { id: ArchTab; label: string }[]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveArch(tab.id)}
                  className={`px-3.5 py-2 rounded-xl text-xs font-semibold transition cursor-pointer ${
                    activeArch === tab.id
                      ? "bg-[#EAB308] text-[#0F0C0A] font-bold shadow"
                      : "text-[#D6CFC7] hover:text-[#FAF7F2]"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-7 rounded-3xl cyber-card p-6 sm:p-8 flex flex-col justify-between space-y-6">
              <div className="space-y-3">
                <span className="inline-block px-2.5 py-1 rounded-full bg-[#EAB308]/12 border border-[#EAB308]/35 text-[10px] font-mono font-bold uppercase tracking-wider text-[#FACC15]">
                  {arch.badge}
                </span>
                <h3 className="font-display text-2xl font-semibold text-[#FAF7F2]">{arch.title}</h3>
                <p className="text-[14px] text-[#D6CFC7] leading-[1.55]">{arch.subtitle}</p>
              </div>

              <div className="space-y-3">
                {arch.points.map((pt) => (
                  <div
                    key={pt.label}
                    className="p-3.5 rounded-2xl bg-[#241D18] border border-[#EAB308]/20 flex items-start gap-3"
                  >
                    <Check className="w-4 h-4 text-[#FACC15] shrink-0 mt-0.5" aria-hidden="true" />
                    <div>
                      <div className="text-sm font-bold text-[#FAF7F2]">{pt.label}</div>
                      <div className="text-[14px] text-[#D6CFC7] leading-[1.55] mt-0.5">{pt.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-5 rounded-3xl cyber-glass border border-[#EAB308]/22 p-6 sm:p-7 flex flex-col justify-between space-y-6">
              <div className="space-y-4">
                <div className="flex items-center justify-between text-xs font-mono text-[#D6CFC7]">
                  <span>// Layer Telemetry</span>
                  <span className="text-[#10B981] font-bold">VERIFIED</span>
                </div>

                <div className="space-y-3">
                  {arch.metrics.map((m) => (
                    <div
                      key={m.label}
                      className="p-4 rounded-2xl bg-[#241D18] border border-[#EAB308]/20 flex items-center justify-between"
                    >
                      <span className="text-xs text-[#D6CFC7]">{m.label}</span>
                      <span className={`text-lg font-bold font-mono ${m.accent}`}>{m.value}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="pt-4 border-t border-[#EAB308]/20 space-y-3">
                <p className="text-[14px] leading-[1.55] text-[#D6CFC7]">
                  Tools (Scanner, DeviceGuard, Family Alerts) unlock immediately once signed in.
                </p>
                <div className="flex gap-2.5">
                  <button
                    type="button"
                    onClick={onOpenLogin}
                    className="flex-1 py-2.5 rounded-full bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] text-xs font-extrabold cursor-pointer transition"
                  >
                    {t.settings.loginBtn}
                  </button>
                  <button
                    type="button"
                    onClick={onOpenRegister}
                    className="flex-1 py-2.5 rounded-full bg-[#241D18] hover:bg-[#2F261F] border border-[#EAB308]/35 text-[#FDE68A] text-xs font-semibold cursor-pointer transition"
                  >
                    1st-Time Signup
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4. GLOBAL CYBER THREAT MAP SHOWCASE */}
      <section className="bg-[#0F0C0A] gold-radial-glow border-b border-[#EAB308]/20 py-16 px-4 sm:px-6" aria-label="Global Cyber Threat Map">
        <div className="max-w-6xl mx-auto space-y-8">
          <div className="text-center space-y-3 max-w-xl mx-auto">
            <span className="inline-block px-3 py-1 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/45 text-[10px] font-bold uppercase tracking-widest text-[#FACC15]">
              Global Threat Radar
            </span>
            <h2 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-[#FAF7F2]">
              Protecting{" "}
              <span className="bg-gradient-to-r from-[#EAB308] via-[#FDE68A] to-[#F97316] bg-clip-text text-transparent font-bold">
                Dubai &amp; UAE
              </span>{" "}
              against cross-border scams
            </h2>
            <p className="text-[14px] text-[#D6CFC7] leading-[1.55]">
              Visualizing phishing corridors targeting regional banking, toll, courier, and mobile endpoints.
            </p>
          </div>

          <div className="rounded-3xl cyber-card p-5 sm:p-7">
            <WorldThreatMap className="w-full" />
          </div>
        </div>
      </section>

      {/* 5. SECURITY STACK FEATURE CARDS */}
      <section id="how-it-works" className="bg-[#0F0C0A] py-16 px-4 sm:px-6" aria-label="How It Works">
        <div className="max-w-6xl mx-auto space-y-8">
          <div className="text-center space-y-2.5 max-w-lg mx-auto">
            <span className="inline-block px-3 py-1 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/45 text-[10px] font-bold uppercase tracking-widest text-[#FACC15]">
              Security Stack
            </span>
            <h2 className="font-display text-3xl font-semibold tracking-tight text-[#FAF7F2]">
              Enterprise-grade{" "}
              <span className="bg-gradient-to-r from-[#EAB308] to-[#F97316] bg-clip-text text-transparent font-bold">
                protection
              </span>{" "}
              after sign-in
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              { icon: SearchCheck, title: "Message & Vision Scan", desc: "Detect SMS, WhatsApp, and screenshot phishing inside your workspace.", tag: "ScamGuard", accent: "bg-[#EAB308]/15 border-[#EAB308]/40 text-[#FACC15]" },
              { icon: Lock, title: "Zero-Raw Privacy", desc: "Required once for new users; old users sign straight in with zero friction.", tag: "Privacy First", accent: "bg-[#10B981]/15 border-[#10B981]/35 text-[#10B981]" },
              { icon: Link2, title: "Link Forensics", desc: "Unshortens links safely and flags typosquats, punycode, and .apk traps.", tag: "LinkGuard", accent: "bg-[#F97316]/15 border-[#F97316]/40 text-[#F97316]" },
              { icon: Smartphone, title: "Automatic DeviceGuard", desc: "Checks browser HTTPS posture and isolates risky folder/website payloads.", tag: "DeviceGuard", accent: "bg-[#EAB308]/15 border-[#EAB308]/40 text-[#FDE68A]" },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div key={item.title} className="rounded-2xl cyber-card p-5 space-y-3 hover:border-[#EAB308]/50 transition">
                  <div className={`w-9 h-9 rounded-xl border flex items-center justify-center ${item.accent}`}>
                    <Icon className="w-4 h-4" aria-hidden="true" />
                  </div>
                  <h3 className="font-display text-base font-bold text-[#FAF7F2]">{item.title}</h3>
                  <p className="text-[14px] text-[#D6CFC7] leading-[1.55]">{item.desc}</p>
                  <div className="pt-2 border-t border-[#EAB308]/15 flex items-center justify-between text-[11px]">
                    <span className="text-[#D6CFC7]/75">Module</span>
                    <span className="inline-flex items-center gap-1 font-mono font-semibold text-[#FACC15]">
                      {item.tag}
                      <Check className="w-3 h-3 text-[#10B981]" aria-hidden="true" />
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 6. EXECUTIVE FOOTER */}
      <footer className="bg-[#0F0C0A] border-t border-[#EAB308]/20 py-8 px-4 sm:px-6">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-[#D6CFC7]">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-[#1A1512] border border-[#EAB308]/25 text-[#FACC15]">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
            </div>
            <span className="font-display font-bold text-[#FAF7F2]">{t.appName}</span>
            <span>• {t.tagline}</span>
          </div>
          <div className="flex items-center gap-5 font-medium text-[#D6CFC7]">
            <button type="button" onClick={onOpenLogin} className="hover:text-[#FACC15] cursor-pointer">
              {t.settings.loginBtn}
            </button>
            <button type="button" onClick={onOpenRegister} className="hover:text-[#F97316] cursor-pointer">
              {t.settings.registerBtn}
            </button>
          </div>
          <div className="text-[11px] font-mono text-[#D6CFC7]/80">Zero-raw privacy • Dubai Sovereign Cyber Defence</div>
        </div>
      </footer>
    </div>
  );
}
