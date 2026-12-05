import {
  Bot,
  Building2,
  Compass,
  Radar,
  ScanEye,
  SearchCheck,
  ShieldCheck,
  Smartphone,
  Users,
  Wallet,
  X,
} from "lucide-react";

export type QuickJumpTarget =
  | "scanner"
  | "prepay"
  | "device"
  | "honeypot"
  | "deepfake"
  | "multimodal"
  | "corporate"
  | "brand_radar"
  | "family"
  | "trends";

interface QuickTourModalProps {
  open: boolean;
  onClose: () => void;
  onJump: (target: QuickJumpTarget) => void;
}

const TOUR_GROUPS = [
  {
    category: "1. Core Protection",
    subtitle: "Inspect everyday messages, payments & mobile device posture",
    accent: "text-[#FACC15]",
    tools: [
      {
        id: "scanner" as QuickJumpTarget,
        name: "Universal Threat Scanner",
        desc: "Paste SMS, WhatsApp, URLs, or screenshots for 4-layer semantic & link inspection.",
        icon: SearchCheck,
      },
      {
        id: "prepay" as QuickJumpTarget,
        name: "Pre-Payment Guardian",
        desc: "Validate IBANs, UAE accounts, UPI IDs & QR links before transferring funds.",
        icon: Wallet,
      },
      {
        id: "device" as QuickJumpTarget,
        name: "DeviceGuard & Zero-Trust",
        desc: "Check HTTPS posture, APK/AnyDesk lures, and Phase-2 Clone Honeypot isolation.",
        icon: Smartphone,
      },
    ],
  },
  {
    category: "2. Active Defense & Forensics",
    subtitle: "Bait scammers, spot deepfake calls & audit doctored payment receipts",
    accent: "text-[#F97316]",
    tools: [
      {
        id: "honeypot" as QuickJumpTarget,
        name: "Counter-Scam AI Decoy",
        desc: "Safe-engage scammers to waste time & harvest mule IBANs or phishing domains.",
        icon: Bot,
      },
      {
        id: "deepfake" as QuickJumpTarget,
        name: "Deepfake & Video-Call Shield",
        desc: "Detect AI catfish images & Digital Arrest fake-police video calls via C++ ONNX.",
        icon: ScanEye,
      },
      {
        id: "multimodal" as QuickJumpTarget,
        name: "Receipt & Voice-Note Analyzer",
        desc: "ELA tamper forensics on payment receipts plus acoustic voice-clone scoring.",
        icon: Radar,
      },
    ],
  },
  {
    category: "3. Enterprise & Family",
    subtitle: "Protect businesses, senior family members & verify job/visa offers",
    accent: "text-emerald-400",
    tools: [
      {
        id: "corporate" as QuickJumpTarget,
        name: "Company & Visa Verifier",
        desc: "Audit SPF/DKIM/DMARC mail records, domain age & MOHRE visa-fee fraud.",
        icon: Building2,
      },
      {
        id: "brand_radar" as QuickJumpTarget,
        name: "SME Brand-Impersonation Radar",
        desc: "Discover typosquat lookalike domains & generate 1-click TDRA takedown notices.",
        icon: Compass,
      },
      {
        id: "family" as QuickJumpTarget,
        name: "Family & Elder Safe-Word",
        desc: "Rotating 3-second verbal Safe-Word handshake + Elder Guardian auto-lock.",
        icon: Users,
      },
    ],
  },
];

export function QuickTourModal({ open, onClose, onJump }: QuickTourModalProps) {
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="15-Second New User Quick Tour"
    >
      <div className="max-w-4xl w-full max-h-[90vh] overflow-y-auto rounded-3xl bg-[#1A1512] border border-[#EAB308]/35 shadow-2xl p-6 space-y-5 text-[#FAF7F2]">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-2xl bg-[#EAB308] text-[#0F0C0A]">
              <ShieldCheck className="w-6 h-6" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-xl sm:text-2xl font-black">
                15-Second New User Quick Tour
              </h2>
              <p className="text-xs sm:text-sm text-[#D6CFC7]">
                Nexus Scam Shield groups 10 specialized autonomous defence tools into 3 simple categories. Pick any card to launch it.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Quick Tour"
            className="p-2 rounded-full bg-[#241D18] border border-[#EAB308]/25 text-[#D6CFC7] hover:text-[#FAF7F2] cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {TOUR_GROUPS.map((grp) => (
            <div
              key={grp.category}
              className="rounded-2xl bg-[#241D18] border border-[#EAB308]/20 p-4 space-y-3"
            >
              <div>
                <h3 className={`font-display text-sm font-extrabold uppercase tracking-wider ${grp.accent}`}>
                  {grp.category}
                </h3>
                <p className="text-[11px] text-[#D6CFC7] mt-0.5">{grp.subtitle}</p>
              </div>
              <div className="space-y-2">
                {grp.tools.map((tool) => {
                  const Icon = tool.icon;
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      onClick={() => {
                        onJump(tool.id);
                        onClose();
                      }}
                      className="w-full text-left p-3 rounded-xl bg-[#1A1512] hover:bg-[#0F0C0A] border border-[#EAB308]/20 hover:border-[#EAB308]/60 transition cursor-pointer space-y-1"
                    >
                      <div className="flex items-center gap-2 text-xs font-bold text-[#FAF7F2]">
                        <Icon className="w-4 h-4 text-[#FACC15] shrink-0" aria-hidden="true" />
                        <span>{tool.name}</span>
                      </div>
                      <p className="text-[11px] text-[#D6CFC7] leading-snug">{tool.desc}</p>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2.5 rounded-full bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-xs cursor-pointer"
          >
            Got It — Start Protecting
          </button>
        </div>
      </div>
    </div>
  );
}
