import { useState } from "react";
import { Crosshair, Globe, ShieldAlert, ShieldCheck } from "lucide-react";

interface WorldThreatMapProps {
  className?: string;
}

interface CountryProfile {
  id: string;
  country: string;
  region: string;
  cx: number;
  cy: number;
  bounds?: [number, number, number, number]; // [xMin, yMin, xMax, yMax]
  threatLevel: "Critical Hub" | "High" | "Elevated" | "Monitored";
  vector: string;
  defence: string;
}

const COUNTRIES: CountryProfile[] = [
  // Middle East
  {
    id: "ae",
    country: "United Arab Emirates (Dubai / Abu Dhabi)",
    region: "Middle East & GCC",
    cx: 62.2,
    cy: 39.5,
    bounds: [61.0, 38.2, 63.6, 41.0],
    threatLevel: "Critical Hub",
    vector: "Salik toll lures, RTA fines, Emirates NBD/ADCB KYC & .apk traps",
    defence: "ScamGuard + LinkGuard + Boundary Firewall Active",
  },
  {
    id: "sa",
    country: "Saudi Arabia",
    region: "Middle East & GCC",
    cx: 59.5,
    cy: 40.5,
    bounds: [57.2, 36.8, 61.5, 43.2],
    threatLevel: "High",
    vector: "Arabic SMS banking impersonation & courier fee phishing",
    defence: "Arabic RTL ScamGuard + Official Domain Guard",
  },
  {
    id: "om",
    country: "Oman & Yemen",
    region: "Middle East",
    cx: 61.5,
    cy: 43.8,
    bounds: [58.5, 41.2, 63.8, 45.8],
    threatLevel: "Elevated",
    vector: "Customs parcel lures & mobile wallet OTP phishing",
    defence: "Multilingual OTP Safeguard Active",
  },
  {
    id: "ir",
    country: "Iran",
    region: "Middle East",
    cx: 62.5,
    cy: 35.2,
    bounds: [60.6, 33.0, 64.8, 37.8],
    threatLevel: "Elevated",
    vector: "Credential-harvesting mirrors & proxy infrastructure probes",
    defence: "Automated Boundary Threat Isolation",
  },
  {
    id: "iq",
    country: "Iraq, Syria & Jordan",
    region: "Middle East",
    cx: 58.8,
    cy: 35.0,
    bounds: [56.8, 33.4, 60.6, 36.8],
    threatLevel: "Elevated",
    vector: "Fake remittance & social verification links",
    defence: "Arabic Script Detector & LinkGuard",
  },
  {
    id: "tr",
    country: "Turkey",
    region: "Europe / Middle East",
    cx: 57.5,
    cy: 32.0,
    bounds: [55.2, 30.6, 60.0, 33.4],
    threatLevel: "Elevated",
    vector: "E-commerce & delivery tracking phishing URLs",
    defence: "Typosquat & TLD Reputation Engine",
  },

  // Asia
  {
    id: "cn",
    country: "China",
    region: "East Asia",
    cx: 75.5,
    cy: 34.0,
    bounds: [69.8, 28.0, 81.2, 39.2],
    threatLevel: "High",
    vector: "APK sideload relays, VIP investment groups & automated bot probes",
    defence: "DeviceGuard APK Blocker + Boundary Shield",
  },
  {
    id: "in",
    country: "India",
    region: "South Asia",
    cx: 68.8,
    cy: 41.5,
    bounds: [66.6, 37.0, 71.8, 47.2],
    threatLevel: "High",
    vector: "AnyDesk/TeamViewer fraud, KYC blocks & courier .apk payloads",
    defence: "Hindi/Marathi/Malayalam ScamGuard + DeviceGuard",
  },
  {
    id: "pk",
    country: "Pakistan",
    region: "South Asia",
    cx: 65.6,
    cy: 37.0,
    bounds: [64.4, 34.8, 66.8, 39.6],
    threatLevel: "High",
    vector: "Urdu prize/lottery lures & banking verification calls",
    defence: "Urdu RTL Classifier & Genuine OTP Protection",
  },
  {
    id: "bd",
    country: "Bangladesh, Nepal & Sri Lanka",
    region: "South Asia",
    cx: 71.5,
    cy: 42.5,
    bounds: [70.2, 39.5, 73.2, 47.0],
    threatLevel: "Elevated",
    vector: "Job visa fee traps & mobile wallet smishing",
    defence: "Advance-Fee & Job Scam Heuristics",
  },
  {
    id: "kz",
    country: "Kazakhstan & Central Asia",
    region: "Central Asia",
    cx: 65.5,
    cy: 29.0,
    bounds: [61.5, 25.5, 70.0, 33.0],
    threatLevel: "Monitored",
    vector: "Automated reconnaissance & credential spraying",
    defence: "Rate Limiting & Edge Intrusion Block",
  },
  {
    id: "ru",
    country: "Russia",
    region: "Eurasia",
    cx: 71.0,
    cy: 21.5,
    bounds: [58.0, 14.0, 89.0, 26.5],
    threatLevel: "High",
    vector: "Bulletproof shorteners (.ru), credential stuffing & SQLi/XSS scans",
    defence: "LinkGuard Unshortener + Boundary Guard",
  },
  {
    id: "mn",
    country: "Mongolia",
    region: "East Asia",
    cx: 75.5,
    cy: 27.0,
    bounds: [71.0, 25.2, 80.0, 28.5],
    threatLevel: "Monitored",
    vector: "Transit proxy relays & DNS evasion links",
    defence: "SSRF & Domain Entropy Inspection",
  },
  {
    id: "kr",
    country: "South Korea",
    region: "East Asia",
    cx: 82.4,
    cy: 34.4,
    bounds: [81.2, 32.2, 83.6, 36.8],
    threatLevel: "Elevated",
    vector: "Crypto exchange lookalikes & fake package alerts",
    defence: "Homograph & Crypto Pretext Rules",
  },
  {
    id: "jp",
    country: "Japan",
    region: "East Asia",
    cx: 85.2,
    cy: 34.2,
    bounds: [83.7, 30.5, 87.6, 38.0],
    threatLevel: "Elevated",
    vector: "Cloud-hosted phishing redirects & brand spoofing",
    defence: "LinkGuard Safe Browsing & TLD Shield",
  },
  {
    id: "th",
    country: "Thailand, Vietnam & Myanmar",
    region: "Southeast Asia",
    cx: 75.5,
    cy: 43.2,
    bounds: [73.0, 39.3, 78.8, 47.8],
    threatLevel: "High",
    vector: "Part-time task/pig-butchering & Telegram job scams",
    defence: "Job & Investment Scam Classifier",
  },
  {
    id: "ph",
    country: "Philippines",
    region: "Southeast Asia",
    cx: 82.2,
    cy: 45.0,
    bounds: [80.2, 41.5, 84.5, 48.6],
    threatLevel: "High",
    vector: "Tagalog bank SMS phishing & overseas recruitment scams",
    defence: "Tagalog Hybrid Rules & LinkGuard",
  },
  {
    id: "sg",
    country: "Malaysia & Singapore",
    region: "Southeast Asia",
    cx: 76.6,
    cy: 49.4,
    bounds: [74.4, 47.8, 79.4, 51.2],
    threatLevel: "Elevated",
    vector: "Fake parcel .apk installs & bank app overlays",
    defence: "APK Pattern & Permission Abuse Guard",
  },
  {
    id: "id",
    country: "Indonesia",
    region: "Southeast Asia",
    cx: 79.2,
    cy: 53.6,
    bounds: [74.2, 51.2, 85.0, 56.5],
    threatLevel: "Elevated",
    vector: "Malicious .apk invitations & WhatsApp Hijacking",
    defence: "DeviceGuard + OTP Share Protection",
  },

  // Oceania
  {
    id: "au",
    country: "Australia",
    region: "Oceania",
    cx: 90.0,
    cy: 63.0,
    bounds: [84.5, 56.6, 95.8, 70.5],
    threatLevel: "Monitored",
    vector: "Toll/parcel smishing & fake bank security links",
    defence: "LinkGuard Path & Domain Checks",
  },
  {
    id: "nz",
    country: "New Zealand",
    region: "Oceania",
    cx: 96.5,
    cy: 72.5,
    bounds: [94.0, 70.5, 99.0, 78.0],
    threatLevel: "Monitored",
    vector: "Delivery fee phishing SMS & short URL traps",
    defence: "LinkGuard Unshortener",
  },

  // Europe
  {
    id: "gb",
    country: "United Kingdom & Ireland",
    region: "Western Europe",
    cx: 45.8,
    cy: 26.0,
    bounds: [43.5, 23.8, 47.4, 28.4],
    threatLevel: "Elevated",
    vector: "Royal Mail / HMRC smishing & banking OTP phishing",
    defence: "Typosquat & Shortener Expansion Guard",
  },
  {
    id: "fr",
    country: "France & Benelux",
    region: "Western Europe",
    cx: 48.8,
    cy: 29.0,
    bounds: [47.4, 27.0, 50.2, 31.2],
    threatLevel: "Elevated",
    vector: "Urgency account suspension & parcel tax links",
    defence: "Multilingual Urgency & Link Engine",
  },
  {
    id: "es",
    country: "Spain & Portugal",
    region: "Southern Europe",
    cx: 46.2,
    cy: 32.4,
    bounds: [43.8, 30.8, 48.2, 34.8],
    threatLevel: "Monitored",
    vector: "Phishing redirectors & lookalike portals",
    defence: "SSRF-Safe LinkGuard",
  },
  {
    id: "de",
    country: "Germany & Switzerland",
    region: "Central Europe",
    cx: 51.2,
    cy: 27.0,
    bounds: [50.2, 25.0, 52.8, 29.0],
    threatLevel: "Elevated",
    vector: "Invoice fraud & malicious hosting endpoints",
    defence: "Brand Impersonation & Punycode Shield",
  },
  {
    id: "it",
    country: "Italy & Balkans",
    region: "Southern Europe",
    cx: 52.2,
    cy: 31.2,
    bounds: [50.2, 29.0, 55.2, 33.4],
    threatLevel: "Monitored",
    vector: "Banking app phishing & short-link lures",
    defence: "LinkGuard Heuristic Filter",
  },
  {
    id: "se",
    country: "Norway, Sweden & Finland",
    region: "Northern Europe",
    cx: 52.4,
    cy: 20.5,
    bounds: [49.0, 16.5, 56.5, 24.5],
    threatLevel: "Monitored",
    vector: "Automated port scans & probe bots",
    defence: "Edge Firewall & Rate Limiter",
  },
  {
    id: "ua",
    country: "Poland & Ukraine",
    region: "Eastern Europe",
    cx: 55.2,
    cy: 27.2,
    bounds: [52.8, 24.5, 58.0, 30.2],
    threatLevel: "Elevated",
    vector: "Exploit scanners & fast-flux phishing infrastructure",
    defence: "Zero-Trust Boundary Protection",
  },

  // Africa
  {
    id: "ma",
    country: "Morocco, Algeria & Tunisia",
    region: "North Africa",
    cx: 47.6,
    cy: 36.8,
    bounds: [43.0, 34.2, 51.2, 41.0],
    threatLevel: "Elevated",
    vector: "WhatsApp OTP takeover & urgent fee links",
    defence: "Arabic/French Scam Pattern Engine",
  },
  {
    id: "eg",
    country: "Egypt & Libya",
    region: "North Africa",
    cx: 54.4,
    cy: 37.8,
    bounds: [51.2, 34.8, 57.2, 41.5],
    threatLevel: "Elevated",
    vector: "Arabic bank-block lures & OTP harvesting",
    defence: "Arabic Script Detector & OTP Shield",
  },
  {
    id: "ng",
    country: "Nigeria & West Africa",
    region: "West Africa",
    cx: 47.2,
    cy: 45.8,
    bounds: [41.5, 41.0, 51.2, 50.0],
    threatLevel: "High",
    vector: "Advance-fee prizes, gift-card & romance scams",
    defence: "Lottery, Romance & Money-Transfer Rules",
  },
  {
    id: "ke",
    country: "Sudan, Ethiopia & Kenya",
    region: "East Africa",
    cx: 57.5,
    cy: 47.5,
    bounds: [54.2, 41.5, 61.5, 54.0],
    threatLevel: "Elevated",
    vector: "Mobile money fraud & fake job recruitment fees",
    defence: "Job Scam & Payment Lure Detection",
  },
  {
    id: "cd",
    country: "DR Congo & Central Africa",
    region: "Central Africa",
    cx: 53.5,
    cy: 52.5,
    bounds: [50.8, 49.0, 56.8, 57.5],
    threatLevel: "Monitored",
    vector: "Spoofed inheritance & wire transfer scams",
    defence: "Advance-Fee Classifier",
  },
  {
    id: "za",
    country: "South Africa & Southern Africa",
    region: "Southern Africa",
    cx: 54.2,
    cy: 62.5,
    bounds: [50.5, 57.5, 59.0, 69.5],
    threatLevel: "Elevated",
    vector: "SIM-swap lures & bank verification smishing",
    defence: "Hybrid Rule + LinkGuard Inspector",
  },
  {
    id: "mg",
    country: "Madagascar",
    region: "Southern Africa",
    cx: 60.4,
    cy: 60.5,
    bounds: [59.0, 56.5, 62.5, 65.5],
    threatLevel: "Monitored",
    vector: "SMS forwarding & phishing redirects",
    defence: "LinkGuard TLD & Redirect Check",
  },

  // Americas
  {
    id: "ca",
    country: "Canada",
    region: "North America",
    cx: 24.0,
    cy: 23.5,
    bounds: [12.0, 14.0, 35.5, 28.5],
    threatLevel: "Monitored",
    vector: "Cloud phishing landing pages & spoofed tax notices",
    defence: "LinkGuard Safe Browsing Check",
  },
  {
    id: "gl",
    country: "Greenland",
    region: "North Atlantic",
    cx: 40.0,
    cy: 19.5,
    bounds: [35.5, 13.0, 44.5, 24.5],
    threatLevel: "Monitored",
    vector: "Sub-arctic telemetry monitoring",
    defence: "Global NetworkGuard Telemetry",
  },
  {
    id: "us",
    country: "United States",
    region: "North America",
    cx: 24.5,
    cy: 33.0,
    bounds: [11.0, 28.5, 34.0, 38.2],
    threatLevel: "Elevated",
    vector: "Shortened link infrastructure & cloud credential kits",
    defence: "SSRF-Safe LinkGuard Unshortener",
  },
  {
    id: "mx",
    country: "Mexico & Central America",
    region: "North America",
    cx: 22.8,
    cy: 42.0,
    bounds: [16.5, 38.2, 28.5, 47.0],
    threatLevel: "Elevated",
    vector: "SMS parcel customs fees & banking login traps",
    defence: "Parcel & Urgency Ruleset",
  },
  {
    id: "co",
    country: "Colombia & Venezuela",
    region: "South America",
    cx: 29.5,
    cy: 49.5,
    bounds: [25.5, 46.5, 34.5, 52.5],
    threatLevel: "Elevated",
    vector: "WhatsApp verification code theft",
    defence: "OTP Harvest Protection",
  },
  {
    id: "br",
    country: "Brazil",
    region: "South America",
    cx: 33.0,
    cy: 58.0,
    bounds: [29.0, 52.5, 38.5, 66.0],
    threatLevel: "High",
    vector: "WhatsApp cloning, banking trojans & .apk drops",
    defence: "DeviceGuard + Phishing Link Shield",
  },
  {
    id: "pe",
    country: "Peru, Bolivia & Ecuador",
    region: "South America",
    cx: 26.8,
    cy: 56.5,
    bounds: [23.5, 52.0, 29.0, 64.0],
    threatLevel: "Monitored",
    vector: "Courier smishing & credential forms",
    defence: "LinkGuard Path Inspection",
  },
  {
    id: "ar",
    country: "Argentina & Chile",
    region: "South America",
    cx: 27.2,
    cy: 71.5,
    bounds: [23.0, 64.0, 32.0, 83.0],
    threatLevel: "Elevated",
    vector: "Credential-stuffing & automated boundary probes",
    defence: "Blocked at Boundary Firewall",
  },
];

function resolveCountryAtPoint(x: number, y: number): CountryProfile {
  for (const c of COUNTRIES) {
    if (!c.bounds) continue;
    const [xMin, yMin, xMax, yMax] = c.bounds;
    if (x >= xMin && x <= xMax && y >= yMin && y <= yMax) {
      return c;
    }
  }
  // Nearest country fallback if user clicks coastline / border / ocean
  let nearest = COUNTRIES[0];
  let minD = Infinity;
  for (const c of COUNTRIES) {
    const d = Math.hypot(c.cx - x, c.cy - y);
    if (d < minD) {
      minD = d;
      nearest = c;
    }
  }
  return nearest;
}

export function WorldThreatMap({ className = "w-full" }: WorldThreatMapProps) {
  const [selected, setSelected] = useState<CountryProfile>(COUNTRIES[0]);
  const [pinCoords, setPinCoords] = useState<{ x: number; y: number }>({
    x: COUNTRIES[0].cx,
    y: COUNTRIES[0].cy,
  });

  function updatePoint(clientX: number, clientY: number, rect: DOMRect) {
    const x = Math.max(2, Math.min(98, ((clientX - rect.left) / rect.width) * 100));
    const y = Math.max(4, Math.min(96, ((clientY - rect.top) / rect.height) * 100));
    setPinCoords({ x, y });
    setSelected(resolveCountryAtPoint(x, y));
  }

  const badgeClass =
    selected.threatLevel === "Critical Hub"
      ? "bg-[#EAB308]/20 text-[#FACC15] border-[#EAB308]/45"
      : selected.threatLevel === "High"
        ? "bg-[#EF4444]/20 text-rose-300 border-[#EF4444]/40"
        : "bg-[#F97316]/15 text-[#FDE68A] border-[#F97316]/35";

  return (
    <div className={`space-y-4 ${className}`}>
      {/* Dynamic Header showing currently clicked/hovered country */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        <span className="text-[#D6CFC7] flex items-center gap-2">
          <Globe className="w-3.5 h-3.5 text-[#EAB308]" aria-hidden="true" />
          // Active Threat Radar • Country:{" "}
          <strong className="text-[#FACC15] font-semibold">{selected.country}</strong>
        </span>
        <span className="inline-flex items-center gap-1.5 text-[#FDE68A] font-semibold">
          <span className="w-1.5 h-1.5 rounded-full bg-[#EAB308] animate-pulse" aria-hidden="true" />
          Click or hover any country on the map
        </span>
      </div>

      {/* Interactive Global Map Container (all countries active) */}
      <div
        onClick={(e) => updatePoint(e.clientX, e.clientY, e.currentTarget.getBoundingClientRect())}
        onMouseMove={(e) => {
          if (e.buttons === 0) return; // drag/click updates continuously; clicks always update
          updatePoint(e.clientX, e.clientY, e.currentTarget.getBoundingClientRect());
        }}
        role="region"
        aria-label="Interactive Global Country Threat Map"
        className="relative w-full aspect-[735/412] rounded-2xl overflow-hidden bg-[#0F0C0A] border border-[#EAB308]/25 cursor-crosshair select-none"
      >
        <img
          src="/world-threat-map.jpg"
          alt="Global Cyber Threat Network Map"
          draggable={false}
          className="w-full h-full object-cover"
          style={{
            filter: "sepia(0.85) hue-rotate(8deg) saturate(2.1) brightness(0.95)",
          }}
        />

        {/* Subtle Espresso Carbon vignette edges so map blends cleanly into card */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              "radial-gradient(ellipse 85% 80% at 50% 48%, transparent 50%, rgba(15,12,10,0.78) 100%)",
          }}
        />

        {/* Interactive Hotspot Dots across major global countries */}
        {COUNTRIES.map((c) => {
          const isActive = selected.id === c.id;
          return (
            <button
              key={c.id}
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setPinCoords({ x: c.cx, y: c.cy });
                setSelected(c);
              }}
              aria-label={c.country}
              style={{ left: `${c.cx}%`, top: `${c.cy}%` }}
              className="absolute -translate-x-1/2 -translate-y-1/2 z-10 p-1.5 group/pin cursor-pointer focus:outline-none"
            >
              <span
                className={`block rounded-full transition-transform duration-150 ${
                  isActive
                    ? "w-3.5 h-3.5 scale-125 bg-[#FACC15] shadow-[0_0_18px_#EAB308]"
                    : "w-2 h-2 bg-[#EAB308]/85 hover:scale-150 hover:bg-[#F97316] shadow-[0_0_8px_#EAB308]"
                }`}
              />
            </button>
          );
        })}

        {/* Active Crosshair + Live Country Name Floating Tag directly at clicked/selected spot */}
        <div
          aria-hidden="true"
          style={{ left: `${pinCoords.x}%`, top: `${pinCoords.y}%` }}
          className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 z-20"
        >
          <div className="w-8 h-8 rounded-full border border-[#FACC15] flex items-center justify-center bg-[#EAB308]/15 shadow-[0_0_22px_rgba(234,179,8,0.55)]">
            <Crosshair className="w-4 h-4 text-[#FDE68A]" />
          </div>
          <div className="absolute left-1/2 -translate-x-1/2 bottom-full mb-1.5 px-2.5 py-1 rounded-lg bg-[#0F0C0A]/95 border border-[#EAB308]/50 text-[11px] font-bold text-[#FDE68A] whitespace-nowrap shadow-xl">
            {selected.country}
          </div>
        </div>
      </div>

      {/* Live Selected Country Telemetry Readout */}
      <div className="rounded-2xl bg-[#241D18] border border-[#EAB308]/25 p-4 grid grid-cols-1 md:grid-cols-3 gap-4 items-center">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${badgeClass}`}>
              {selected.threatLevel}
            </span>
            <span className="text-[11px] font-mono text-[#D6CFC7]">{selected.region}</span>
          </div>
          <div className="text-sm font-bold text-[#FAF7F2]">{selected.country}</div>
        </div>

        <div className="space-y-1">
          <div className="text-[10px] uppercase tracking-wider text-[#F97316] font-bold flex items-center gap-1">
            <ShieldAlert className="w-3.5 h-3.5 text-[#F97316]" aria-hidden="true" />
            Active Threat Corridor
          </div>
          <p className="text-[14px] leading-[1.55] text-[#D6CFC7]">{selected.vector}</p>
        </div>

        <div className="space-y-1">
          <div className="text-[10px] uppercase tracking-wider text-[#FACC15] font-bold flex items-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5 text-[#10B981]" aria-hidden="true" />
            Nexus Shield Coverage
          </div>
          <p className="text-[14px] leading-[1.55] text-[#FDE68A] font-semibold">{selected.defence}</p>
        </div>
      </div>
    </div>
  );
}
