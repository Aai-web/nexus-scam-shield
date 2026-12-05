import { useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Cpu,
  Dna,
  Globe,
  Mic,
  Shield,
  ShieldCheck,
  Terminal,
  Wrench,
  Zap,
} from "lucide-react";
import type {
  AcousticDeepfakeReport,
  AgentTraceStep,
  DomainInspection,
  ExtractedEntities,
  SignalCalibrationBreakdown,
  SocialEngineeringProfile,
  ThreatDNACard,
  ZeroClickSandboxReport,
} from "../types";

interface AgentTracePanelProps {
  trace: AgentTraceStep[];
  entities?: ExtractedEntities | null;
  domainInspections?: DomainInspection[];
  socialProfile?: SocialEngineeringProfile | null;
  totalLatencyMs?: number;
  cacheHit?: boolean;
  contextGate?: string;
  signalBreakdown?: SignalCalibrationBreakdown | null;
  sandboxDetonations?: ZeroClickSandboxReport[];
  acousticReport?: AcousticDeepfakeReport | null;
  threatDna?: ThreatDNACard | null;
  promptInjectionDetected?: boolean;
  promptInjectionPatterns?: string[];
}

const STAGE_STYLE: Record<string, string> = {
  Plan: "bg-[#EAB308]/15 text-[#CA8A04] dark:text-[#FACC15] border-[#EAB308]/30",
  "Parallel Tools": "bg-amber-500/15 text-amber-700 dark:text-[#FACC15] border-[#EAB308]/35",
  Verdict: "bg-amber-500/15 text-amber-700 dark:text-[#F97316] border-[#EAB308]/35",
  "Autonomous Action": "bg-[#EAB308]/15 text-emerald-700 dark:text-emerald-300 border-emerald-400/30",
};

function resolveStageLabel(step: AgentTraceStep): "Plan" | "Parallel Tools" | "Verdict" | "Autonomous Action" {
  if (step.stage_label) return step.stage_label;
  if (step.phase === "Analyze Intent" || step.phase === "Formulate Plan") return "Plan";
  if (step.phase === "Execute Tool") return "Parallel Tools";
  if (step.phase === "Synthesize Risk") return "Verdict";
  return "Autonomous Action";
}

export function AgentTracePanel({
  trace,
  entities,
  domainInspections = [],
  socialProfile,
  totalLatencyMs = 0,
  cacheHit = false,
  contextGate,
  signalBreakdown,
  sandboxDetonations = [],
  acousticReport,
  threatDna,
  promptInjectionDetected = false,
  promptInjectionPatterns = [],
}: AgentTracePanelProps) {
  const [expanded, setExpanded] = useState(true);

  if (!trace || trace.length === 0) return null;

  const entityTags = [
    ...(entities?.domains || []).map((v) => ({ kind: "Domain", val: v })),
    ...(entities?.phone_numbers || []).map((v) => ({ kind: "Phone", val: v })),
    ...(entities?.ibans || []).map((v) => ({ kind: "IBAN", val: v })),
    ...(entities?.crypto_wallets || []).map((v) => ({ kind: "Wallet", val: v })),
    ...(entities?.amounts || []).map((v) => ({ kind: "Amount", val: v })),
    ...(entities?.brands || []).map((v) => ({ kind: "Entity", val: v })),
  ];

  const activeStages = Array.from(new Set(trace.map(resolveStageLabel)));

  return (
    <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 shadow-sm space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-xl bg-[#EAB308]/15 border border-[#EAB308]/30 text-[#FACC15] flex items-center justify-center">
            <Terminal className="w-4 h-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-base sm:text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2] flex flex-wrap items-center gap-2">
              <span>Autonomous Agent Reasoning &amp; Tool Trace</span>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/35 text-[10px] font-mono font-bold text-[#CA8A04] dark:text-[#FACC15]">
                <Zap className="w-3 h-3" aria-hidden="true" />
                {totalLatencyMs || 12} ms {cacheHit ? "• TTL Cache Hit" : "• Parallel Async"}
              </span>
            </h2>
            <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
              [Plan] → [Parallel Tools] → [Verdict] → [Autonomous Action] • {trace.length} steps
              {contextGate ? ` • Context Gate: ${contextGate.replace(/_/g, " ")}` : ""}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-white/[0.06] border border-slate-200 dark:border-[#EAB308]/22 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
        >
          {expanded ? (
            <>
              <span>Collapse Trace</span>
              <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
            </>
          ) : (
            <>
              <span>Inspect Trace ({trace.length})</span>
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            </>
          )}
        </button>
      </div>

      {/* Live 4-Stage Pipeline Indicator */}
      <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-extrabold">
        {(["Plan", "Parallel Tools", "Verdict", "Autonomous Action"] as const).map((st, i) => (
          <div key={st} className="inline-flex items-center gap-1.5">
            <span
              className={`px-2.5 py-1 rounded-full border ${
                activeStages.includes(st)
                  ? STAGE_STYLE[st]
                  : "bg-slate-100 dark:bg-white/[0.04] text-slate-400 border-slate-200 dark:border-[#EAB308]/22"
              }`}
            >
              [{st}]
            </span>
            {i < 3 && <span className="text-slate-400">→</span>}
          </div>
        ))}
      </div>

      {expanded && (
        <div className="space-y-4">
          {promptInjectionDetected && (
            <div className="rounded-2xl bg-amber-500/15 border-2 border-[#EAB308]/45 p-3.5 text-xs space-y-1">
              <div className="font-black text-[#F97316] uppercase tracking-wider">
                AI-vs-AI Prompt Injection &amp; Adversarial Document/QR Firewall Triggered
              </div>
              <p className="text-slate-700 dark:text-slate-200">
                Neutralized hidden instructions targeting autonomous AI payment/assistant workflows:{" "}
                <span className="font-mono font-bold">{promptInjectionPatterns.join(", ")}</span>
              </p>
            </div>
          )}
          {/* Multi-Signal Calibration Bar */}
          {signalBreakdown && (
            <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-[#EAB308]/25 p-3.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-extrabold">
                <span className="flex items-center gap-1.5 text-[#CA8A04] dark:text-[#FACC15] uppercase tracking-wider">
                  <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                  Two-Stage Context Gate &amp; Multi-Signal Calibration
                </span>
                <span className="font-mono text-slate-700 dark:text-slate-200">
                  Calibrated Score: {signalBreakdown.calibrated_risk_score}/100 ({signalBreakdown.confidence}% conf)
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-[11px] font-mono">
                <div className="p-2 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                  <div className="text-[10px] text-slate-500">Heuristic/Regex</div>
                  <div className="font-bold">{signalBreakdown.heuristic_score}/100</div>
                </div>
                <div className="p-2 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                  <div className="text-[10px] text-slate-500">Semantic Intent</div>
                  <div className="font-bold">{signalBreakdown.semantic_intent_score}/100</div>
                </div>
                <div className="p-2 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                  <div className="text-[10px] text-slate-500">Domain / Sandbox</div>
                  <div className="font-bold">{signalBreakdown.domain_risk_score}/100</div>
                </div>
                <div className="p-2 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                  <div className="text-[10px] text-slate-500">C++ ONNX Signal</div>
                  <div className="font-bold">{signalBreakdown.neural_onnx_score}/100</div>
                </div>
                <div className="p-2 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                  <div className="text-[10px] text-slate-500">Allowlist Adj</div>
                  <div className="font-bold text-emerald-500">{signalBreakdown.allowlist_adjustment}</div>
                </div>
              </div>
            </div>
          )}

          {/* Step-by-Step Execution Log */}
          <div className="space-y-2.5">
            {trace.map((step) => {
              const stage = resolveStageLabel(step);
              return (
                <div
                  key={step.step_index}
                  className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-3.5 space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[10px] font-bold text-slate-500">#{step.step_index}</span>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-extrabold border ${STAGE_STYLE[stage]}`}>
                        [{stage}]
                      </span>
                      {step.parallel_group && (
                        <span className="px-2 py-0.5 rounded-md bg-violet-500/10 text-amber-700 dark:text-[#FACC15] font-mono text-[10px] font-bold">
                          async:{step.parallel_group}
                        </span>
                      )}
                      {step.tool_name && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-200 dark:bg-white/10 font-mono text-[10px] font-bold text-slate-800 dark:text-cyan-200">
                          <Wrench className="w-3 h-3" aria-hidden="true" />
                          {step.tool_name}()
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[10px] text-slate-500 dark:text-[#D6CFC7]">
                      <span>conf {step.confidence}%</span>
                      <span>•</span>
                      <span>{step.latency_ms} ms</span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-[#D6CFC7]">
                    <span className="font-bold text-slate-800 dark:text-slate-100">[Thought]</span> {step.thought}
                  </p>
                  <p className="text-xs text-slate-700 dark:text-zinc-200">
                    <span className="font-bold text-[#CA8A04] dark:text-[#FACC15]">[Observation]</span> {step.observation}
                  </p>
                  {step.action_taken && (
                    <p className="text-xs text-emerald-700 dark:text-emerald-300 font-semibold">
                      <span className="font-bold">[Action Taken]</span> {step.action_taken}
                    </p>
                  )}
                </div>
              );
            })}
          </div>

          {/* Tool A (Acoustic Deepfake) + Tool C (Threat DNA) + Entities + Social Profile */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            {acousticReport && (
              <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-fuchsia-400/25 p-3.5 space-y-2">
                <div className="flex items-center justify-between text-xs font-extrabold uppercase tracking-wider text-amber-700 dark:text-[#F97316]">
                  <span className="flex items-center gap-1.5">
                    <Mic className="w-3.5 h-3.5" aria-hidden="true" />
                    Tool A: Deepfake &amp; Voice-Clone Detector
                  </span>
                  <span className="font-mono">{acousticReport.synthetic_voice_probability}% AI</span>
                </div>
                <p className="text-[11px] text-slate-600 dark:text-[#D6CFC7]">
                  Engine: <span className="font-mono">{acousticReport.engine}</span> • Cadence uniformity:{" "}
                  <span className="font-mono">{acousticReport.cadence_uniformity}</span> • Risk:{" "}
                  <span className="font-bold uppercase">{acousticReport.deepfake_risk_level}</span>
                </p>
                <ul className="space-y-1 text-[11px] text-slate-600 dark:text-[#D6CFC7]">
                  {acousticReport.acoustic_markers.map((m, idx) => (
                    <li key={idx}>• {m}</li>
                  ))}
                </ul>
              </div>
            )}

            {threatDna && (
              <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-emerald-400/25 p-3.5 space-y-2">
                <div className="flex items-center justify-between text-xs font-extrabold uppercase tracking-wider text-emerald-600 dark:text-emerald-300">
                  <span className="flex items-center gap-1.5">
                    <Dna className="w-3.5 h-3.5" aria-hidden="true" />
                    Tool C: Threat DNA &amp; Network Mapper
                  </span>
                  <span className="font-mono">{threatDna.threat_dna_id}</span>
                </div>
                <p className="text-[11px] text-slate-600 dark:text-[#D6CFC7]">
                  Cluster: <span className="font-mono font-bold">{threatDna.campaign_cluster}</span> • Correlated Campaigns:{" "}
                  <span className="font-mono font-bold">{threatDna.correlated_campaign_count}</span>
                </p>
                {threatDna.linked_nodes.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {threatDna.linked_nodes.map((node, i) => (
                      <span
                        key={i}
                        className="px-2 py-1 rounded-lg bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 text-[10px] font-mono break-all"
                      >
                        {node.node_type}: <span className="font-bold">{node.value}</span>
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-[11px] text-slate-500">Zero malicious mule nodes associated.</p>
                )}
              </div>
            )}

            {entityTags.length > 0 && (
              <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-3.5 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-[#CA8A04] dark:text-[#FACC15]">
                  <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
                  Extracted Threat Entities
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {entityTags.map((tag, i) => (
                    <span
                      key={`${tag.kind}-${i}`}
                      className="px-2 py-1 rounded-lg bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 text-[11px] font-mono break-all"
                    >
                      <span className="text-slate-500 mr-1">{tag.kind}:</span>
                      <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">{tag.val}</span>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {socialProfile && (
              <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-3.5 space-y-2">
                <div className="flex items-center justify-between text-xs font-extrabold uppercase tracking-wider text-amber-600 dark:text-amber-300">
                  <span className="flex items-center gap-1.5">
                    <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                    Social Engineering Profiler
                  </span>
                  <span className="font-mono">{socialProfile.overall_manipulation_index}/100</span>
                </div>
                <div className="space-y-1.5">
                  {Object.entries(socialProfile.scores || {}).map(([k, val]) => (
                    <div key={k} className="space-y-0.5">
                      <div className="flex justify-between text-[10px] font-semibold text-slate-600 dark:text-[#D6CFC7]">
                        <span className="capitalize">{k.replace(/_/g, " ")}</span>
                        <span className="font-mono">{val}%</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            val >= 70 ? "bg-rose-500" : val >= 35 ? "bg-amber-400" : "bg-emerald-500"
                          }`}
                          style={{ width: `${Math.max(4, val)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Tool B: Zero-Click Sandbox Link Detonator */}
          {sandboxDetonations.length > 0 && (
            <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-[#EAB308]/25 p-3.5 space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-amber-700 dark:text-[#FACC15]">
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                Tool B: Zero-Click Sandbox Link Detonator
              </div>
              <div className="space-y-2">
                {sandboxDetonations.map((sb, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 space-y-1.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-bold text-slate-900 dark:text-[#FAF7F2] break-all">{sb.domain}</span>
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${
                          sb.sandbox_risk_score >= 60
                            ? "bg-rose-600 text-[#FAF7F2]"
                            : sb.sandbox_risk_score >= 25
                              ? "bg-amber-500 text-slate-950"
                              : "bg-emerald-600 text-[#FAF7F2]"
                        }`}
                      >
                        {sb.sandbox_verdict} ({sb.sandbox_risk_score}/100)
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-600 dark:text-[#D6CFC7] font-mono">
                      Redirect Hops: {sb.redirect_hops.join(" → ")}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                      SSL: <span className="font-semibold text-slate-700 dark:text-slate-200">{sb.ssl_posture}</span>
                      {typeof sb.typosquat_distance === "number" ? ` • Levenshtein Dist=${sb.typosquat_distance}` : ""} •{" "}
                      {sb.isolation_note}
                    </p>
                    {sb.hidden_forms_detected.length > 0 && (
                      <p className="text-[11px] font-bold text-rose-500">
                        Hidden Payload Forms Detected: {sb.hidden_forms_detected.join(" | ")}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {domainInspections.length > 0 && sandboxDetonations.length === 0 && (
            <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-3.5 space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-amber-700 dark:text-[#FACC15]">
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                Domain &amp; SSL Inspector
              </div>
              <div className="space-y-2">
                {domainInspections.map((d, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="space-y-0.5">
                      <p className="font-mono font-bold text-slate-900 dark:text-[#FAF7F2] break-all">{d.domain}</p>
                      <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                        SSL: <span className="font-semibold text-slate-700 dark:text-slate-200">{d.ssl_status}</span> •{" "}
                        {d.domain_age_profile}
                      </p>
                    </div>
                    <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[10px] font-bold bg-slate-900 text-[#FAF7F2] dark:bg-white/10">
                      <Shield className="w-3 h-3" aria-hidden="true" />
                      Risk {d.risk_score}/100
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
