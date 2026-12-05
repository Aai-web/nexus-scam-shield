import { useRef, useState } from "react";
import { FileSearch, ImagePlus, Mic, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { MultimodalAnalyzeResponse } from "../types";
import { AgentTracePanel } from "./AgentTracePanel";
import { HowItWorksStrip } from "./HowItWorksStrip";

export function MultimodalAnalyzerPanel({ token }: { token: string | null }) {
  const [transcript, setTranscript] = useState(
    "Caller voice note: This is Emirates NBD Security Department. Do not hang up! Your account will be frozen in 1 hour unless you install AnyDesk and read out your OTP."
  );
  const [senderHeader, setSenderHeader] = useState("security-enbd-alerts@gmail.com");
  const [file, setFile] = useState<File | null>(null);
  const [audioFile, setAudioFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<MultimodalAnalyzeResponse | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const audioInputRef = useRef<HTMLInputElement | null>(null);

  function handleFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    setFile(f);
    setPreviewUrl(URL.createObjectURL(f));
    setError(null);
  }

  function handleAudioSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    setAudioFile(f);
    setError(null);
  }

  async function runAnalyze(override?: { text: string; sender: string }) {
    if (!token) {
      setError("Sign in to run Multimodal Receipt & Voice-Note Forensics.");
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await api.multimodalAnalyze(token, {
        transcript_text: override ? override.text : transcript,
        sender_header: override ? override.sender : senderHeader,
        file: override ? null : file,
        audio_file: override ? null : audioFile,
      });
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Multimodal analysis failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <HowItWorksStrip
        toolTitle="Multimodal Receipt & Voice-Note Analyzer"
        step1="Upload a payment receipt screenshot, an audio voice note (.wav/.mp3), and/or paste the transcript and sender email."
        step2="C++ libvips ELA tamper detector checks receipt editing spikes while the Acoustic ONNX hook evaluates synthetic voice cadence."
        step3="Outputs an integrated visual + acoustic verdict, Threat DNA ID, and extracted bank/domain indicators."
      />
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/25 p-5 sm:p-6 shadow-xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#EAB308] text-[#0F0C0A] flex items-center justify-center shadow">
              <FileSearch className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Multimodal Receipt Screenshot &amp; Voice-Note Analyzer
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                Inspect doctored transfer receipts (ELA tampering, editor tags) + urgent voice call transcripts &amp; spoofed email headers
              </p>
            </div>
          </div>
        </div>

        <input
          ref={inputRef}
          type="file"
          accept="image/png,image/jpeg,image/webp"
          onChange={handleFileSelect}
          className="hidden"
        />
        <input
          ref={audioInputRef}
          type="file"
          accept="audio/*,.mp3,.wav,.m4a,.ogg,.webm"
          onChange={handleAudioSelect}
          className="hidden"
        />

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Screenshot Receipt Dropzone */}
          <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border-2 border-dashed border-slate-300 dark:border-[#EAB308]/22 p-4 flex flex-col items-center justify-center text-center gap-2">
            {previewUrl ? (
              <>
                <img src={previewUrl} alt="Receipt preview" className="max-h-32 rounded-xl object-contain" />
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold truncate max-w-44">{file?.name}</span>
                  <button
                    type="button"
                    onClick={() => {
                      setFile(null);
                      setPreviewUrl(null);
                    }}
                    className="px-2 py-0.5 rounded bg-rose-600 text-[#FAF7F2] text-[10px] font-bold cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
              </>
            ) : (
              <>
                <ImagePlus className="w-8 h-8 text-[#FACC15]" aria-hidden="true" />
                <p className="text-xs font-bold">Upload Fake Bank Receipt / Phishing Email Screenshot</p>
                <button
                  type="button"
                  onClick={() => inputRef.current?.click()}
                  className="px-4 py-2 rounded-xl bg-[#EAB308]/15 border border-[#EAB308]/30 text-[#CA8A04] dark:text-[#FACC15] text-xs font-bold cursor-pointer"
                >
                  Choose Image (PNG/JPG/WEBP)
                </button>
              </>
            )}
          </div>

          {/* Voice Note / Sender Header */}
          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="font-bold text-slate-600 dark:text-[#D6CFC7] flex items-center gap-1.5">
                <Mic className="w-3.5 h-3.5 text-[#FACC15]" aria-hidden="true" />
                Voice Note / Call Transcript or Receipt Text
              </span>
              <textarea
                rows={4}
                value={transcript}
                onChange={(e) => setTranscript(e.target.value)}
                className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-xs"
              />
            </label>
            <label className="block space-y-1">
              <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Sender Email / Caller Header (Optional)</span>
              <input
                type="text"
                value={senderHeader}
                onChange={(e) => setSenderHeader(e.target.value)}
                className="w-full p-2 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 font-mono text-xs"
              />
            </label>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={() => audioInputRef.current?.click()}
                className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-[#EAB308]/35 text-amber-700 dark:text-[#F97316] text-[11px] font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Mic className="w-3.5 h-3.5" aria-hidden="true" />
                {audioFile ? `Audio: ${audioFile.name}` : "Attach Voice Note / Audio (.mp3/.wav)"}
              </button>
              {audioFile && (
                <button
                  type="button"
                  onClick={() => setAudioFile(null)}
                  className="text-[11px] font-bold text-rose-500 cursor-pointer"
                >
                  Clear Audio
                </button>
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || (!file && !audioFile && !transcript.trim())}
            onClick={() => runAnalyze()}
            className="px-5 py-3 rounded-2xl bg-gradient-to-r from-[#EAB308] via-[#FACC15] to-[#F97316] text-[#FAF7F2] font-extrabold text-xs cursor-pointer disabled:opacity-50"
          >
            {loading ? "Analyzing Multimodal Evidence..." : "Run Multimodal Forensic Inspection"}
          </button>
          <button
            type="button"
            onClick={() => {
              const t =
                "Fake Wire Receipt #9921: AED 18,000 incoming transfer PENDING CLEARANCE FEE. Pay AED 450 tax to unlock transfer via https://bank-wire-release.xyz.";
              const s = "wire-support-enbd@gmail.com";
              setTranscript(t);
              setSenderHeader(s);
              runAnalyze({ text: t, sender: s });
            }}
            className="px-3 py-2 rounded-xl bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: Fake Wire Receipt Pretext
          </button>
          <button
            type="button"
            onClick={() => {
              const t =
                "WhatsApp Voice Note: Stay on the line! I am from Dubai Police Cyber unit. Transfer to investigation desk, install TeamViewer and read out your Emirates ID OTP now.";
              const s = "+971509911223";
              setTranscript(t);
              setSenderHeader(s);
              runAnalyze({ text: t, sender: s });
            }}
            className="px-3 py-2 rounded-xl bg-amber-500/15 border border-amber-400/35 text-amber-700 dark:text-amber-200 text-[11px] font-bold cursor-pointer"
          >
            Demo: High-Pressure Voice Call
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
          <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert
                  className={`w-6 h-6 ${result.verdict === "scam" ? "text-rose-500" : result.verdict === "suspicious" ? "text-amber-400" : "text-emerald-500"}`}
                  aria-hidden="true"
                />
                <div>
                  <h3 className="text-lg font-black uppercase">
                    {result.verdict} ({result.risk_score}/100)
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
                    Modality: {result.modality} • ELA Spike: {result.ela_spike_ratio}x • Visual Risk: {result.visual_tamper_score}% • Script Risk:{" "}
                    {result.transcript_risk_score}%
                  </p>
                </div>
              </div>
              {result.editor_markers.length > 0 && (
                <span className="px-3 py-1 rounded-full bg-rose-500/15 text-rose-400 text-xs font-bold">
                  Editor Detected: {result.editor_markers.join(", ")}
                </span>
              )}
            </div>
            <ul className="space-y-1.5 text-xs">
              {result.forensic_findings.map((f, idx) => (
                <li key={idx} className="p-2 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  • {f}
                </li>
              ))}
            </ul>
          </div>

          <AgentTracePanel
            trace={result.execution_trace}
            entities={result.extracted_entities}
            socialProfile={result.social_profile}
            acousticReport={result.acoustic_report}
            threatDna={result.threat_dna}
          />
        </div>
      )}
    </div>
  );
}
