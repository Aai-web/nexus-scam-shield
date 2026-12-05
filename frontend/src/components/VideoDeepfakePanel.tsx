import { useRef, useState } from "react";
import { Activity, Film, ShieldAlert, UploadCloud, Video } from "lucide-react";
import { api } from "../api";
import type { VideoDeepfakeAnalyzeResponse } from "../types";
import { AgentTracePanel } from "./AgentTracePanel";
import { HowItWorksStrip } from "./HowItWorksStrip";

export function VideoDeepfakePanel({ token }: { token: string | null }) {
  const [transcript, setTranscript] = useState(
    "Video call caller in police uniform: This is Digital Arrest Warrant #DXB-881. Do not cut the video call! Stay on camera and transfer AED 8,000 for verification."
  );
  const [videoFile, setVideoFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<VideoDeepfakeAnalyzeResponse | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  async function runVideoScan(scenarioMode: "upload" | "demo_digital_arrest" | "demo_authentic_call", overrideText?: string) {
    if (!token) {
      setError("Sign in to launch Video-Call Deepfake Shield.");
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await api.analyzeVideoDeepfake(token, {
        call_transcript: overrideText ?? transcript,
        scenario_mode: scenarioMode,
        video_file: scenarioMode === "upload" ? videoFile : null,
      });
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Video forensic scan failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <HowItWorksStrip
        toolTitle="Video-Call & Digital Arrest Deepfake Shield"
        step1="Upload a suspicious video-call/screen clip (.mp4/.webm), enter the caller dialogue, or launch a 1-click Digital Arrest demo."
        step2="C++ ONNX temporal pipeline analyzes blink cadence, lip-sync drift (ms), rPPG skin-tone pulse coherence, and coercion scripts."
        step3="Flags face-swapped police/executive video impersonators with frame telemetry and actionable defense steps."
      />
      <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-[#EAB308]/25 p-5 sm:p-6 shadow-xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#EAB308] text-[#0F0C0A] flex items-center justify-center shadow">
              <Video className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                Live &ldquo;Digital Arrest&rdquo; &amp; Video-Call Deepfake Shield
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                C++ ONNX temporal frame inspection • Blink cadence • Lip-sync drift • rPPG hemoglobin pulse detector
              </p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/35 text-[10px] font-bold text-[#FACC15]">
            rPPG + Temporal ONNX
          </span>
        </div>

        <input
          ref={inputRef}
          type="file"
          accept="video/mp4,video/webm,video/quicktime,.mp4,.webm,.mov"
          onChange={(e) => {
            const f = e.target.files?.[0] || null;
            setVideoFile(f);
            setError(null);
          }}
          className="hidden"
        />

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border-2 border-dashed border-slate-300 dark:border-[#EAB308]/22 p-4 flex flex-col items-center justify-center text-center gap-2">
            <Film className="w-8 h-8 text-fuchsia-400" aria-hidden="true" />
            <p className="text-xs font-bold">
              {videoFile ? `Clip Ready: ${videoFile.name}` : "Upload Suspicious Video-Call / Screen Clip (.mp4 / .webm)"}
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => inputRef.current?.click()}
                className="px-4 py-2 rounded-xl bg-amber-500/15 border border-[#EAB308]/35 text-amber-700 dark:text-[#F97316] text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <UploadCloud className="w-4 h-4" aria-hidden="true" />
                Choose Video Clip
              </button>
              {videoFile && (
                <button
                  type="button"
                  onClick={() => setVideoFile(null)}
                  className="px-2.5 py-1.5 rounded-xl bg-rose-600 text-[#FAF7F2] text-[11px] font-bold cursor-pointer"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="font-bold text-slate-600 dark:text-[#D6CFC7]">Video-Call Dialogue / Context</span>
            <textarea
              rows={4}
              value={transcript}
              onChange={(e) => setTranscript(e.target.value)}
              className="w-full p-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 text-xs"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || (!videoFile && !transcript.trim())}
            onClick={() => runVideoScan("upload")}
            className="px-5 py-3 rounded-2xl bg-gradient-to-r from-rose-500 via-fuchsia-500 to-violet-600 text-[#FAF7F2] font-extrabold text-xs cursor-pointer disabled:opacity-50"
          >
            {loading ? "Analyzing Temporal Frames..." : "Inspect Video-Call Clip"}
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              const t =
                "Video call caller in uniform: Digital Arrest Warrant #DXB-881. Stay on camera, do not cut the video call, transfer AED 8,000 for CBI clearance.";
              setTranscript(t);
              runVideoScan("demo_digital_arrest", t);
            }}
            className="px-3 py-2 rounded-xl bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-200 text-[11px] font-bold cursor-pointer"
          >
            1-Click Demo: Digital Arrest Face-Swap
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              const t = "Weekly family catch-up video call from Dubai Marina.";
              setTranscript(t);
              runVideoScan("demo_authentic_call", t);
            }}
            className="px-3 py-2 rounded-xl bg-[#EAB308]/15 border border-[#EAB308]/35 text-emerald-700 dark:text-emerald-200 text-[11px] font-bold cursor-pointer"
          >
            1-Click Demo: Authentic Video Call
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
                <ShieldAlert
                  className={`w-7 h-7 ${result.verdict === "scam" ? "text-rose-500" : result.verdict === "suspicious" ? "text-amber-400" : "text-emerald-500"}`}
                  aria-hidden="true"
                />
                <div>
                  <h3 className="text-lg font-black uppercase">
                    {result.verdict} — Face-Swap AI Risk {result.deepfake_probability}%
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
                    Digital Arrest Scam Flag: {result.digital_arrest_detected ? "DETECTED" : "No"} • Frames Sampled:{" "}
                    {result.frames_sampled}
                  </p>
                </div>
              </div>
              <Activity className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
            </div>

            <div className="grid grid-cols-3 gap-3 text-center text-xs font-mono">
              <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                <div className="text-[10px] text-slate-500 uppercase">Blink Cadence</div>
                <div className="text-base font-black mt-0.5">{result.blink_cadence_bpm} / min</div>
              </div>
              <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                <div className="text-[10px] text-slate-500 uppercase">Lip-Sync Drift</div>
                <div className="text-base font-black mt-0.5">{result.lip_sync_drift_ms} ms</div>
              </div>
              <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                <div className="text-[10px] text-slate-500 uppercase">rPPG Skin Pulse</div>
                <div className="text-base font-black mt-0.5">{result.rppg_pulse_coherence}</div>
              </div>
            </div>

            <ul className="space-y-1.5 text-xs">
              {result.indicators.map((ind, i) => (
                <li key={i} className="p-2.5 rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22">
                  • {ind}
                </li>
              ))}
            </ul>
          </div>

          <AgentTracePanel trace={result.execution_trace} />
        </div>
      )}
    </div>
  );
}
