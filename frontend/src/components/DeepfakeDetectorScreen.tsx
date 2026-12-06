import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Cpu,
  FileWarning,
  ImagePlus,
  ScanEye,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  UploadCloud,
} from "lucide-react";
import { api } from "../api";
import type { DeepfakeScanResult } from "../types";
import { HowItWorksStrip } from "./HowItWorksStrip";
import { MultimodalAnalyzerPanel } from "./MultimodalAnalyzerPanel";
import { VideoDeepfakePanel } from "./VideoDeepfakePanel";

interface DeepfakeDetectorScreenProps {
  token: string | null;
  initialTab?: "image" | "multimodal" | "video";
}

const MAX_BYTES = 10 * 1024 * 1024;
const ALLOWED_MIME = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp"]);

export function DeepfakeDetectorScreen({ token, initialTab = "image" }: DeepfakeDetectorScreenProps) {
  const [labTab, setLabTab] = useState<"image" | "multimodal" | "video">(initialTab);
  useEffect(() => {
    setLabTab(initialTab);
  }, [initialTab]);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [scanMode, setScanMode] = useState<"advanced" | "standard">("advanced");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DeepfakeScanResult | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  function acceptFile(file: File | undefined | null) {
    if (!file) return;
    setError(null);
    setResult(null);

    if (!ALLOWED_MIME.has(file.type.toLowerCase())) {
      setError("Unsupported file type. Please upload JPG, PNG, or WEBP.");
      return;
    }
    if (file.size === 0 || file.size > MAX_BYTES) {
      setError("File must be non-empty and under 10 MB.");
      return;
    }

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(file);
    setPreviewUrl(URL.createObjectURL(file));
  }

  function handleClear() {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(null);
    setPreviewUrl(null);
    setResult(null);
    setError(null);
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  function handleDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    acceptFile(file);
  }

  async function handleScan() {
    if (!selectedFile || !token) return;
    setScanning(true);
    setError(null);
    try {
      const res = await api.scanDeepfake(selectedFile, token, scanMode);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Deepfake forensic scan failed.");
    } finally {
      setScanning(false);
    }
  }

  const isAi = result?.verdict === "AI-Generated (High Risk)";
  const isSuspicious = result?.verdict === "Suspicious / Edited";

  const badgeStyle = isAi
    ? "bg-rose-500/15 text-rose-300 border-rose-400/45"
    : isSuspicious
      ? "bg-amber-500/15 text-amber-300 border-amber-400/45"
      : "bg-[#EAB308]/15 text-emerald-300 border-[#EAB308]/45";

  const barGradient = isAi
    ? "from-amber-400 via-orange-500 to-rose-500"
    : isSuspicious
      ? "from-[#EAB308] via-[#F59E0B] to-[#F97316]"
      : "from-[#EAB308] via-[#FACC15] to-[#F97316]";

  return (
    <section className="space-y-6" aria-label="AI-Generated & Deepfake Image Detector">
      {/* Header Banner */}
      <div className="rounded-3xl cyber-glass border border-[#EAB308]/22 p-5 sm:p-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="p-3 rounded-2xl bg-[#EAB308] text-[#0F0C0A] shadow-lg">
            <ScanEye className="w-7 h-7" aria-hidden="true" />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-[#FAF7F2]">
                AI & Deepfake Image Detector
              </h1>
              <span className="px-2.5 py-0.5 rounded-full bg-[#EAB308]/15 border border-[#EAB308]/30 text-[10px] font-bold uppercase tracking-wider text-[#CA8A04] dark:text-[#FACC15]">
                Forensic Lab
              </span>
            </div>
            <p className="text-xs sm:text-sm text-slate-600 dark:text-[#D6CFC7] mt-1">
              Verify fake Emirates IDs, edited scam payment screenshots, or AI-generated catfish photos using neural vision + EXIF provenance checks.
            </p>
          </div>
        </div>

        <div className="inline-flex flex-wrap p-1 rounded-2xl bg-slate-200 dark:bg-[#241D18] border border-slate-300 dark:border-[#EAB308]/22 gap-1">
          <button
            type="button"
            onClick={() => setLabTab("image")}
            className={`px-3.5 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
              labTab === "image"
                ? "bg-gradient-to-r bg-[#EAB308] text-[#0F0C0A]"
                : "text-slate-600 dark:text-zinc-300"
            }`}
          >
            AI Image &amp; Blur Forensics
          </button>
          <button
            type="button"
            onClick={() => setLabTab("multimodal")}
            className={`px-3.5 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
              labTab === "multimodal"
                ? "bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A]"
                : "text-slate-600 dark:text-zinc-300"
            }`}
          >
            Receipt &amp; Voice-Note Analyzer
          </button>
          <button
            type="button"
            onClick={() => setLabTab("video")}
            className={`px-3.5 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
              labTab === "video"
                ? "bg-gradient-to-r bg-[#D4AF37] text-[#FAF7F2]"
                : "text-slate-600 dark:text-zinc-300"
            }`}
          >
            Video-Call Deepfake Shield
          </button>
        </div>
      </div>

      {labTab === "video" ? (
        <VideoDeepfakePanel token={token} />
      ) : labTab === "multimodal" ? (
        <MultimodalAnalyzerPanel token={token} />
      ) : (
        <>
          <HowItWorksStrip
            toolTitle="AI Image & Blur Forensics"
            step1="Drop any profile photo, Emirates ID scan, or payment screenshot (JPG, PNG, or WEBP under 10 MB)."
            step2="C++ libvips + ONNX ViT neural forensic detector inspects sensor noise, ELA spikes, EXIF tags, and facial skin gradients."
            step3="Receive a verified REAL IMAGE / AI-GENERATED / LIKELY AI-EDITED verdict with forensic metrics."
          />
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* LEFT 6 COLS: Drag-and-Drop Upload + Image Preview + Scan Trigger */}
        <div className="lg:col-span-6 rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 sm:p-6 shadow-xl space-y-5">
          <input
            ref={fileInputRef}
            type="file"
            accept="image/jpeg,image/png,image/webp"
            onChange={(e) => acceptFile(e.target.files?.[0])}
            className="hidden"
            aria-label="Upload image for AI manipulation scan"
          />

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => {
              if (!previewUrl) fileInputRef.current?.click();
            }}
            className={`relative rounded-2xl border-2 border-dashed transition overflow-hidden ${
              dragActive
                ? "border-[#EAB308] bg-[#EAB308]/12"
                : previewUrl
                  ? "border-[#EAB308]/22 bg-[#0F0C0A]"
                  : "border-slate-300 dark:border-[#EAB308]/22 bg-slate-50 dark:bg-[#241D18]/80 hover:border-[#EAB308]/60 cursor-pointer"
            }`}
          >
            {!previewUrl ? (
              <div className="py-14 px-6 text-center space-y-3">
                <div className="w-14 h-14 mx-auto rounded-2xl bg-[#EAB308]/15 border border-[#EAB308]/30 flex items-center justify-center text-[#FACC15] dark:text-[#FACC15]">
                  <UploadCloud className="w-7 h-7" aria-hidden="true" />
                </div>
                <div className="space-y-1">
                  <p className="text-sm font-bold text-slate-900 dark:text-[#FAF7F2]">
                    Drag & drop suspicious image here, or click to browse
                  </p>
                  <p className="text-xs text-slate-500 dark:text-[#D6CFC7]">
                    Supports JPG, PNG, WEBP • Up to 10 MB • Raw image is never stored
                  </p>
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    fileInputRef.current?.click();
                  }}
                  className="mt-2 inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-200 dark:bg-white/[0.06] hover:bg-slate-300 dark:hover:bg-white/[0.12] border border-slate-300 dark:border-[#EAB308]/22 text-xs font-bold cursor-pointer"
                >
                  <ImagePlus className="w-4 h-4 text-[#FACC15]" aria-hidden="true" />
                  Choose Image File
                </button>
              </div>
            ) : (
              <div className="relative bg-[#0F0C0A] flex items-center justify-center min-h-[300px] max-h-[400px]">
                <img
                  src={previewUrl}
                  alt={selectedFile?.name || "Uploaded inspection preview"}
                  className={`max-h-[390px] w-auto object-contain transition-opacity ${
                    scanning ? "opacity-75" : "opacity-100"
                  }`}
                />

                {/* Sleek Laser Scan Sweep Animation during active scan */}
                {scanning && (
                  <div
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-0 bg-[#EAB308]/10 backdrop-blur-[1px]"
                  >
                    <div className="scan-beam absolute inset-x-0 h-1 bg-gradient-to-r from-transparent via-cyan-300 to-transparent shadow-[0_0_24px_#22D3EE]" />
                    <div className="absolute inset-x-0 bottom-3 flex justify-center">
                      <span className="px-3.5 py-1 rounded-full bg-[#0F0C0A]/90 border border-[#EAB308]/45 text-[11px] font-mono text-[#FACC15] animate-pulse">
                        Inspecting EXIF provenance & GAN / Diffusion artifacts...
                      </span>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {selectedFile && (
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 text-xs">
              <div className="min-w-0">
                <p className="font-bold text-slate-900 dark:text-[#FAF7F2] truncate">{selectedFile.name}</p>
                <p className="text-[11px] text-slate-500 dark:text-[#D6CFC7]">
                  {(selectedFile.size / 1024).toFixed(1)} KB • {selectedFile.type}
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={scanning}
                  className="px-3 py-1.5 rounded-lg bg-slate-200 dark:bg-white/[0.06] text-xs font-semibold cursor-pointer disabled:opacity-50"
                >
                  Replace
                </button>
                <button
                  type="button"
                  onClick={handleClear}
                  disabled={scanning}
                  aria-label="Clear selected image"
                  className="p-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-500 dark:text-rose-300 cursor-pointer disabled:opacity-50"
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-3.5 rounded-2xl bg-rose-500/15 border border-rose-400/35 text-rose-700 dark:text-rose-200 text-xs font-semibold flex items-center gap-2"
            >
              <FileWarning className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {/* Analysis Mode Selector */}
          <div className="grid grid-cols-2 gap-2 p-1.5 rounded-2xl bg-slate-100 dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
            <button
              type="button"
              onClick={() => setScanMode("advanced")}
              disabled={scanning}
              className={`py-2 px-3 rounded-xl text-xs font-extrabold transition cursor-pointer ${
                scanMode === "advanced"
                  ? "bg-[#EAB308]/20 text-[#CA8A04] dark:text-[#FACC15] border border-[#EAB308]/45"
                  : "text-slate-600 dark:text-[#D6CFC7] hover:text-slate-900 dark:hover:text-[#FAF7F2]"
              }`}
            >
              Advanced Deep Forensics
            </button>
            <button
              type="button"
              onClick={() => setScanMode("standard")}
              disabled={scanning}
              className={`py-2 px-3 rounded-xl text-xs font-bold transition cursor-pointer ${
                scanMode === "standard"
                  ? "bg-white dark:bg-white/10 text-slate-900 dark:text-[#FAF7F2] border border-slate-300 dark:border-white/20"
                  : "text-slate-600 dark:text-[#D6CFC7] hover:text-slate-900 dark:hover:text-[#FAF7F2]"
              }`}
            >
              Standard Scan
            </button>
          </div>

          <button
            type="button"
            onClick={handleScan}
            disabled={!selectedFile || scanning}
            className="w-full py-3.5 rounded-2xl bg-gradient-to-r from-[#EAB308] via-[#FACC15] to-[#F97316] hover:brightness-110 disabled:opacity-40 text-black font-extrabold text-sm tracking-wide cyber-glow-btn inline-flex items-center justify-center gap-2 transition cursor-pointer"
          >
            <Sparkles className="w-4 h-4" aria-hidden="true" />
            <span>{scanning ? "Scanning Image for AI Manipulation..." : "Scan Image for AI Manipulation"}</span>
          </button>
        </div>

        {/* RIGHT 6 COLS: Trust & Risk Dashboard */}
        <div className="lg:col-span-6 space-y-5">
          {!result ? (
            <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-8 text-center space-y-4">
              <div className="w-14 h-14 mx-auto rounded-2xl bg-white/[0.05] border border-white/10 flex items-center justify-center text-[#FACC15]">
                <Cpu className="w-7 h-7" aria-hidden="true" />
              </div>
              <div className="space-y-1.5 max-w-md mx-auto">
                <h2 className="text-lg font-extrabold text-slate-900 dark:text-[#FAF7F2]">
                  Trust & Risk Dashboard
                </h2>
                <p className="text-xs text-slate-500 dark:text-[#D6CFC7] leading-relaxed">
                  Upload any suspicious ID card, payment receipt, or profile photo on the left and click{" "}
                  <strong className="text-[#FACC15]">Scan Image for AI Manipulation</strong> to view its AI probability gauge, EXIF metadata check, and forensic artifact report.
                </p>
              </div>
            </div>
          ) : (
            <div className="rounded-3xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22 p-5 sm:p-6 shadow-xl space-y-5">
              {/* Verdict Badge + Probability Gauge */}
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-[#EAB308]/22">
                <div className="space-y-1.5">
                  <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-400">
                    Authenticity Verdict
                  </span>
                  <div>
                    <span
                      className={`inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full border text-sm font-extrabold ${badgeStyle}`}
                    >
                      {isAi ? (
                        <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                      ) : isSuspicious ? (
                        <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                      )}
                      {result.specialist_verdict === "REAL IMAGE"
                        ? "VERIFIED REAL IMAGE (Likely Real)"
                        : result.specialist_verdict === "LIKELY AI-EDITED"
                          ? "LIKELY EDITED / ENHANCED (Suspicious)"
                          : result.specialist_verdict
                            ? `${result.specialist_verdict} (${result.verdict})`
                            : result.verdict}
                    </span>
                  </div>
                </div>

                <div className="text-right">
                  <div className="text-[10px] font-mono uppercase tracking-widest text-zinc-400">
                    AI Probability Score
                  </div>
                  <div className="text-3xl sm:text-4xl font-black text-slate-900 dark:text-[#FAF7F2] font-mono">
                    {result.ai_probability}%
                  </div>
                  {typeof result.confidence_score === "number" && (
                    <div className="text-[11px] font-mono text-zinc-400">
                      Verdict Confidence: {result.confidence_score}%
                    </div>
                  )}
                </div>
              </div>

              {result.forensic_summary && (
                <div className="rounded-xl bg-slate-100 dark:bg-white/[0.04] border border-slate-200 dark:border-[#EAB308]/22 px-3.5 py-2.5 space-y-1">
                  <span className="block text-[10px] font-extrabold uppercase tracking-wider text-[#CA8A04] dark:text-[#FACC15]">
                    Why This Verdict (Plain-Language Forensic Reason)
                  </span>
                  <p className="text-xs text-slate-700 dark:text-zinc-300 leading-relaxed">
                    {result.forensic_summary}
                  </p>
                </div>
              )}

              {/* Visual Progress Bar Gauge */}
              <div className="space-y-2">
                <div className="flex justify-between text-[11px] font-semibold text-zinc-400">
                  <span>0% Likely Real</span>
                  <span>{result.confidence_label}</span>
                  <span>100% AI-Generated</span>
                </div>
                <div className="h-3.5 rounded-full bg-slate-200 dark:bg-[#241D18] border border-white/10 overflow-hidden p-0.5">
                  <div
                    className={`h-full rounded-full bg-gradient-to-r transition-all duration-700 ${barGradient}`}
                    style={{ width: `${Math.max(4, result.ai_probability)}%` }}
                  />
                </div>
                <p className="text-[11px] font-mono text-zinc-500">
                  Engine: {result.detector_mode} • Mode: {(result.scan_mode || scanMode).toUpperCase()}
                </p>
                {!result.detector_mode.includes("live") &&
                  !result.detector_mode.includes("gemini") &&
                  !result.detector_mode.includes("onnx") &&
                  !result.detector_mode.includes("siglip") && (
                  <p className="text-[11px] text-amber-500 dark:text-amber-300/90 bg-amber-500/10 border border-amber-400/25 rounded-lg px-2.5 py-1.5">
                    Neural Vision Model offline — using local pixel &amp; EXIF forensics. Start <code className="font-mono">neural_detector</code> or add <code className="font-mono">GEMINI_API_KEY</code> / <code className="font-mono">HUGGINGFACE_API_KEY</code>.
                  </p>
                )}
              </div>

              {/* 4-Signal Forensic Metrics Grid (Advanced Mode Telemetry) */}
              {result.forensic_metrics && (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                    {[
                      { label: "Noise Residual Score", val: result.forensic_metrics.sensor_noise_score },
                      { label: "ELA Consistency", val: result.forensic_metrics.ela_anomaly_score },
                      { label: "FFT Spectral Score", val: result.forensic_metrics.spectral_grid_score },
                      { label: "Metadata Check", val: result.forensic_metrics.provenance_score },
                    ].map((m) => (
                      <div
                        key={m.label}
                        className="rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-2.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between text-[11px] font-bold gap-1">
                          <span className="text-slate-600 dark:text-[#D6CFC7] truncate">{m.label}</span>
                          <span
                            className={`font-mono shrink-0 ${
                              m.val >= 65
                                ? "text-rose-400"
                                : m.val >= 35
                                  ? "text-amber-400"
                                  : "text-emerald-400"
                            }`}
                          >
                            {m.val}%
                          </span>
                        </div>
                        <div className="h-1.5 rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              m.val >= 65
                                ? "bg-rose-500"
                                : m.val >= 35
                                  ? "bg-amber-400"
                                  : "bg-emerald-400"
                            }`}
                            style={{ width: `${Math.max(5, m.val)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                  {(typeof result.forensic_metrics.texture_entropy === "number" ||
                    typeof result.forensic_metrics.dct_block_consistency === "number") && (
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
                      <div className="rounded-lg bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/18 px-2.5 py-1.5">
                        <span className="block text-[10px] text-zinc-500">Texture Entropy</span>
                        <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                          {result.forensic_metrics.texture_entropy?.toFixed(2) ?? "—"} bits
                        </span>
                      </div>
                      <div className="rounded-lg bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/18 px-2.5 py-1.5">
                        <span className="block text-[10px] text-zinc-500">8x8 DCT Grid</span>
                        <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                          {result.forensic_metrics.dct_block_consistency?.toFixed(2) ?? "—"}x
                        </span>
                      </div>
                      <div className="rounded-lg bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/18 px-2.5 py-1.5">
                        <span className="block text-[10px] text-zinc-500">FFT HF Energy</span>
                        <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                          {result.forensic_metrics.fft_spectral_energy?.toFixed(2) ?? "—"}%
                        </span>
                      </div>
                      <div className="rounded-lg bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/18 px-2.5 py-1.5">
                        <span className="block text-[10px] text-zinc-500">Residual Mean</span>
                        <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                          {result.forensic_metrics.noise_residual_mean?.toFixed(2) ?? "—"}
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Face & Skin Tone Forensic Readout */}
              {result.face_analysis && result.face_analysis.faces_detected > 0 && (
                <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-extrabold uppercase tracking-wider text-[#FACC15] dark:text-[#FACC15]">
                      Face &amp; Skin Tone Forensics ({result.face_analysis.faces_detected} face
                      {result.face_analysis.faces_detected > 1 ? "s" : ""}
                      {result.face_analysis.landmarks_mapped ? ` • ${result.face_analysis.landmarks_mapped} landmarks` : ""})
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {result.face_analysis.blur_status && result.face_analysis.blur_status !== "Not evaluated" && (
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            result.face_analysis.camera_blur_detected
                              ? "bg-[#EAB308]/15 text-[#FACC15] border border-[#EAB308]/30"
                              : result.face_analysis.blur_status === "Selective Skin Smoothing"
                              ? "bg-amber-500/15 text-amber-400 border border-amber-400/35"
                              : "bg-slate-500/15 text-slate-300 border border-white/15"
                          }`}
                        >
                          {result.face_analysis.blur_status}
                        </span>
                      )}
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          result.face_analysis.partial_edit_detected
                            ? "bg-amber-500/15 text-amber-400 border border-amber-400/35"
                            : "bg-[#EAB308]/15 text-emerald-400 border border-[#EAB308]/35"
                        }`}
                      >
                        {result.face_analysis.partial_edit_detected ? "Localized Retouch / Edit Signal" : "Consistent Facial Skin"}
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-zinc-300">{result.face_analysis.assessment}</p>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
                    <div className="p-2 rounded-lg bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                      <span className="block text-[10px] text-zinc-500">Skin Texture</span>
                      <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                        {result.face_analysis.skin_texture_score ?? "—"}% risk
                      </span>
                    </div>
                    <div className="p-2 rounded-lg bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                      <span className="block text-[10px] text-zinc-500">Skin/BG Ratio</span>
                      <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                        {result.face_analysis.skin_to_bg_noise_ratio ?? "—"}x
                      </span>
                    </div>
                    <div className="p-2 rounded-lg bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                      <span className="block text-[10px] text-zinc-500">Landmark Focus</span>
                      <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                        {typeof result.face_analysis.landmark_sharpness === "number"
                          ? result.face_analysis.landmark_sharpness.toFixed(1)
                          : "—"}
                      </span>
                    </div>
                    <div className="p-2 rounded-lg bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                      <span className="block text-[10px] text-zinc-500">Face AI Crop</span>
                      <span className="font-bold text-slate-900 dark:text-[#FAF7F2]">
                        {typeof result.face_analysis.face_ai_probability === "number"
                          ? `${Math.round(result.face_analysis.face_ai_probability)}%`
                          : "—"}
                      </span>
                    </div>
                  </div>
                </div>
              )}

              {/* Optical Blur Status Banner for non-face blurry scenes */}
              {result.face_analysis &&
                result.face_analysis.faces_detected === 0 &&
                result.face_analysis.blur_status &&
                result.face_analysis.blur_status !== "Not evaluated" && (
                  <div className="rounded-xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 px-3.5 py-2 flex items-center justify-between gap-2 text-xs">
                    <span className="font-bold uppercase tracking-wider text-[#FACC15] dark:text-[#FACC15] text-[11px]">
                      Optical Blur Kernel (C++ DSP)
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                        result.face_analysis.blur_status.includes("Synthetic")
                          ? "bg-rose-500/15 text-rose-400 border border-rose-400/35"
                          : "bg-[#EAB308]/15 text-[#FACC15] border border-[#EAB308]/30"
                      }`}
                    >
                      {result.face_analysis.blur_status}
                    </span>
                  </div>
                )}

              {/* Forensic Breakdown Bullet Points */}
              <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-4 space-y-2.5">
                <h3 className="text-xs font-extrabold uppercase tracking-wider text-[#FACC15] dark:text-[#FACC15]">
                  Forensic Breakdown
                </h3>
                <ul className="space-y-2 text-xs text-slate-700 dark:text-zinc-200">
                  {result.forensic_breakdown.map((item, idx) => (
                    <li key={idx} className="flex items-start gap-2.5">
                      <CheckCircle2
                        className={`w-4 h-4 shrink-0 mt-0.5 ${
                          isAi ? "text-rose-400" : isSuspicious ? "text-amber-400" : "text-emerald-400"
                        }`}
                        aria-hidden="true"
                      />
                      <span className="leading-relaxed">{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* EXIF Metadata Extraction Readout */}
              <div className="rounded-2xl bg-slate-50 dark:bg-[#241D18] border border-slate-200 dark:border-[#EAB308]/22 p-4 space-y-2.5">
                <h3 className="text-xs font-extrabold uppercase tracking-wider text-zinc-400 flex items-center gap-2">
                  <Camera className="w-3.5 h-3.5 text-[#FACC15]" aria-hidden="true" />
                  EXIF & Container Metadata
                </h3>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
                  <div className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                    <div className="text-[10px] text-zinc-500">Format & Size</div>
                    <div className="font-mono font-bold text-slate-900 dark:text-[#FAF7F2]">
                      {result.metadata.image_format} • {result.metadata.width}×{result.metadata.height}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                    <div className="text-[10px] text-zinc-500">Camera EXIF</div>
                    <div className="font-bold text-slate-900 dark:text-[#FAF7F2] truncate">
                      {result.metadata.camera_make || result.metadata.camera_model
                        ? `${result.metadata.camera_make || ""} ${result.metadata.camera_model || ""}`.trim()
                        : result.metadata.has_exif
                          ? "Present (No Model)"
                          : "Missing / Stripped"}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-white dark:bg-[#1A1512] border border-slate-200 dark:border-[#EAB308]/22">
                    <div className="text-[10px] text-zinc-500">Software Tag</div>
                    <div className="font-bold text-slate-900 dark:text-[#FAF7F2] truncate">
                      {result.metadata.software_tag || (result.metadata.ai_metadata_hits[0] ?? "None found")}
                    </div>
                  </div>
                </div>
              </div>

              {/* Action Guidance */}
              {result.recommendations.length > 0 && (
                <div className="rounded-2xl bg-[#EAB308]/12 border border-[#EAB308]/25 p-4 space-y-1.5">
                  <h3 className="text-xs font-extrabold uppercase tracking-wider text-[#CA8A04] dark:text-[#FACC15]">
                    Recommended Safety Steps
                  </h3>
                  <ul className="space-y-1 text-xs text-slate-700 dark:text-zinc-200">
                    {result.recommendations.map((rec, i) => (
                      <li key={i}>• {rec}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
        </div>
        </>
      )}
    </section>
  );
}
