export type Verdict = "scam" | "suspicious" | "safe";
export type DeviceRisk = "low" | "medium" | "high";

export interface LinkFinding {
  original_url: string;
  resolved_url: string;
  domain: string;
  is_shortened: boolean;
  is_suspicious_tld: boolean;
  is_homograph_or_typosquat: boolean;
  impersonated_brand: string | null;
  safe_browsing_flagged: boolean;
  risk_score: number;
  reasons: string[];
}

export interface AgentTraceStep {
  step_index: number;
  phase: "Analyze Intent" | "Formulate Plan" | "Execute Tool" | "Synthesize Risk" | "Autonomous Action";
  stage_label?: "Plan" | "Parallel Tools" | "Verdict" | "Autonomous Action";
  parallel_group?: string | null;
  thought: string;
  tool_name: string | null;
  observation: string;
  action_taken: string | null;
  confidence: number;
  latency_ms: number;
}

export interface SignalCalibrationBreakdown {
  heuristic_score: number;
  semantic_intent_score: number;
  domain_risk_score: number;
  neural_onnx_score: number;
  allowlist_adjustment: number;
  calibrated_risk_score: number;
  context_gate: string;
  confidence: number;
}

export interface ZeroClickSandboxReport {
  url: string;
  domain: string;
  sandbox_verdict: string;
  redirect_hops: string[];
  hidden_forms_detected: string[];
  ssl_posture: string;
  typosquat_distance: number | null;
  sandbox_risk_score: number;
  isolation_note: string;
}

export interface AcousticDeepfakeReport {
  synthetic_voice_probability: number;
  deepfake_risk_level: "low" | "medium" | "high";
  cadence_uniformity: number;
  acoustic_markers: string[];
  engine: string;
  latency_ms: number;
}

export interface ThreatDNACard {
  threat_dna_id: string;
  campaign_cluster: string;
  threat_family: string;
  linked_nodes: { node_type: string; value: string; relation: string }[];
  correlated_campaign_count: number;
  takedown_authority: string;
}

export interface ExtractedEntities {
  urls: string[];
  domains: string[];
  phone_numbers: string[];
  ibans: string[];
  upi_ids: string[];
  crypto_wallets: string[];
  amounts: string[];
  brands: string[];
}

export interface DomainInspection {
  domain: string;
  original_url: string;
  resolved_url: string;
  ssl_status: string;
  domain_age_profile: string;
  typosquat_distance: number | null;
  impersonated_brand: string | null;
  risk_score: number;
  safe_browsing_flagged: boolean;
}

export interface SocialEngineeringProfile {
  overall_manipulation_index: number;
  dominant_tactic: string;
  active_triggers: string[];
  scores: Record<string, number>;
}

export interface AutonomousActionsPackage {
  cybercrime_takedown_report: {
    case_ref: string;
    authority: string;
    status: string;
    summary_en: string;
    summary_ar: string;
  } | null;
  bank_freeze_advisory: {
    bank_name: string;
    urgency: string;
    action_title: string;
    template_en: string;
    template_ar: string;
  } | null;
  registrar_takedown?: {
    target_domain: string;
    recipient: string;
    case_ref: string;
    notice_en: string;
    notice_ar: string;
  } | null;
  guardian_alert: {
    ready: boolean;
    severity: string;
    message_en: string;
    message_ar: string;
    whatsapp_text: string;
    whatsapp_url: string;
  } | null;
}

export interface UnifiedScanResult {
  scan_id: number | null;
  verdict: Verdict;
  risk_score: number;
  scam_type: string;
  impersonated_brand: string;
  language: string;
  language_detected: string;
  summary: string;
  evidence: string[];
  recommendations: string[];
  agents_fired: string[];
  link_findings: LinkFinding[];
  device_warnings: string[];
  whatsapp_share_url: string;
  llm_mode_used: string;
  extracted_text: string | null;
  execution_trace?: AgentTraceStep[];
  extracted_entities?: ExtractedEntities | null;
  domain_inspections?: DomainInspection[];
  social_profile?: SocialEngineeringProfile | null;
  autonomous_actions?: AutonomousActionsPackage | null;
  bilingual_summary?: { en?: string; ar?: string } | null;
  resolution_latency_ms?: number;
  cache_hit?: boolean;
  two_stage_context_gate?: string;
  signal_breakdown?: SignalCalibrationBreakdown | null;
  sandbox_detonations?: ZeroClickSandboxReport[];
  acoustic_report?: AcousticDeepfakeReport | null;
  threat_dna?: ThreatDNACard | null;
  prompt_injection_detected?: boolean;
  prompt_injection_patterns?: string[];
  speech_act?: string;
  entity_cross_check?: {
    claimed_brand?: string;
    status?: string;
    impersonation_mismatch?: boolean;
    observed_domains?: string[];
    detail?: string;
  } | null;
  why_decided?: { en?: string; ar?: string } | null;
}

export interface DeviceAssessResponse {
  scan_id: number | null;
  risk_level: DeviceRisk;
  risk_score: number;
  summary: string;
  detected_patterns: string[];
  recovery_steps: string[];
  browser_limitation_note: string;
  agents_fired: string[];
  whatsapp_share_url: string;
}

export type DeviceGuardScanRiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface DeviceGuardScanResponse {
  scan_id: number | null;
  app_name: string;
  risk_score: number;
  risk_level: DeviceGuardScanRiskLevel;
  recommendation: string;
  detected_risks: string[];
  detected_permissions: string[];
  apk_inspected: boolean;
  manifest_found: boolean;
  source_mode: string;
  agents_fired: string[];
}

export interface UserProfile {
  id: number;
  identifier: string;
  identifier_type: string;
  display_name: string;
  preferred_language: string;
  consent_accepted: boolean;
  store_raw_opt_in: boolean;
  is_demo: boolean;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export interface FamilyMember {
  id: number;
  member_name: string;
  contact_value: string;
  relationship_label: string;
  status: string;
  created_at: string;
}

export interface FamilyAlert {
  id: number;
  scam_type: string;
  verdict: string;
  risk_score: number;
  summary_text: string;
  whatsapp_url: string;
  push_sent_count: number;
  created_at: string;
}

export interface WeeklyTrendsResponse {
  iso_week: string;
  total_reports: number;
  top_scam_types: { label: string; count: number }[];
  top_impersonated_brands: { label: string; count: number }[];
  weekly_series: { week: string; reports: number }[];
}

export interface HistoryItem {
  id: number;
  scan_kind: string;
  verdict: Verdict;
  risk_score: number;
  scam_type: string;
  impersonated_brand: string;
  language: string;
  raw_snippet: string | null;
  agents_fired: string[];
  evidence: string[];
  recommendations: string[];
  created_at: string;
}

export interface SurfaceTrackResponse {
  surface_kind: "website" | "folder";
  target: string;
  verdict: Verdict;
  risk_score: number;
  routed_to: string;
  data_leaked: boolean;
  findings: string[];
}

export interface CloneShieldStatus {
  phase1_status: string;
  phase2_clone_online: boolean;
  phase2_isolated: boolean;
  captured_events_total: number;
  recent_events: {
    id: number;
    attack_type: string;
    severity: string;
    target_path: string;
    surface_kind: string;
    payload_sha256: string;
    diverted_from_phase1: boolean;
    created_at: string;
  }[];
}

export type DeepfakeVerdict = "Likely Real" | "Suspicious / Edited" | "AI-Generated (High Risk)";

export interface DeepfakeMetadataSummary {
  image_format: string;
  width: number;
  height: number;
  has_exif: boolean;
  camera_make: string | null;
  camera_model: string | null;
  software_tag: string | null;
  ai_metadata_hits: string[];
  editor_hits: string[];
}

export interface DeepfakeForensicMetrics {
  sensor_noise_score: number;
  ela_anomaly_score: number;
  spectral_grid_score: number;
  provenance_score: number;
  neural_confidence: number | null;
  fft_spectral_energy?: number | null;
  dct_block_consistency?: number | null;
  texture_entropy?: number | null;
  noise_residual_mean?: number | null;
}

export interface DeepfakeFaceAnalysis {
  faces_detected: number;
  landmarks_mapped?: number;
  blur_status?: string;
  camera_blur_detected?: boolean;
  landmark_sharpness?: number | null;
  skin_texture_score: number | null;
  skin_to_bg_noise_ratio: number | null;
  face_vs_bg_ela_ratio: number | null;
  face_ai_probability: number | null;
  partial_edit_detected: boolean;
  assessment: string;
}

export interface DeepfakeScanResult {
  scan_id: number | null;
  verdict: DeepfakeVerdict;
  specialist_verdict?: "REAL IMAGE" | "AI-GENERATED" | "LIKELY AI-EDITED";
  ai_probability: number;
  confidence_score?: number;
  confidence_label: string;
  detector_mode: string;
  scan_mode?: string;
  forensic_summary?: string;
  forensic_breakdown: string[];
  forensic_metrics?: DeepfakeForensicMetrics | null;
  face_analysis?: DeepfakeFaceAnalysis | null;
  metadata: DeepfakeMetadataSummary;
  recommendations: string[];
}

export interface EnterpriseTier {
  tier: string;
  target: string;
  pricing_aed_month: number;
  included_calls: string;
  sla_ms: string;
  roi_multiple: string;
}

export interface ImpactMetricsResponse {
  threats_neutralized: number;
  total_scans_processed: number;
  loss_prevented_aed: number;
  loss_prevented_usd: number;
  avg_resolution_ms: number;
  false_positive_mitigation_rate: number;
  genuine_otps_protected: number;
  high_risk_block_rate: number;
  enterprise_tiers: EnterpriseTier[];
}

export interface B2BInspectResponse {
  decision: "ALLOW" | "CHALLENGE_STEP_UP" | "BLOCK_TRANSACTION";
  verdict: Verdict;
  risk_score: number;
  scam_type: string;
  impersonated_brand: string;
  latency_ms: number;
  loss_prevented_aed: number;
  loss_prevented_usd: number;
  prompt_injection_detected?: boolean;
  prompt_injection_patterns?: string[];
  webhook_event: Record<string, unknown>;
  execution_trace: AgentTraceStep[];
  autonomous_actions: AutonomousActionsPackage | null;
}

export interface HoneypotEngageResponse {
  session_ref: string;
  decoy_persona: string;
  decoy_reply_en: string;
  decoy_reply_ar: string;
  simulated_scammer_followup: string | null;
  is_simulated_followup: boolean;
  safety_guarantees: string[];
  extracted_intel: {
    domains?: string[];
    ibans?: string[];
    crypto_wallets?: string[];
    phone_numbers?: string[];
    amounts?: string[];
    estimated_scammer_time_wasted_mins?: number;
    mesh_propagated_count?: number;
    threat_dna_id?: string;
  };
  execution_trace: AgentTraceStep[];
}

export interface PreTransactionCheckResponse {
  gate_color: "GREEN" | "AMBER" | "RED";
  decision_label: string;
  risk_score: number;
  amount_aed: number;
  amount_usd: number;
  cool_off_seconds: number;
  manipulation_index: number;
  verified_merchant: string | null;
  reasons: string[];
  extracted_entities: ExtractedEntities;
  domain_inspections: DomainInspection[];
  execution_trace: AgentTraceStep[];
}

export interface MultimodalAnalyzeResponse {
  modality: string;
  verdict: Verdict;
  risk_score: number;
  visual_tamper_score: number;
  transcript_risk_score: number;
  impersonated_brand: string;
  scam_type: string;
  ela_spike_ratio: number;
  editor_markers: string[];
  extracted_ocr_text: string | null;
  forensic_findings: string[];
  extracted_entities: ExtractedEntities;
  social_profile: SocialEngineeringProfile;
  acoustic_report?: AcousticDeepfakeReport | null;
  threat_dna?: ThreatDNACard | null;
  execution_trace: AgentTraceStep[];
}

export interface SecurityPostureResponse {
  zero_trust_active: boolean;
  csp_enforced: boolean;
  x_frame_options: string;
  hsts_enforced: boolean;
  referrer_policy: string;
  cors_strict_allowlist: boolean;
  internal_service_token_active: boolean;
  magic_byte_upload_guard: boolean;
  exif_payload_stripping: boolean;
  jwt_ttl_minutes: number;
  metrics: {
    intrusion_diverts: number;
    rate_limits_triggered: number;
    malformed_jwt_blocks: number;
    prompt_injections_blocked: number;
    exif_payloads_stripped: number;
  };
}

export interface BrandRadarPermutation {
  domain: string;
  vector: string;
  risk_score: number;
  status: string;
}

export interface BrandRadarResponse {
  brand_name: string;
  official_domain: string;
  phone_handle: string;
  exposure_score: number;
  exposure_tier: "LOW" | "ELEVATED" | "HIGH" | "CRITICAL";
  permutations: BrandRadarPermutation[];
  takedown_notice: string;
}

export interface SealDossierResponse {
  packet_id: string;
  sealed_utc: string;
  sha256_hash: string;
  hash_algorithm: string;
  dossier_text: string;
  canonical_fields_count: number;
}

export interface ResilienceCategoryScore {
  category: string;
  label: string;
  score: number;
  exposure_events: number;
  tip: string;
}

export interface ResilienceProfileResponse {
  overall_score: number;
  resilience_tier: string;
  total_scans_analyzed: number;
  threats_intercepted: number;
  safe_verified_count: number;
  categories: ResilienceCategoryScore[];
  top_tips: string[];
}

export interface QuarantinedIndicator {
  id: string;
  indicator: string;
  scam_type: string;
  risk_score: number;
  quarantined_at: string;
}

export interface VideoDeepfakeAnalyzeResponse {
  verdict: Verdict;
  deepfake_probability: number;
  digital_arrest_detected: boolean;
  blink_cadence_bpm: number;
  lip_sync_drift_ms: number;
  rppg_pulse_coherence: number;
  frames_sampled: number;
  indicators: string[];
  execution_trace: AgentTraceStep[];
}

export interface FamilySafeWordChallengeResponse {
  safe_word: string;
  six_digit_pin: string;
  expires_in_seconds: number;
  expires_at_epoch?: number;
  hmac_signature?: string;
  challenge_prompt: string;
  zero_knowledge_token: string;
}

export interface FamilySafeWordVerifyResponse {
  verified: boolean;
  status_label: "VERIFIED_FAMILY_MEMBER" | "VOICE_CLONE_IMPOSTOR_ALERT";
  message: string;
  auto_alert_dispatched?: boolean;
  alert_id?: number | null;
  execution_trace: AgentTraceStep[];
}

export interface EmergencyRecoveryResponse {
  recall_ref: string;
  threat_dna_id: string;
  golden_window_seconds: number;
  jurisdiction_packet?: {
    jurisdiction?: string;
    authority_portal?: string;
    recall_protocol?: string;
    ar_summary?: string;
  };
  bank_recall_dossier: string;
  hop_trail: { stage: string; node: string; status: string }[];
  lockdown_checklist: { step: number; title: string; detail: string; sla: string }[];
  execution_trace: AgentTraceStep[];
}

export interface CorporateVerifyResponse {
  company_name: string;
  domain_checked: string;
  corporate_trust_score: number;
  verdict_label: "VERIFIED_CORPORATE" | "UNVERIFIED_CAUTION" | "FRAUDULENT_IMPERSONATION";
  dns_auth: { spf: string; dkim: string; dmarc: string };
  domain_age_profile: string;
  bilingual_summary?: { en?: string; ar?: string } | null;
  findings: string[];
  threat_dna?: ThreatDNACard | null;
  execution_trace: AgentTraceStep[];
}

export interface SecurityPostureResponse {
  zero_trust_active: boolean;
  csp_enforced: boolean;
  x_frame_options: string;
  hsts_enforced: boolean;
  referrer_policy: string;
  cors_strict_allowlist: boolean;
  internal_service_token_active: boolean;
  magic_byte_upload_guard: boolean;
  exif_payload_stripping: boolean;
  jwt_ttl_minutes: number;
  metrics: {
    intrusion_diverts: number;
    rate_limits_triggered: number;
    malformed_jwt_blocks: number;
    prompt_injections_blocked: number;
    exif_payloads_stripped: number;
  };
}

export interface BrandRadarPermutation {
  domain: string;
  vector: string;
  risk_score: number;
  status: string;
}

export interface BrandRadarResponse {
  brand_name: string;
  official_domain: string;
  phone_handle: string;
  exposure_score: number;
  exposure_tier: "LOW" | "ELEVATED" | "HIGH" | "CRITICAL";
  permutations: BrandRadarPermutation[];
  takedown_notice: string;
}

export interface SealDossierResponse {
  packet_id: string;
  sealed_utc: string;
  sha256_hash: string;
  hash_algorithm: string;
  dossier_text: string;
  canonical_fields_count: number;
}

export interface ResilienceCategoryScore {
  category: string;
  label: string;
  score: number;
  exposure_events: number;
  tip: string;
}

export interface ResilienceProfileResponse {
  overall_score: number;
  resilience_tier: string;
  total_scans_analyzed: number;
  threats_intercepted: number;
  safe_verified_count: number;
  categories: ResilienceCategoryScore[];
  top_tips: string[];
}
