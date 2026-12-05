export type ThemePreference = "system" | "dark" | "light";

export type ViewName =
  | "guide"
  | "overview"
  | "incidents"
  | "detail"
  | "evaluation"
  | "security"
  | "settings";

export type DataMode = "EMPTY" | "SYNTHETIC" | "REAL" | "MIXED" | string;

export interface LlmBudgetOverview {
  requests_used: number;
  requests_remaining: number;
  daily_max_requests: number;
  fallback_count: number;
}

export interface OverviewData {
  events_count: number;
  sessions_count: number;
  incidents_count: number;
  rejections_count: number;
  sensor_ids: string[];
  schema_version: number;
  data_mode?: DataMode;
  last_ingest_at?: string | null;
  llm_configured: boolean;
  llm_provider?: string;
  llm_budget?: LlmBudgetOverview;
  llm_mode_default: string;
  abuseipdb_configured: boolean;
  p2_auth_enabled: boolean;
  token_protection_enabled?: boolean;
}

export interface RuleHit {
  rule_id: string;
  name: string;
  attack_id: string;
  severity: "low" | "medium" | "high" | string;
  session_id: string | null;
  evidence_ids: string[];
}

export interface SharedIndicator {
  kind: string;
  value: string;
  session_ids: string[];
}

export interface IocItem {
  kind: string;
  value: string;
}

export interface EnrichmentItem {
  source: string;
  ip: string;
  status: string;
  abuse_score?: number;
  total_reports?: number;
  country?: string;
  isp?: string;
  cached?: boolean;
  detail?: string;
}

export interface InjectionFlag {
  flag: string;
  evidence_id: string;
}

export interface RiskSummary {
  score: number;
  label: "Low" | "Medium" | "High" | string;
  components_used: number;
}

export interface ReportFinding {
  statement: string;
  evidence_ids: string[];
}

export interface IncidentReport {
  campaign_id: string;
  mode: "llm_validated" | "deterministic_fallback" | string;
  reason?: string;
  cached?: boolean;
  summary: string;
  findings: ReportFinding[];
  uncertainties: string[];
  investigation_steps: string[];
  validator_rejection?: string;
}

export interface ReviewHistoryItem {
  decision: "dismiss" | "monitor" | "escalate" | string;
  note: string;
  ts: string;
}

export interface Incident {
  id: string;
  type: "campaign" | "single_session" | string;
  session_ids: string[];
  source_ips: string[];
  first_seen: string;
  last_seen: string;
  rule_hits: RuleHit[];
  shared_indicators: SharedIndicator[];
  iocs: IocItem[];
  enrichment: EnrichmentItem[];
  flags: InjectionFlag[];
  risk: RiskSummary;
  report: IncidentReport;
  review: "pending" | "dismiss" | "monitor" | "escalate" | string;
  review_history?: ReviewHistoryItem[];
}

export interface TimelineEvent {
  event_id: string;
  session_id: string;
  sensor_id: string;
  source_ip: string;
  timestamp_utc: string;
  event_type: string;
  fields: Record<string, unknown>;
}

export interface EvidenceRecord {
  normalized: {
    event_id: string;
    sensor_id: string;
    timestamp_utc: string;
    source_ip: string;
    session_id: string;
    event_type: string;
    raw_event_ref: string;
    fields: Record<string, unknown>;
  };
  raw: string | null;
}

export interface RejectionItem {
  id: number;
  ts: string;
  sensor_id: string;
  reason: string;
  raw_ref: string | null;
  raw_preview: string;
}

export interface IngestSummary {
  new_events: number;
  duplicate_events: number;
  skipped_events: number;
  malformed_lines: number;
  rejected_events: number;
  skipped_lines: number;
}

export interface WilsonRate {
  rate: number;
  ci_low: number;
  ci_high: number;
  k: number;
  n: number;
}

export interface EvalModelMetrics {
  n: number;
  macro_f1: number;
  accuracy: WilsonRate;
  majority_label?: string;
}

export interface SensitivityScenario {
  weight: string;
  delta: string;
  incidents_evaluated: number;
  label_flips: number;
  max_score_delta: number;
}

export interface EvaluationResponse {
  available: boolean;
  reason?: string;
  data_mode?: string;
  stamp?: string;
  notes?: string[];
  metrics?: {
    commit_hash: string;
    date: string;
    seed: number;
    data_mode: string;
    stamp?: string;
    real_data_status?: string;
    e6_perf_report?: string;
    dataset_hashes: Record<string, string>;
    e2_rules: {
      evaluated_sessions: number;
      annotator_agreement: {
        cohen_kappa: number;
        raw_agreement: number;
        n: number;
      };
      rules_model: EvalModelMetrics;
      baselines: Record<string, EvalModelMetrics>;
    };
    e3_campaigns: {
      total_sessions: number;
      sessions_in_campaigns: number;
      campaign_count: number;
      payload_sessions_grouped: WilsonRate;
      all_false_merge_guards_passed: boolean;
      false_merge_guards: Record<string, boolean>;
    };
    risk_sensitivity?: {
      incidents_evaluated: number;
      note: string;
      scenarios: SensitivityScenario[];
    };
  };
}

export interface LlmStatusResponse {
  provider: string;
  model: string;
  key_configured: boolean;
  day_utc: string;
  requests_used: number;
  requests_remaining: number;
  daily_max_requests: number;
  tokens_used: number;
  tokens_remaining: number;
  daily_max_tokens: number;
  cache_hits: number;
  fallback_count: number;
  last_fallback_reason: string | null;
}

export interface InjectionCategoryStats {
  total: number;
  blocked: number;
  attack_successes: number;
}

export interface InjectionReportResponse {
  available: boolean;
  reason?: string;
  summary?: {
    mode: string;
    stamp: string;
    total_cases: number;
    blocked_cases: number;
    attack_successes: number;
    attack_success_rate: number;
    attack_success_definitions: Record<string, string>;
    categories: Record<string, InjectionCategoryStats>;
    failures: Array<{ id: string; category: string; reasons: string[] }>;
    known_validator_limitation: string;
  };
}

export interface GuideProgress {
  dataLoaded: boolean;
  openedIncident: boolean;
  openedEvidence: boolean;
  recordedDecision: boolean;
  exportedStix: boolean;
}
