export type ThemePreference = "system" | "dark" | "light";

export type ViewName = "overview" | "incidents" | "detail" | "settings";

export interface OverviewData {
  events_count: number;
  sessions_count: number;
  incidents_count: number;
  rejections_count: number;
  sensor_ids: string[];
  schema_version: number;
  llm_configured: boolean;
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
  summary: string;
  findings: ReportFinding[];
  uncertainties: string[];
  investigation_steps: string[];
  validator_rejection?: string;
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
