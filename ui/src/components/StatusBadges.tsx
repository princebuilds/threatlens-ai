import type { Incident } from "../types";

export function ModeBadge({ incident }: { incident: Incident }) {
  const mode = incident.report?.mode;
  const hasFindings = (incident.report?.findings?.length ?? 0) > 0;
  const hasRules = incident.rule_hits.length > 0;

  if (!hasFindings || !hasRules) {
    return <span className="tl-badge tl-badge-amber">Insufficient evidence</span>;
  }
  if (mode === "llm_validated") {
    return <span className="tl-badge tl-badge-green">LLM-validated</span>;
  }
  return <span className="tl-badge tl-badge-teal">Deterministic fallback</span>;
}

export function InjectionBadge({ incident }: { incident: Incident }) {
  if (!incident.flags || incident.flags.length === 0) return null;
  return (
    <span className="tl-badge tl-badge-red">
      Injection flagged ({incident.flags.length})
    </span>
  );
}

export function RiskBadge({ label, score }: { label: string; score: number }) {
  const cls =
    label === "High"
      ? "tl-badge-red"
      : label === "Medium"
        ? "tl-badge-amber"
        : "tl-badge-teal";
  return (
    <span className={`tl-badge ${cls}`}>
      Risk {score}/100 · {label}
    </span>
  );
}

export function ReviewBadge({ review }: { review: string }) {
  const cls =
    review === "escalate"
      ? "tl-badge-red"
      : review === "monitor" || review === "pending"
        ? "tl-badge-amber"
        : "tl-badge-teal";
  return <span className={`tl-badge ${cls}`}>Decision: {review}</span>;
}
