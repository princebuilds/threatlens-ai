import type { Incident } from "../types";

function TooltipBadge({
  className,
  label,
  technicalTerm,
  explanation,
}: {
  className: string;
  label: string;
  technicalTerm: string;
  explanation: string;
}) {
  const fullTooltip = `${technicalTerm}: ${explanation}`;
  return (
    <span className="tl-tooltip-host">
      <span
        className={`tl-badge ${className}`}
        aria-label={`${label} (${technicalTerm}). ${explanation}`}
      >
        {label}
      </span>
      <span role="tooltip" className="tl-tooltip-bubble">
        {fullTooltip}
      </span>
    </span>
  );
}

export function ModeBadge({ incident }: { incident: Incident }) {
  const mode = incident.report?.mode;
  const hasFindings = (incident.report?.findings?.length ?? 0) > 0;
  const hasRules = incident.rule_hits.length > 0;

  if (!hasFindings || !hasRules) {
    return (
      <TooltipBadge
        className="tl-badge-amber"
        label="Not enough evidence"
        technicalTerm="Insufficient evidence"
        explanation="Fewer verified findings or rule hits exist than needed to build a full summary."
      />
    );
  }
  if (mode === "llm_validated") {
    return (
      <TooltipBadge
        className="tl-badge-green"
        label="Validated AI summary"
        technicalTerm="LLM-validated"
        explanation="Narrative text passed JSON schema and evidence-citation allowlist checks."
      />
    );
  }
  return (
    <TooltipBadge
      className="tl-badge-teal"
      label="Rule-based summary, no AI"
      technicalTerm="Deterministic fallback"
      explanation="Written deterministically from rule hits without calling an external LLM."
    />
  );
}

export function InjectionBadge({ incident }: { incident: Incident }) {
  if (!incident.flags || incident.flags.length === 0) return null;
  return (
    <TooltipBadge
      className="tl-badge-red"
      label={`Hostile text found in logs (${incident.flags.length})`}
      technicalTerm="Injection flagged"
      explanation="Untrusted input matched prompt-injection or control-character patterns; risk and rules stayed deterministic."
    />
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
