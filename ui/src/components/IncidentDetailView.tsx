import { useEffect, useRef, useState } from "react";
import type { Incident, ThemePreference, TimelineEvent } from "../types";
import { CampaignGraph } from "./CampaignGraph";
import { HelpPopover } from "./HelpPopover";
import { PageHeader } from "./PageHeader";
import { InjectionBadge, ModeBadge, ReviewBadge, RiskBadge } from "./StatusBadges";
import { TacticalButton } from "./TacticalButton";

function hasDisallowedControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 127 || (code < 32 && code !== 9 && code !== 10 && code !== 13)) return true;
  }
  return false;
}

interface IncidentDetailViewProps {
  incident: Incident;
  timeline: TimelineEvent[];
  theme: ThemePreference;
  focusTarget?: "investigate" | "evidence" | "decision" | null;
  onBack: () => void;
  onInspectEvent: (eventId: string) => void;
  onSubmitDecision: (decision: "dismiss" | "monitor" | "escalate", note: string) => Promise<void>;
  onDownloadStix: () => Promise<void>;
  busy: boolean;
}

export function IncidentDetailView({
  incident,
  timeline,
  theme,
  focusTarget,
  onBack,
  onInspectEvent,
  onSubmitDecision,
  onDownloadStix,
  busy,
}: IncidentDetailViewProps) {
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState(false);

  const evidenceHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const decisionHeadingRef = useRef<HTMLHeadingElement | null>(null);

  useEffect(() => {
    if (focusTarget === "evidence") {
      evidenceHeadingRef.current?.scrollIntoView({ block: "nearest" });
    } else if (focusTarget === "decision") {
      decisionHeadingRef.current?.scrollIntoView({ block: "nearest" });
    }
  }, [focusTarget, incident.id]);

  const enrichmentByIp = new Map(incident.enrichment.map((e) => [e.ip, e]));

  const handleCopyId = async () => {
    try {
      await navigator.clipboard.writeText(incident.id);
      setCopiedId(true);
      window.setTimeout(() => setCopiedId(false), 2000);
    } catch {
      setCopiedId(false);
    }
  };

  const handleDownloadJson = () => {
    const payload = JSON.stringify({ ...incident, timeline }, null, 2);
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${incident.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const submitDecision = async (decision: "dismiss" | "monitor" | "escalate") => {
    if (note.length > 500) {
      setNoteError("Review note cannot exceed 500 characters.");
      return;
    }
    if (hasDisallowedControlChars(note)) {
      setNoteError("Review note cannot contain control characters.");
      return;
    }
    setNoteError(null);
    await onSubmitDecision(decision, note);
    setNote("");
  };

  const firstEvidenceId =
    incident.report.findings.flatMap((f) => f.evidence_ids)[0] ?? timeline[0]?.event_id ?? null;

  return (
    <div className="tl-stack tl-view-enter">
      <div className="tl-row">
        <TacticalButton onClick={onBack}>← Back to Incident queue</TacticalButton>
        <span className="tl-mono-label">
          {incident.first_seen} → {incident.last_seen}
        </span>
      </div>

      <PageHeader
        eyebrow="Incident Investigation"
        title={incident.id}
        purpose="One incident: what happened, why it matters, and the evidence."
        nextLabel={
          firstEvidenceId
            ? `Open evidence ID (${firstEvidenceId}), then decide`
            : "Inspect timeline evidence, then decide"
        }
        onNext={() => {
          if (firstEvidenceId) {
            onInspectEvent(firstEvidenceId);
          } else {
            decisionHeadingRef.current?.scrollIntoView({ block: "nearest" });
          }
        }}
        action={
          <>
            <TacticalButton onClick={() => void handleCopyId()}>
              {copiedId ? "Copied incident ID" : "Copy incident ID"}
            </TacticalButton>
            <TacticalButton onClick={handleDownloadJson}>Download incident JSON</TacticalButton>
            <TacticalButton variant="teal" disabled={busy} onClick={() => void onDownloadStix()}>
              Download STIX 2.1
            </TacticalButton>
          </>
        }
      />

      <div className="tl-panel tl-row" aria-label="Risk and status summary">
        <div className="tl-row">
          <strong className="tl-mono-label">Risk</strong>
          <HelpPopover
            topic="Risk"
            text="0-100 deterministic score calculated in Python from rule severity, campaign session count, AbuseIPDB score (if configured), and ML score (when enabled). An LLM can never alter it."
          />
        </div>
        <RiskBadge label={incident.risk.label} score={incident.risk.score} />
        <ModeBadge incident={incident} />
        <InjectionBadge incident={incident} />
        <ReviewBadge review={incident.review} />
      </div>

      <div className="tl-split-grid">
        <section className="tl-panel tl-stack">
          <div className="tl-row">
            <h2 className="tl-h2">Summary</h2>
            <HelpPopover
              topic="Summary"
              text="Shows either a schema-validated AI summary or a rule-based fallback summary. Check every finding against its cited EVT-... IDs before trusting any claim."
            />
          </div>
          <p>{incident.report.summary}</p>
          {incident.report.reason === "budget_exceeded" ? (
            <div className="tl-badge tl-badge-amber">
              Daily LLM budget reached: rule-based fallback active
            </div>
          ) : null}
          {incident.report.validator_rejection ? (
            <div className="tl-badge tl-badge-red">
              Validator fallback reason: {incident.report.validator_rejection}
            </div>
          ) : null}

          <h3 ref={evidenceHeadingRef} className="tl-h3">
            Evidence-cited findings
          </h3>
          <ul className="tl-stack">
            {incident.report.findings.map((finding, idx) => (
              <li key={`${finding.statement}-${idx}`} className="tl-stack">
                <span>{finding.statement}</span>
                <div className="tl-row">
                  {finding.evidence_ids.map((eid) => (
                    <TacticalButton key={eid} onClick={() => onInspectEvent(eid)}>
                      Evidence {eid}
                    </TacticalButton>
                  ))}
                </div>
              </li>
            ))}
          </ul>

          {incident.report.uncertainties.length > 0 ? (
            <>
              <h3 className="tl-h3">Uncertainties</h3>
              <ul>
                {incident.report.uncertainties.map((u, idx) => (
                  <li key={idx} className="tl-muted">
                    {u}
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </section>

        <section className="tl-panel tl-stack">
          <div className="tl-row">
            <h2 ref={decisionHeadingRef} className="tl-h2">
              Decision
            </h2>
            <HelpPopover
              topic="Decision"
              text="ThreatLens never blocks automatically. Record Dismiss, Monitor, or Escalate for human handoff; every submission is saved with a UTC timestamp."
            />
          </div>
          <div className="tl-stack">
            <label htmlFor="analyst-note" className="tl-mono-label">
              Review note (optional, max 500 chars · {note.length}/500)
            </label>
            <textarea
              id="analyst-note"
              className="tl-textarea"
              rows={3}
              maxLength={500}
              aria-invalid={noteError ? "true" : undefined}
              aria-describedby={noteError ? "analyst-note-error" : undefined}
              placeholder="Document verification reasoning..."
              value={note}
              onChange={(e) => {
                setNote(e.target.value);
                if (noteError) setNoteError(null);
              }}
            />
            {noteError ? (
              <div id="analyst-note-error" role="alert" className="tl-field-error">
                {noteError}
              </div>
            ) : null}
          </div>
          <div className="tl-row">
            <TacticalButton
              variant="danger"
              pixelTrail
              disabled={busy}
              onClick={() => void submitDecision("escalate")}
            >
              Escalate
            </TacticalButton>
            <TacticalButton
              variant="amber"
              disabled={busy}
              onClick={() => void submitDecision("monitor")}
            >
              Monitor
            </TacticalButton>
            <TacticalButton disabled={busy} onClick={() => void submitDecision("dismiss")}>
              Dismiss
            </TacticalButton>
          </div>

          <div className="tl-row" style={{ marginBlockStart: "6px" }}>
            <h3 className="tl-h3">ATT&amp;CK</h3>
            <HelpPopover
              topic="ATT&CK"
              text="MITRE ATT&CK techniques mapped by deterministic rules only when observed honeypot events directly support the technique."
            />
          </div>
          <div className="tl-row">
            {incident.rule_hits.map((hit, idx) => (
              <span key={`${hit.rule_id}-${idx}`} className="tl-badge tl-badge-teal">
                {hit.attack_id} · {hit.rule_id} ({hit.severity})
              </span>
            ))}
          </div>

          <h3 className="tl-h3" style={{ marginBlockStart: "6px" }}>
            Decision history ({incident.review_history?.length ?? 0})
          </h3>
          {incident.review_history && incident.review_history.length > 0 ? (
            <ul className="tl-stack" style={{ paddingInlineStart: "18px", margin: 0 }}>
              {incident.review_history.map((entry, idx) => (
                <li key={`${entry.ts}-${idx}`} className="tl-muted">
                  <strong>{entry.decision.toUpperCase()}</strong> ·{" "}
                  <span className="tl-mono-label">{entry.ts}</span>
                  {entry.note ? <> — {entry.note}</> : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="tl-muted">No analyst decisions recorded for this incident yet.</p>
          )}
        </section>
      </div>

      <section className="tl-panel tl-stack">
        <div className="tl-row">
          <h2 className="tl-h2">Campaign graph</h2>
          <HelpPopover
            topic="Campaign graph"
            text="Visualizes shared SHA-256 payload hashes, download URLs, or command patterns linking sessions together. Shared IP alone never creates a campaign."
          />
        </div>
        <CampaignGraph incident={incident} theme={theme} />
      </section>

      <section className="tl-panel tl-stack">
        <div className="tl-row">
          <h2 className="tl-h2">Indicators</h2>
          <HelpPopover
            topic="Indicators"
            text="IPs, file SHA-256 hashes, and URLs extracted from incident sessions, plus AbuseIPDB reputation when configured (local_only when no external key is set)."
          />
        </div>
        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="ioc-caption">
          <table className="tl-table">
            <caption id="ioc-caption">Indicators of compromise and AbuseIPDB status</caption>
            <thead>
              <tr>
                <th scope="col">Kind</th>
                <th scope="col">Value</th>
                <th scope="col">Enrichment status</th>
              </tr>
            </thead>
            <tbody>
              {incident.iocs.map((ioc) => {
                const enr = ioc.kind === "ip" ? enrichmentByIp.get(ioc.value) : undefined;
                const statusText = enr
                  ? `${enr.status}${enr.abuse_score !== undefined ? ` (score ${enr.abuse_score})` : ""}`
                  : "local_only";
                return (
                  <tr key={`${ioc.kind}:${ioc.value}`}>
                    <th scope="row">{ioc.kind}</th>
                    <td data-label="Value">
                      <code>{ioc.value}</code>
                    </td>
                    <td data-label="Enrichment">{statusText}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="tl-panel tl-stack">
        <div className="tl-between">
          <div className="tl-row">
            <h2 className="tl-h2">Timeline ({timeline.length} events)</h2>
            <HelpPopover
              topic="Timeline"
              text="Chronological Cowrie events from every session in this incident (passwords redacted). Click Open drawer on any row to inspect the untouched raw JSON line."
            />
          </div>
          <span className="tl-mono-label">Select any event to inspect raw log data</span>
        </div>
        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="tl-caption">
          <table className="tl-table">
            <caption id="tl-caption">Chronological session events</caption>
            <thead>
              <tr>
                <th scope="col">Event ID</th>
                <th scope="col">Session</th>
                <th scope="col">Type</th>
                <th scope="col">Details (plain text)</th>
                <th scope="col">Inspect</th>
              </tr>
            </thead>
            <tbody>
              {timeline.map((ev) => {
                const preview = Object.entries(ev.fields)
                  .map(([k, v]) => `${k}=${String(v)}`)
                  .join(" ");
                return (
                  <tr key={ev.event_id}>
                    <th scope="row" className="tl-nowrap">
                      {ev.event_id}
                    </th>
                    <td data-label="Session" className="tl-nowrap">
                      {ev.session_id}
                    </td>
                    <td data-label="Type" className="tl-nowrap">
                      {ev.event_type}
                    </td>
                    <td data-label="Details">
                      <code>{preview || "—"}</code>
                    </td>
                    <td data-label="Inspect" className="tl-nowrap">
                      <TacticalButton onClick={() => onInspectEvent(ev.event_id)}>
                        Open drawer
                      </TacticalButton>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
