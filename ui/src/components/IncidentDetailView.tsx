import { useState } from "react";
import type { Incident, ThemePreference, TimelineEvent } from "../types";
import { CampaignGraph } from "./CampaignGraph";
import { InjectionBadge, ModeBadge, ReviewBadge, RiskBadge } from "./StatusBadges";
import { TacticalButton } from "./TacticalButton";

interface IncidentDetailViewProps {
  incident: Incident;
  timeline: TimelineEvent[];
  theme: ThemePreference;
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
  onBack,
  onInspectEvent,
  onSubmitDecision,
  onDownloadStix,
  busy,
}: IncidentDetailViewProps) {
  const [note, setNote] = useState("");
  const enrichmentByIp = new Map(incident.enrichment.map((e) => [e.ip, e]));

  return (
    <div className="tl-stack tl-view-enter">
      <div className="tl-between">
        <div className="tl-stack">
          <div className="tl-row">
            <TacticalButton onClick={onBack}>← Back to list</TacticalButton>
            <span className="tl-mono-label">
              {incident.first_seen} → {incident.last_seen}
            </span>
          </div>
          <h1 className="tl-h1">{incident.id}</h1>
          <div className="tl-row">
            <RiskBadge label={incident.risk.label} score={incident.risk.score} />
            <ModeBadge incident={incident} />
            <InjectionBadge incident={incident} />
            <ReviewBadge review={incident.review} />
          </div>
        </div>

        <TacticalButton variant="teal" disabled={busy} onClick={() => void onDownloadStix()}>
          Download STIX 2.1
        </TacticalButton>
      </div>

      <div className="tl-split-grid">
        <section className="tl-panel tl-stack">
          <h2 className="tl-h2">Incident report</h2>
          <p>{incident.report.summary}</p>
          {incident.report.validator_rejection ? (
            <div className="tl-badge tl-badge-red">
              Validator fallback reason: {incident.report.validator_rejection}
            </div>
          ) : null}

          <h3 className="tl-h3">Evidence-cited findings</h3>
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
          <h2 className="tl-h2">Analyst decision</h2>
          <div className="tl-stack">
            <label htmlFor="analyst-note" className="tl-mono-label">
              Review note (optional, max 500 chars)
            </label>
            <textarea
              id="analyst-note"
              className="tl-textarea"
              rows={3}
              maxLength={500}
              placeholder="Document verification reasoning..."
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
          <div className="tl-row">
            <TacticalButton
              variant="danger"
              pixelTrail
              disabled={busy}
              onClick={() => void onSubmitDecision("escalate", note)}
            >
              Escalate
            </TacticalButton>
            <TacticalButton
              variant="amber"
              disabled={busy}
              onClick={() => void onSubmitDecision("monitor", note)}
            >
              Monitor
            </TacticalButton>
            <TacticalButton
              disabled={busy}
              onClick={() => void onSubmitDecision("dismiss", note)}
            >
              Dismiss
            </TacticalButton>
          </div>

          <h3 className="tl-h3">MITRE ATT&amp;CK rule hits</h3>
          <div className="tl-row">
            {incident.rule_hits.map((hit, idx) => (
              <span key={`${hit.rule_id}-${idx}`} className="tl-badge tl-badge-teal">
                {hit.attack_id} · {hit.rule_id} ({hit.severity})
              </span>
            ))}
          </div>
        </section>
      </div>

      <section className="tl-panel">
        <CampaignGraph incident={incident} theme={theme} />
      </section>

      <section className="tl-panel tl-stack">
        <h2 className="tl-h2">IOC &amp; enrichment table</h2>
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
          <h2 className="tl-h2">Session timeline ({timeline.length} events)</h2>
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
