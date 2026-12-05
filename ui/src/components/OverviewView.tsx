import { useState } from "react";
import type { OverviewData, RejectionItem } from "../types";
import { EmptyStatePanel, PageHeader, SkeletonRows } from "./PageHeader";
import { TacticalButton } from "./TacticalButton";

interface OverviewViewProps {
  overview: OverviewData | null;
  rejections: RejectionItem[];
  loading: boolean;
  onLoadSynthetic: () => Promise<void>;
  onIngestRaw: (rawText: string, sensorId: string) => Promise<void>;
  onOpenIncidents: () => void;
  onOpenGuide: () => void;
  busy: boolean;
}

function hasDisallowedControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

export function OverviewView({
  overview,
  rejections,
  loading,
  onLoadSynthetic,
  onIngestRaw,
  onOpenIncidents,
  onOpenGuide,
  busy,
}: OverviewViewProps) {
  const [rawInput, setRawInput] = useState("");
  const [sensorId, setSensorId] = useState("sensor-01");
  const [sensorError, setSensorError] = useState<string | null>(null);
  const [rawError, setRawError] = useState<string | null>(null);

  const handleIngestSubmit = async () => {
    const cleanSensor = sensorId.trim();
    if (!cleanSensor) {
      setSensorError("Sensor ID cannot be blank.");
      return;
    }
    if (cleanSensor.length > 128 || hasDisallowedControlChars(cleanSensor)) {
      setSensorError("Sensor ID must be <= 128 printable characters with no control chars.");
      return;
    }
    setSensorError(null);

    if (!rawInput.trim()) {
      setRawError("Paste at least one Cowrie JSON line before ingesting.");
      return;
    }
    setRawError(null);

    await onIngestRaw(rawInput, cleanSensor);
    setRawInput("");
  };

  const hasData = (overview?.events_count ?? 0) > 0;

  return (
    <div className="tl-stack tl-view-enter">
      <PageHeader
        eyebrow="ThreatLens AI · Start"
        title="Overview & ingestion status"
        purpose="Load data and see what the system has ingested."
        nextLabel="Review the incident queue"
        onNext={onOpenIncidents}
        action={
          hasData ? (
            <TacticalButton
              variant="primary"
              pixelTrail
              disabled={busy}
              onClick={() => void onLoadSynthetic()}
            >
              Load synthetic demo
            </TacticalButton>
          ) : undefined
        }
      />

      {loading && !overview ? (
        <SkeletonRows count={3} />
      ) : !hasData ? (
        <EmptyStatePanel
          busy={busy}
          onLoadSynthetic={() => void onLoadSynthetic()}
          onOpenGuide={onOpenGuide}
        />
      ) : null}

      <div className="tl-kpi-grid">
        <div className="tl-panel">
          <div className="tl-mono-label">Normalized events</div>
          <div className="tl-kpi-value">{overview?.events_count ?? 0}</div>
        </div>
        <div className="tl-panel">
          <div className="tl-mono-label">Sessions</div>
          <div className="tl-kpi-value">{overview?.sessions_count ?? 0}</div>
        </div>
        <div className="tl-panel">
          <div className="tl-mono-label">Incidents</div>
          <div className="tl-kpi-value">{overview?.incidents_count ?? 0}</div>
        </div>
        <div className="tl-panel">
          <div className="tl-mono-label">Recorded rejections</div>
          <div className="tl-kpi-value">{overview?.rejections_count ?? 0}</div>
        </div>
      </div>

      <div className="tl-split-grid">
        <section className="tl-panel tl-stack">
          <div className="tl-between">
            <h2 className="tl-h2">Pipeline workspace</h2>
            <span className="tl-badge tl-badge-teal">
              {overview?.llm_configured
                ? `AI active (${overview.llm_provider ?? "configured"})`
                : "Rule-based summary, no AI"}
            </span>
          </div>
          <p className="tl-muted">
            Deterministic rules, campaign correlation, and code-only risk scoring run locally with
            zero paid API keys. Load the built-in SYNTHETIC Cowrie fixture or paste NDJSON lines
            below to inspect campaigns and evidence.
          </p>
          <div className="tl-row">
            <TacticalButton variant="primary" pixelTrail onClick={onOpenIncidents}>
              Open incident queue ({overview?.incidents_count ?? 0})
            </TacticalButton>
            {hasData ? <TacticalButton onClick={onOpenGuide}>Open Guide</TacticalButton> : null}
          </div>
        </section>

        <section className="tl-panel tl-stack">
          <h2 className="tl-h2">Manual Cowrie JSON ingest</h2>
          <div className="tl-stack">
            <label htmlFor="ingest-sensor-id" className="tl-mono-label">
              Sensor ID
            </label>
            <input
              id="ingest-sensor-id"
              className="tl-input"
              aria-invalid={sensorError ? "true" : undefined}
              aria-describedby={sensorError ? "sensor-id-error" : undefined}
              value={sensorId}
              onChange={(e) => {
                setSensorId(e.target.value);
                if (sensorError) setSensorError(null);
              }}
            />
            {sensorError ? (
              <div id="sensor-id-error" role="alert" className="tl-field-error">
                {sensorError}
              </div>
            ) : null}
          </div>
          <div className="tl-stack">
            <label htmlFor="ingest-ndjson" className="tl-mono-label">
              Cowrie JSON lines (untrusted data)
            </label>
            <textarea
              id="ingest-ndjson"
              className="tl-textarea"
              rows={4}
              aria-invalid={rawError ? "true" : undefined}
              aria-describedby={rawError ? "ingest-ndjson-error" : undefined}
              placeholder='{"eventid":"cowrie.session.connect","session":"s-1","src_ip":"192.0.2.1","timestamp":"2026-01-20T10:00:00Z"}'
              value={rawInput}
              onChange={(e) => {
                setRawInput(e.target.value);
                if (rawError) setRawError(null);
              }}
            />
            {rawError ? (
              <div id="ingest-ndjson-error" role="alert" className="tl-field-error">
                {rawError}
              </div>
            ) : null}
          </div>
          <div className="tl-row">
            <TacticalButton disabled={busy} onClick={() => void handleIngestSubmit()}>
              Ingest lines
            </TacticalButton>
          </div>
        </section>
      </div>

      <section className="tl-panel tl-stack">
        <div className="tl-between">
          <h2 className="tl-h2">Recent ingest rejections</h2>
          <span className="tl-mono-label">Zero silent drops (latest {rejections.length})</span>
        </div>
        {rejections.length === 0 ? (
          <p className="tl-muted">No malformed or rejected lines recorded yet.</p>
        ) : (
          <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="rej-caption">
            <table className="tl-table">
              <caption id="rej-caption">Recorded ingestion rejections</caption>
              <thead>
                <tr>
                  <th scope="col">Reason</th>
                  <th scope="col">Sensor</th>
                  <th scope="col">Timestamp</th>
                  <th scope="col">Raw preview</th>
                </tr>
              </thead>
              <tbody>
                {rejections.map((r) => (
                  <tr key={r.id}>
                    <th scope="row">{r.reason}</th>
                    <td data-label="Sensor">{r.sensor_id}</td>
                    <td data-label="Timestamp">{r.ts}</td>
                    <td data-label="Preview">
                      <code>{r.raw_preview}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
