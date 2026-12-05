import type { GuideProgress } from "../types";
import { PageHeader } from "./PageHeader";
import { TacticalButton } from "./TacticalButton";

interface GuideViewProps {
  progress: GuideProgress;
  hasIncidents: boolean;
  onResetProgress: () => void;
  onGoStart: () => void;
  onGoQueue: () => void;
  onOpenTopIncident: (mode: "investigate" | "evidence" | "decision") => void;
  onOpenEvaluation: () => void;
}

const PROGRESS_ITEMS: Array<{ key: keyof GuideProgress; label: string }> = [
  { key: "dataLoaded", label: "Data loaded" },
  { key: "openedIncident", label: "Opened an incident" },
  { key: "openedEvidence", label: "Opened evidence" },
  { key: "recordedDecision", label: "Recorded a decision" },
  { key: "exportedStix", label: "Exported STIX" },
];

const GLOSSARY: Array<{ term: string; definition: string }> = [
  {
    term: "ATT&CK technique",
    definition:
      "A standardized MITRE identifier (for example T1105 Ingress Tool Transfer) mapped by deterministic rules only when observed honeypot events support it.",
  },
  {
    term: "Campaign",
    definition:
      "A group of sessions linked by a shared payload SHA-256 hash, download URL, or command pattern. It indicates shared tooling, not necessarily one attacker.",
  },
  {
    term: "Evidence ID",
    definition:
      "A deterministic identifier (EVT-...) tied to one normalized event and its untouched raw Cowrie log line inside the Evidence drawer.",
  },
  {
    term: "Fallback summary",
    definition:
      "Also shown as 'Rule-based summary, no AI': a deterministic summary built purely from rule hits when no LLM is configured or validation fails.",
  },
  {
    term: "Hostile-text flag",
    definition:
      "Also shown as 'Injection flagged': a warning emitted by code when attacker strings match prompt-injection patterns or contain control characters.",
  },
  {
    term: "IOC",
    definition:
      "Indicator of Compromise extracted from logs, such as source IP addresses, downloaded payload SHA-256 hashes, or URLs.",
  },
  {
    term: "Risk score",
    definition:
      "A 0-100 score computed deterministically by Python code from rule severity, campaign size, IP reputation (when configured), and ML probability (when available).",
  },
  {
    term: "Rule hit",
    definition:
      "A deterministic detection rule match (such as brute force, recon, transfer, execution, or cleanup) citing exact supporting event IDs.",
  },
  {
    term: "Session",
    definition:
      "A single connection lifecycle grouped by Cowrie session ID from connect through authentication, commands, transfers, and close.",
  },
  {
    term: "STIX",
    definition:
      "Structured Threat Information Expression (version 2.1): a standard JSON bundle for sharing verified AttackPattern and Indicator objects with downstream tools.",
  },
  {
    term: "SYNTHETIC vs REAL",
    definition:
      "Data-mode labels marking whether telemetry and evaluation metrics come from bundled test fixtures (SYNTHETIC) or live honeypot logs (REAL).",
  },
  {
    term: "Validated AI summary",
    definition:
      "An optional LLM narrative that passed strict JSON schema, size, control-character, and evidence-ID/IOC/ATT&CK allowlist verification.",
  },
];

export function GuideView({
  progress,
  hasIncidents,
  onResetProgress,
  onGoStart,
  onGoQueue,
  onOpenTopIncident,
  onOpenEvaluation,
}: GuideViewProps) {
  const completedCount = PROGRESS_ITEMS.filter((item) => progress[item.key]).length;

  return (
    <div className="tl-stack tl-view-enter">
      <PageHeader
        eyebrow="ThreatLens AI · Interactive Walkthrough"
        title="How ThreatLens works"
        purpose="ThreatLens turns raw honeypot logs into a short list of incidents you can verify and act on. Follow the five steps below."
        nextLabel="Load data on Start"
        onNext={onGoStart}
      />

      <section className="tl-panel tl-stack" aria-label="Five-step workflow overview">
        <div className="tl-mono-label">Workflow overview (left to right)</div>
        <ol className="tl-flow-diagram">
          <li className="tl-flow-node">
            <span className="tl-flow-num">1</span>
            <span>LOAD DATA</span>
          </li>
          <li className="tl-flow-arrow" aria-hidden="true">
            &gt;
          </li>
          <li className="tl-flow-node">
            <span className="tl-flow-num">2</span>
            <span>REVIEW QUEUE</span>
          </li>
          <li className="tl-flow-arrow" aria-hidden="true">
            &gt;
          </li>
          <li className="tl-flow-node">
            <span className="tl-flow-num">3</span>
            <span>INVESTIGATE</span>
          </li>
          <li className="tl-flow-arrow" aria-hidden="true">
            &gt;
          </li>
          <li className="tl-flow-node">
            <span className="tl-flow-num">4</span>
            <span>VERIFY EVIDENCE</span>
          </li>
          <li className="tl-flow-arrow" aria-hidden="true">
            &gt;
          </li>
          <li className="tl-flow-node">
            <span className="tl-flow-num">5</span>
            <span>DECIDE AND EXPORT</span>
          </li>
        </ol>
      </section>

      <section className="tl-stack" aria-label="Five steps to investigate an incident">
        <div className="tl-steps-grid">
          <article className="tl-panel tl-stack">
            <div className="tl-between">
              <span className="tl-mono-label">Step 1</span>
              <span className={`tl-badge ${progress.dataLoaded ? "tl-badge-green" : ""}`}>
                {progress.dataLoaded ? "Done" : "Pending"}
              </span>
            </div>
            <h2 className="tl-h2">Step 1 · Load data</h2>
            <p className="tl-muted">
              <strong>What it is:</strong> Where: Start. Load the synthetic demo (safe and instant)
              or send real Cowrie logs (paste them, or use the sensor shipper).
            </p>
            <p className="tl-muted">
              <strong>What you do:</strong> Open Start and click Load synthetic demo or ingest Cowrie
              JSON lines.
            </p>
            <p className="tl-muted">
              <strong>What to check:</strong> The data-mode banner says SYNTHETIC or REAL, and the
              counters show events, sessions and incidents.
            </p>
            <div>
              <TacticalButton variant="primary" pixelTrail onClick={onGoStart}>
                Step 1: Go to Start
              </TacticalButton>
            </div>
          </article>

          <article className="tl-panel tl-stack">
            <div className="tl-between">
              <span className="tl-mono-label">Step 2</span>
              <span className={`tl-badge ${progress.openedIncident ? "tl-badge-green" : ""}`}>
                {progress.openedIncident ? "Done" : "Pending"}
              </span>
            </div>
            <h2 className="tl-h2">Step 2 · Review the queue</h2>
            <p className="tl-muted">
              <strong>What it is:</strong> Where: Incident queue. Incidents are sorted by risk. Risk
              is a 0-100 score calculated by code from rule severity, campaign size, IP reputation
              and ML probability when available.
            </p>
            <p className="tl-muted">
              <strong>What you do:</strong> Filter, search, and open the top-risk incident row.
            </p>
            <p className="tl-muted">
              <strong>What to check:</strong> The badges that show how the summary was written and
              whether hostile text was found in the logs.
            </p>
            <div>
              <TacticalButton onClick={onGoQueue}>Step 2: Go to Incident queue</TacticalButton>
            </div>
          </article>

          <article className="tl-panel tl-stack">
            <div className="tl-between">
              <span className="tl-mono-label">Step 3</span>
              <span className={`tl-badge ${progress.openedIncident ? "tl-badge-green" : ""}`}>
                {progress.openedIncident ? "Done" : "Pending"}
              </span>
            </div>
            <h2 className="tl-h2">Step 3 · Investigate</h2>
            <p className="tl-muted">
              <strong>What it is:</strong> Where: open an incident. A campaign is a group of
              sessions linked by a shared payload hash, download URL or command pattern. It means
              shared tooling, not necessarily one attacker.
            </p>
            <p className="tl-muted">
              <strong>What you do:</strong> Look at the graph, the timeline, the ATT&amp;CK tags
              (behaviour seen) and the indicators (IPs, hashes, URLs).
            </p>
            <p className="tl-muted">
              <strong>What to check:</strong> Confirm why sessions merged and inspect which rules
              fired.
            </p>
            <div>
              <TacticalButton
                disabled={!hasIncidents}
                onClick={() => onOpenTopIncident("investigate")}
              >
                Step 3: Open top incident
              </TacticalButton>
            </div>
          </article>

          <article className="tl-panel tl-stack">
            <div className="tl-between">
              <span className="tl-mono-label">Step 4</span>
              <span className={`tl-badge ${progress.openedEvidence ? "tl-badge-green" : ""}`}>
                {progress.openedEvidence ? "Done" : "Pending"}
              </span>
            </div>
            <h2 className="tl-h2">Step 4 · Verify evidence</h2>
            <p className="tl-muted">
              <strong>What it is:</strong> Where: click any evidence ID. The drawer shows the
              normalized event and the untouched raw log line as plain text.
            </p>
            <p className="tl-muted">
              <strong>What you do:</strong> Open an evidence ID cited in a finding or in the session
              timeline.
            </p>
            <p className="tl-muted">
              <strong>What to check:</strong> Every statement in a summary cites evidence IDs. If
              you cannot find support for a statement, do not trust it.
            </p>
            <div>
              <TacticalButton
                disabled={!hasIncidents}
                onClick={() => onOpenTopIncident("evidence")}
              >
                Step 4: Open evidence inspector
              </TacticalButton>
            </div>
          </article>

          <article className="tl-panel tl-stack">
            <div className="tl-between">
              <span className="tl-mono-label">Step 5</span>
              <span
                className={`tl-badge ${
                  progress.recordedDecision && progress.exportedStix ? "tl-badge-green" : ""
                }`}
              >
                {progress.recordedDecision && progress.exportedStix ? "Done" : "Pending"}
              </span>
            </div>
            <h2 className="tl-h2">Step 5 · Decide and export</h2>
            <p className="tl-muted">
              <strong>What it is:</strong> Where: bottom of the incident page. The system never
              blocks or acts automatically.
            </p>
            <p className="tl-muted">
              <strong>What you do:</strong> Choose Dismiss, Monitor or Escalate and add a note.
              Download STIX 2.1 to share indicators.
            </p>
            <p className="tl-muted">
              <strong>What to check:</strong> Your decision is saved with a timestamp and your STIX
              2.1 bundle downloads cleanly.
            </p>
            <div>
              <TacticalButton
                disabled={!hasIncidents}
                onClick={() => onOpenTopIncident("decision")}
              >
                Step 5: Decide and export
              </TacticalButton>
            </div>
          </article>
        </div>
      </section>

      <div className="tl-split-grid">
        <section className="tl-panel tl-stack" aria-labelledby="progress-heading">
          <div className="tl-between">
            <h2 id="progress-heading" className="tl-h2">
              Your progress ({completedCount}/5)
            </h2>
            <TacticalButton onClick={onResetProgress}>Reset</TacticalButton>
          </div>
          <ul className="tl-checklist">
            {PROGRESS_ITEMS.map((item) => {
              const checked = progress[item.key];
              return (
                <li key={item.key} className="tl-row">
                  <span
                    className={`tl-badge ${checked ? "tl-badge-green" : ""}`}
                    aria-hidden="true"
                  >
                    {checked ? "[x]" : "[ ]"}
                  </span>
                  <span>
                    {item.label}: <strong>{checked ? "Completed" : "Pending"}</strong>
                  </span>
                </li>
              );
            })}
          </ul>
        </section>

        <section className="tl-panel tl-stack" aria-labelledby="limits-heading">
          <h2 id="limits-heading" className="tl-h2">
            What this tool does NOT do
          </h2>
          <ul className="tl-stack">
            <li className="tl-muted">
              <strong>No automatic blocking:</strong> ThreatLens never modifies firewalls, blocks
              IPs, or executes captured payloads. Analysts make every decision.
            </li>
            <li className="tl-muted">
              <strong>No attacker identification:</strong> Shared indicators show shared tooling or
              infrastructure, not real-world actor attribution.
            </li>
            <li className="tl-muted">
              <strong>Measured numbers only on Evaluation:</strong> Accuracy, baseline comparisons,
              and confidence intervals appear only on Evaluation from reproducible scripts.
            </li>
          </ul>
          <div>
            <TacticalButton onClick={onOpenEvaluation}>Open Evaluation</TacticalButton>
          </div>
        </section>
      </div>

      <section className="tl-panel tl-stack" aria-labelledby="sensor-heading">
        <h2 id="sensor-heading" className="tl-h2">
          Connect your own sensor
        </h2>
        <p className="tl-badge tl-badge-amber">
          Reminder: run Cowrie only on an isolated server. Never execute captured files.
        </p>
        <ol className="tl-stack">
          <li className="tl-muted">
            Start Cowrie on an isolated VPS (for example via{" "}
            <code>docker compose -f docker-compose.cowrie.yml up -d</code>) so logs write to{" "}
            <code>./cowrie-log/cowrie.json</code>.
          </li>
          <li className="tl-muted">
            Dry-run the standalone shipper first to confirm parsing without sending data:
            <pre className="tl-code-block" style={{ marginBlockStart: "6px" }}>
              <code>
                python shipper/threatlens_shipper.py --file ./cowrie-log/cowrie.json --url
                http://localhost:8000 --key YOUR_TL_API_TOKEN --dry-run
              </code>
            </pre>
          </li>
          <li className="tl-muted">
            Stream live Cowrie events into ThreatLens with a dedicated sensor ID:
            <pre className="tl-code-block" style={{ marginBlockStart: "6px" }}>
              <code>
                python shipper/threatlens_shipper.py --file ./cowrie-log/cowrie.json --url
                https://your-threatlens-host --key YOUR_KEY --sensor-id sensor-01 --follow
              </code>
            </pre>
          </li>
        </ol>
      </section>

      <section className="tl-panel tl-stack" aria-labelledby="glossary-heading">
        <h2 id="glossary-heading" className="tl-h2">
          Glossary
        </h2>
        <dl className="tl-glossary-grid">
          {GLOSSARY.map((entry) => (
            <div key={entry.term} className="tl-glossary-item">
              <dt className="tl-mono-label" style={{ color: "var(--text-primary)" }}>
                {entry.term}
              </dt>
              <dd className="tl-muted" style={{ margin: 0 }}>
                {entry.definition}
              </dd>
            </div>
          ))}
        </dl>
      </section>
    </div>
  );
}
