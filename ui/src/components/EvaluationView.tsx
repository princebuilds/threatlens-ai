import { useRef } from "react";
import type { EvaluationResponse } from "../types";
import { PageHeader, SkeletonRows } from "./PageHeader";
import { TacticalButton } from "./TacticalButton";

interface EvaluationViewProps {
  data: EvaluationResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onOpenSecurity: () => void;
}

function pct(val: number): string {
  return `${(val * 100).toFixed(1)}%`;
}

export function EvaluationView({
  data,
  loading,
  error,
  onRetry,
  onOpenSecurity,
}: EvaluationViewProps) {
  const limitsRef = useRef<HTMLElement | null>(null);

  return (
    <div className="tl-stack tl-view-enter">
      <PageHeader
        eyebrow="Reproducible Benchmark Harness (GET /evaluation)"
        title="Evaluation"
        purpose="How well it works, measured by reproducible tests."
        nextLabel="Read the limitations"
        onNext={() => limitsRef.current?.scrollIntoView({ block: "nearest" })}
        action={
          <TacticalButton onClick={onOpenSecurity}>Open Security status</TacticalButton>
        }
      />

      {loading && !data ? <SkeletonRows count={3} /> : null}

      {error ? (
        <section role="alert" className="tl-panel tl-stack">
          <div className="tl-badge tl-badge-red">{error}</div>
          <div>
            <TacticalButton onClick={onRetry}>Retry</TacticalButton>
          </div>
        </section>
      ) : null}

      {data && !data.available ? (
        <section className="tl-panel tl-stack">
          <div className="tl-badge tl-badge-amber">Evaluation report unavailable</div>
          <p className="tl-muted">{data.reason ?? "Run python tasks.py eval to generate reports."}</p>
        </section>
      ) : null}

      {data && data.available && data.metrics ? (
        <>
          <section className="tl-panel tl-stack">
            <div className="tl-between">
              <div className="tl-row">
                <span
                  className={`tl-badge ${
                    data.data_mode === "SYNTHETIC" ? "tl-badge-amber" : "tl-badge-green"
                  }`}
                >
                  Data mode: {data.data_mode ?? data.metrics.data_mode}
                </span>
                <span className="tl-badge">Commit: {data.metrics.commit_hash}</span>
                <span className="tl-badge">Manifest date: {data.metrics.date}</span>
                <span className="tl-badge">Seed: {data.metrics.seed}</span>
              </div>
            </div>
            {data.stamp ? <p className="tl-badge tl-badge-amber">{data.stamp}</p> : null}
            {data.notes && data.notes.length > 0 ? (
              <ul className="tl-stack" style={{ margin: 0, paddingInlineStart: "18px" }}>
                {data.notes.map((n, i) => (
                  <li key={i} className="tl-muted">
                    {n}
                  </li>
                ))}
              </ul>
            ) : null}
          </section>

          <section className="tl-panel tl-stack">
            <h2 className="tl-h2">
              Rule classification vs baselines ({data.metrics.e2_rules.evaluated_sessions} sessions)
            </h2>
            <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="eval-table-cap">
              <table className="tl-table">
                <caption id="eval-table-cap">
                  Classification accuracy (95% Wilson CI) and Macro-F1 next to baselines
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Model / Baseline</th>
                    <th scope="col">Accuracy</th>
                    <th scope="col">95% Wilson CI</th>
                    <th scope="col">Macro-F1</th>
                    <th scope="col">N</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <th scope="row">ThreatLens deterministic rules</th>
                    <td data-label="Accuracy">{pct(data.metrics.e2_rules.rules_model.accuracy.rate)}</td>
                    <td data-label="95% Wilson CI">
                      [{pct(data.metrics.e2_rules.rules_model.accuracy.ci_low)},{" "}
                      {pct(data.metrics.e2_rules.rules_model.accuracy.ci_high)}]
                    </td>
                    <td data-label="Macro-F1">
                      {data.metrics.e2_rules.rules_model.macro_f1.toFixed(4)}
                    </td>
                    <td data-label="N">{data.metrics.e2_rules.rules_model.n}</td>
                  </tr>
                  {Object.entries(data.metrics.e2_rules.baselines).map(([name, m]) => (
                    <tr key={name}>
                      <th scope="row">Baseline · {name}</th>
                      <td data-label="Accuracy">{pct(m.accuracy.rate)}</td>
                      <td data-label="95% Wilson CI">
                        [{pct(m.accuracy.ci_low)}, {pct(m.accuracy.ci_high)}]
                      </td>
                      <td data-label="Macro-F1">{m.macro_f1.toFixed(4)}</td>
                      <td data-label="N">{m.n}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="tl-muted">
              Synthetic label agreement (2 generated label files, not human annotators): raw{" "}
              {pct(data.metrics.e2_rules.annotator_agreement.raw_agreement)}, Cohen&apos;s kappa{" "}
              {data.metrics.e2_rules.annotator_agreement.cohen_kappa.toFixed(4)} (n=
              {data.metrics.e2_rules.annotator_agreement.n}).
            </p>
          </section>

          <div className="tl-split-grid">
            <section className="tl-panel tl-stack">
              <h2 className="tl-h2">Campaign correlation &amp; false-merge guards (E3)</h2>
              <div className="tl-row">
                <span className="tl-badge tl-badge-teal">
                  Campaigns: {data.metrics.e3_campaigns.campaign_count}
                </span>
                <span className="tl-badge">
                  Grouped sessions: {data.metrics.e3_campaigns.sessions_in_campaigns}/
                  {data.metrics.e3_campaigns.total_sessions}
                </span>
                <span
                  className={`tl-badge ${
                    data.metrics.e3_campaigns.all_false_merge_guards_passed
                      ? "tl-badge-green"
                      : "tl-badge-red"
                  }`}
                >
                  False-merge guards:{" "}
                  {data.metrics.e3_campaigns.all_false_merge_guards_passed ? "All passed" : "Failed"}
                </span>
              </div>
              <p className="tl-muted">
                Payload sessions grouped:{" "}
                {pct(data.metrics.e3_campaigns.payload_sessions_grouped.rate)} (95% Wilson CI [
                {pct(data.metrics.e3_campaigns.payload_sessions_grouped.ci_low)},{" "}
                {pct(data.metrics.e3_campaigns.payload_sessions_grouped.ci_high)}]).
              </p>
              <ul className="tl-stack" style={{ margin: 0, paddingInlineStart: "18px" }}>
                {Object.entries(data.metrics.e3_campaigns.false_merge_guards).map(([k, ok]) => (
                  <li key={k} className="tl-muted">
                    <code>{k}</code>: {ok ? "passed" : "failed"}
                  </li>
                ))}
              </ul>
            </section>

            {data.metrics.risk_sensitivity ? (
              <section className="tl-panel tl-stack">
                <h2 className="tl-h2">Risk weight sensitivity (±20%)</h2>
                <p className="tl-muted">{data.metrics.risk_sensitivity.note}</p>
                <div className="table-wrapper" tabIndex={0}>
                  <table className="tl-table">
                    <caption id="sens-cap">
                      Sensitivity across {data.metrics.risk_sensitivity.incidents_evaluated} incidents
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Weight</th>
                        <th scope="col">Delta</th>
                        <th scope="col">Label flips</th>
                        <th scope="col">Max delta</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.metrics.risk_sensitivity.scenarios.map((s, idx) => (
                        <tr key={`${s.weight}-${s.delta}-${idx}`}>
                          <th scope="row">{s.weight}</th>
                          <td data-label="Delta">{s.delta}</td>
                          <td data-label="Label flips">{s.label_flips}</td>
                          <td data-label="Max delta">{s.max_score_delta}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            ) : null}
          </div>

          <section ref={limitsRef} className="tl-panel tl-stack" aria-labelledby="eval-limits">
            <h2 id="eval-limits" className="tl-h2">
              Limitations &amp; honest scope
            </h2>
            <ul className="tl-stack" style={{ margin: 0, paddingInlineStart: "18px" }}>
              <li className="tl-muted">
                <strong>SYNTHETIC benchmark:</strong> When <code>data_mode=SYNTHETIC</code>,
                metrics verify pipeline determinism and code behavior — NOT live detection accuracy
                on real attackers (<code>real_data_status={data.metrics.real_data_status}</code>).
              </li>
              <li className="tl-muted">
                <strong>Label agreement caveat:</strong> Cohen&apos;s kappa comes from two
                project-generated synthetic label files and is not evidence of independent human
                annotator agreement.
              </li>
              <li className="tl-muted">
                <strong>Performance &amp; hashes:</strong> Throughput report at{" "}
                <code>{data.metrics.e6_perf_report ?? "reports/e6_throughput.md"}</code>; dataset
                hashes recorded above for byte-identical verification.
              </li>
            </ul>
          </section>
        </>
      ) : null}
    </div>
  );
}
