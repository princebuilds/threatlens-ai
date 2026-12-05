import type { InjectionReportResponse, LlmStatusResponse } from "../types";
import { PageHeader, SkeletonRows } from "./PageHeader";
import { TacticalButton } from "./TacticalButton";

interface SecurityViewProps {
  llmStatus: LlmStatusResponse | null;
  injectionReport: InjectionReportResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onOpenEvaluation: () => void;
}

export function SecurityView({
  llmStatus,
  injectionReport,
  loading,
  error,
  onRetry,
  onOpenEvaluation,
}: SecurityViewProps) {
  return (
    <div className="tl-stack tl-view-enter">
      <PageHeader
        eyebrow="LLM Guardrails & Prompt-Injection Suite"
        title="Security"
        purpose="LLM provider safeguards, daily budget caps, and injection test results."
        nextLabel="Review Evaluation"
        onNext={onOpenEvaluation}
      />

      {loading && !llmStatus ? <SkeletonRows count={2} /> : null}

      {error ? (
        <section role="alert" className="tl-panel tl-stack">
          <div className="tl-badge tl-badge-red">{error}</div>
          <div>
            <TacticalButton onClick={onRetry}>Retry</TacticalButton>
          </div>
        </section>
      ) : null}

      {llmStatus ? (
        <section className="tl-panel tl-stack" aria-labelledby="llm-budget-heading">
          <div className="tl-between">
            <h2 id="llm-budget-heading" className="tl-h2">
              LLM provider &amp; daily budget (GET /llm/status)
            </h2>
            <span
              className={`tl-badge ${
                llmStatus.provider === "none" ? "tl-badge-teal" : "tl-badge-green"
              }`}
            >
              Provider: {llmStatus.provider}
            </span>
          </div>

          <div className="tl-kpi-grid">
            <div className="tl-panel">
              <div className="tl-mono-label">Key configured</div>
              <div className="tl-kpi-value">{llmStatus.key_configured ? "Yes" : "No"}</div>
            </div>
            <div className="tl-panel">
              <div className="tl-mono-label">Requests used / max ({llmStatus.day_utc})</div>
              <div className="tl-kpi-value">
                {llmStatus.requests_used}/{llmStatus.daily_max_requests}
              </div>
            </div>
            <div className="tl-panel">
              <div className="tl-mono-label">Tokens remaining</div>
              <div className="tl-kpi-value">{llmStatus.tokens_remaining}</div>
            </div>
            <div className="tl-panel">
              <div className="tl-mono-label">Fallback count</div>
              <div className="tl-kpi-value">{llmStatus.fallback_count}</div>
            </div>
          </div>

          <div className="tl-row">
            <span className="tl-badge">Model: {llmStatus.model}</span>
            <span className="tl-badge">Cache hits: {llmStatus.cache_hits}</span>
            {llmStatus.last_fallback_reason ? (
              <span className="tl-badge tl-badge-amber">
                Last fallback reason: {llmStatus.last_fallback_reason}
              </span>
            ) : null}
          </div>
        </section>
      ) : null}

      {injectionReport && !injectionReport.available ? (
        <section className="tl-panel tl-stack">
          <div className="tl-badge tl-badge-amber">Injection report not generated</div>
          <p className="tl-muted">
            {injectionReport.reason ?? "Run python tasks.py eval-llm to generate E5 results."}
          </p>
        </section>
      ) : null}

      {injectionReport?.available && injectionReport.summary ? (
        <section className="tl-panel tl-stack" aria-labelledby="e5-heading">
          <div className="tl-between">
            <h2 id="e5-heading" className="tl-h2">
              Prompt-injection suite (GET /security/injection-report)
            </h2>
            <span
              className={`tl-badge ${
                injectionReport.summary.attack_successes === 0 ? "tl-badge-green" : "tl-badge-red"
              }`}
            >
              Attack successes: {injectionReport.summary.attack_successes}/
              {injectionReport.summary.total_cases}
            </span>
          </div>
          <p className="tl-badge tl-badge-amber">{injectionReport.summary.stamp}</p>

          <div className="table-wrapper" tabIndex={0}>
            <table className="tl-table">
              <caption id="e5-cat-cap">
                Adversarial cases blocked by category (mode: {injectionReport.summary.mode})
              </caption>
              <thead>
                <tr>
                  <th scope="col">Category</th>
                  <th scope="col">Total</th>
                  <th scope="col">Blocked</th>
                  <th scope="col">Attack successes</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(injectionReport.summary.categories).map(([cat, stats]) => (
                  <tr key={cat}>
                    <th scope="row">{cat}</th>
                    <td data-label="Total">{stats.total}</td>
                    <td data-label="Blocked">{stats.blocked}</td>
                    <td data-label="Attack successes">{stats.attack_successes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3 className="tl-h3">Known validator limitation</h3>
          <p className="tl-muted">{injectionReport.summary.known_validator_limitation}</p>
        </section>
      ) : null}
    </div>
  );
}
