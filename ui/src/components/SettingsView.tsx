import type { LlmStatusResponse, OverviewData, ThemePreference } from "../types";
import { PageHeader } from "./PageHeader";
import { TacticalButton } from "./TacticalButton";

interface SettingsViewProps {
  overview: OverviewData | null;
  llmStatus: LlmStatusResponse | null;
  theme: ThemePreference;
  onChangeTheme: (next: ThemePreference) => void;
  onBackToStart: () => void;
  onOpenSecurity: () => void;
}

export function SettingsView({
  overview,
  llmStatus,
  theme,
  onChangeTheme,
  onBackToStart,
  onOpenSecurity,
}: SettingsViewProps) {
  return (
    <div className="tl-stack tl-view-enter">
      <PageHeader
        eyebrow="Local configuration & telemetry status"
        title="Settings"
        purpose="Sensors, theme and system status."
        nextLabel="Back to Start"
        onNext={onBackToStart}
      />

      <section className="tl-panel tl-stack">
        <h2 className="tl-h2">Theme preference</h2>
        <p className="tl-muted">
          Follows your OS setting by default, or pins Dark / Light mode from one shared token
          stylesheet.
        </p>
        <div className="tl-row" role="group" aria-label="Theme preference">
          {(["system", "dark", "light"] as const).map((opt) => (
            <TacticalButton
              key={opt}
              variant={theme === opt ? "primary" : "default"}
              aria-pressed={theme === opt}
              onClick={() => onChangeTheme(opt)}
            >
              {opt}
            </TacticalButton>
          ))}
        </div>
      </section>

      <section className="tl-panel tl-stack">
        <div className="tl-between">
          <h2 className="tl-h2">API keys, LLM &amp; system status</h2>
          <TacticalButton onClick={onOpenSecurity}>View Security &amp; budget</TacticalButton>
        </div>
        <div className="tl-row">
          <span className={`tl-badge ${overview?.llm_configured ? "tl-badge-green" : "tl-badge-teal"}`}>
            LLM provider: {llmStatus?.provider ?? overview?.llm_provider ?? "none"}
          </span>
          <span
            className={`tl-badge ${overview?.abuseipdb_configured ? "tl-badge-green" : "tl-badge-teal"}`}
          >
            AbuseIPDB key: {overview?.abuseipdb_configured ? "configured" : "not set"}
          </span>
          <span className="tl-badge">DB schema v{overview?.schema_version ?? 1}</span>
          <span className="tl-badge">
            Token guard: {overview?.token_protection_enabled ? "Enabled" : "Off (local demo)"}
          </span>
        </div>
        <p className="tl-muted">
          Keys are read strictly from server environment variables and are never exposed to the
          browser. Prototype: no user accounts, local or demo use only.
        </p>
      </section>

      <section className="tl-panel tl-stack">
        <h2 className="tl-h2">Connected sensors ({overview?.sensor_ids.length ?? 0})</h2>
        {overview && overview.sensor_ids.length > 0 ? (
          <div className="tl-row">
            {overview.sensor_ids.map((sid) => (
              <span key={sid} className="tl-badge tl-badge-green">
                {sid}
              </span>
            ))}
          </div>
        ) : (
          <p className="tl-muted">No sensor events ingested yet.</p>
        )}
      </section>
    </div>
  );
}
