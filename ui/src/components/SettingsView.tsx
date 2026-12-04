import type { OverviewData, ThemePreference } from "../types";
import { TacticalButton } from "./TacticalButton";

interface SettingsViewProps {
  overview: OverviewData | null;
  theme: ThemePreference;
  onChangeTheme: (next: ThemePreference) => void;
}

export function SettingsView({ overview, theme, onChangeTheme }: SettingsViewProps) {
  return (
    <div className="tl-stack tl-view-enter">
      <div>
        <div className="tl-mono-label">Local configuration &amp; telemetry status</div>
        <h1 className="tl-h1">Settings &amp; sensors</h1>
      </div>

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
        <h2 className="tl-h2">API keys &amp; provider state</h2>
        <div className="tl-row">
          <span className={`tl-badge ${overview?.llm_configured ? "tl-badge-green" : "tl-badge-teal"}`}>
            LLM key: {overview?.llm_configured ? "configured" : "not set (deterministic fallback)"}
          </span>
          <span
            className={`tl-badge ${overview?.abuseipdb_configured ? "tl-badge-green" : "tl-badge-teal"}`}
          >
            AbuseIPDB key: {overview?.abuseipdb_configured ? "configured" : "not set"}
          </span>
          <span className="tl-badge">DB schema v{overview?.schema_version ?? 1}</span>
        </div>
        <p className="tl-muted">
          Keys are read strictly from server environment variables and are never exposed to the
          browser.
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

      <section className="tl-panel tl-stack">
        <h2 className="tl-h2">Multi-tenant auth &amp; API key issuance (Phase P2)</h2>
        <div className="tl-badge tl-badge-amber">Phase P2 disabled (local single-tenant mode)</div>
        <p className="tl-muted">
          Multi-tenant login, RBAC roles, and server-side API key management are scheduled in Phase
          P2 and are currently disabled on this instance.
        </p>
      </section>
    </div>
  );
}
