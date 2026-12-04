import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiError,
  api,
  clearStoredApiToken,
  getStoredApiToken,
  setStoredApiToken,
} from "./api/client";
import { EvidenceDrawer } from "./components/EvidenceDrawer";
import { IncidentDetailView } from "./components/IncidentDetailView";
import { IncidentListView } from "./components/IncidentListView";
import { OverviewView } from "./components/OverviewView";
import { SettingsView } from "./components/SettingsView";
import { TacticalButton } from "./components/TacticalButton";
import type {
  EvidenceRecord,
  Incident,
  OverviewData,
  RejectionItem,
  ThemePreference,
  TimelineEvent,
  ViewName,
} from "./types";

function readInitialTheme(): ThemePreference {
  try {
    const saved = localStorage.getItem("color-scheme");
    if (saved === "light" || saved === "dark" || saved === "system") return saved;
  } catch {
    // ignore storage errors
  }
  return "dark";
}

function applyThemeMeta(pref: ThemePreference): void {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", pref === "system" ? "light dark" : pref);
  }
}

function formatError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    return err.requestId ? `${err.message} (request_id: ${err.requestId})` : err.message;
  }
  return err instanceof Error ? err.message : fallback;
}

export function App() {
  const [view, setView] = useState<ViewName>("overview");
  const [theme, setTheme] = useState<ThemePreference>(readInitialTheme);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [rejections, setRejections] = useState<RejectionItem[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [drawerEventId, setDrawerEventId] = useState<string | null>(null);
  const [drawerRecord, setDrawerRecord] = useState<EvidenceRecord | null>(null);
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [hasSessionToken, setHasSessionToken] = useState(() => Boolean(getStoredApiToken()));

  const handleApiFailure = useCallback((err: unknown, fallback: string) => {
    if (err instanceof ApiError && err.status === 401) {
      setAuthRequired(true);
    }
    setErrorMsg(formatError(err, fallback));
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [ov, incs, rejs] = await Promise.all([
        api.getOverview(),
        api.getIncidents(),
        api.getRejections(),
      ]);
      setOverview(ov);
      setIncidents(incs);
      setRejections(rejs);
      setAuthRequired(false);
      setErrorMsg(null);
    } catch (err) {
      handleApiFailure(err, "Failed to load data");
    }
  }, [handleApiFailure]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    applyThemeMeta(theme);
    const onStorage = (e: StorageEvent) => {
      if (e.key !== "color-scheme") return;
      const next = e.newValue === "light" || e.newValue === "dark" ? e.newValue : "system";
      setTheme(next);
      applyThemeMeta(next);
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [theme]);

  useEffect(() => {
    const labelMap: Record<ViewName, string> = {
      overview: "Overview",
      incidents: "Incidents",
      detail: selectedIncidentId ? `Incident ${selectedIncidentId}` : "Incident Detail",
      settings: "Settings",
    };
    document.title = `${labelMap[view]} | ThreatLens AI`;
  }, [view, selectedIncidentId]);

  const changeTheme = (next: ThemePreference) => {
    setTheme(next);
    applyThemeMeta(next);
    try {
      localStorage.setItem("color-scheme", next);
    } catch {
      // ignore storage errors
    }
  };

  const handleTokenSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = tokenInput.trim();
    if (!cleaned) return;
    setStoredApiToken(cleaned);
    setHasSessionToken(true);
    setTokenInput("");
    await refreshAll();
  };

  const handleClearToken = async () => {
    clearStoredApiToken();
    setHasSessionToken(false);
    await refreshAll();
  };

  const openIncident = async (incId: string) => {
    setSelectedIncidentId(incId);
    setView("detail");
    try {
      const tl = await api.getTimeline(incId);
      setTimeline(tl.events);
    } catch (err) {
      handleApiFailure(err, "Failed to load timeline");
    }
  };

  const openEvidence = async (eventId: string) => {
    setDrawerEventId(eventId);
    setDrawerRecord(null);
    setDrawerError(null);
    setDrawerLoading(true);
    try {
      const rec = await api.getEvent(eventId);
      setDrawerRecord(rec);
    } catch (err) {
      setDrawerError(formatError(err, "Failed to load event evidence"));
    } finally {
      setDrawerLoading(false);
    }
  };

  const handleLoadSynthetic = async () => {
    setBusy(true);
    try {
      const res = await api.loadSyntheticDemo();
      await refreshAll();
      setStatusMsg(
        `Loaded ${res.dataset_label} sample: ${res.new_events} new, ${res.duplicate_events} duplicate.`
      );
    } catch (err) {
      handleApiFailure(err, "Demo load failed");
    } finally {
      setBusy(false);
    }
  };

  const handleIngestRaw = async (rawText: string, sensorId: string) => {
    setBusy(true);
    try {
      const res = await api.ingestCowrie(rawText, sensorId);
      await refreshAll();
      setStatusMsg(
        `Ingest complete: ${res.new_events} new, ${res.duplicate_events} duplicate, ${res.malformed_lines} malformed, ${res.rejected_events} rejected.`
      );
    } catch (err) {
      handleApiFailure(err, "Ingest failed");
    } finally {
      setBusy(false);
    }
  };

  const handleDecision = async (decision: "dismiss" | "monitor" | "escalate", note: string) => {
    if (!selectedIncidentId) return;
    setBusy(true);
    try {
      await api.submitReview(selectedIncidentId, decision, note);
      await refreshAll();
      setStatusMsg(`Recorded analyst decision "${decision}" for ${selectedIncidentId}.`);
    } catch (err) {
      handleApiFailure(err, "Decision failed");
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadStix = async () => {
    if (!selectedIncidentId) return;
    setBusy(true);
    try {
      const stix = await api.getStixText(selectedIncidentId);
      const blob = new Blob([stix], { type: "application/stix+json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${selectedIncidentId}.stix.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatusMsg(`Exported STIX 2.1 bundle for ${selectedIncidentId}.`);
    } catch (err) {
      handleApiFailure(err, "STIX export failed");
    } finally {
      setBusy(false);
    }
  };

  const selectedIncident = incidents.find((i) => i.id === selectedIncidentId) ?? null;

  return (
    <>
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to content
      </a>

      <header className="tl-topbar">
        <div className="tl-brand-cluster">
          <span className="tl-brand-title">THREATLENS AI</span>
          <span className="tl-mono-label">· {view.toUpperCase()}</span>
          <span className="tl-badge tl-badge-teal">
            {overview?.llm_configured ? "LLM mode" : "No LLM key"}
          </span>
          {authRequired ? (
            <span className="tl-badge tl-badge-amber">Locked (Bearer token required)</span>
          ) : hasSessionToken ? (
            <TacticalButton onClick={() => void handleClearToken()}>Clear token</TacticalButton>
          ) : null}
        </div>

        <div className="tl-topbar-actions">
          <TacticalButton
            onClick={() => changeTheme(theme === "light" ? "dark" : "light")}
            aria-label={`Switch color theme (current: ${theme})`}
          >
            Theme: {theme}
          </TacticalButton>
          <TacticalButton variant="primary" pixelTrail disabled={busy} onClick={handleLoadSynthetic}>
            Load demo
          </TacticalButton>
        </div>
      </header>

      <div className="tl-shell">
        <main id="main-content" className="tl-main" tabIndex={-1}>
          <div aria-live="polite" aria-atomic="true">
            {statusMsg ? (
              <div className="tl-panel tl-between">
                <span className="tl-mono-label">{statusMsg}</span>
                <TacticalButton onClick={() => setStatusMsg("")}>Dismiss</TacticalButton>
              </div>
            ) : null}
          </div>

          {errorMsg ? (
            <div role="alert" className="tl-panel tl-badge-red">
              {errorMsg}
            </div>
          ) : null}

          {authRequired ? (
            <section className="tl-panel tl-stack" aria-labelledby="token-prompt-title">
              <div className="tl-mono-label">API token protection enabled (TL_API_TOKEN)</div>
              <h1 id="token-prompt-title" className="tl-h2">
                Enter Bearer API token
              </h1>
              <p className="tl-muted">
                This token is stored only in browser <code>sessionStorage</code> for the current tab
                session.
              </p>
              <form className="tl-stack" onSubmit={(e) => void handleTokenSubmit(e)}>
                <label htmlFor="api-token-input" className="tl-mono-label">
                  API Token
                </label>
                <input
                  id="api-token-input"
                  type="password"
                  className="tl-input"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Enter TL_API_TOKEN"
                  required
                />
                <div className="tl-row">
                  <button type="submit" className="tl-btn tl-btn-primary">
                    Unlock API
                  </button>
                </div>
              </form>
            </section>
          ) : null}

          {!authRequired && view === "overview" ? (
            <OverviewView
              overview={overview}
              rejections={rejections}
              onLoadSynthetic={handleLoadSynthetic}
              onIngestRaw={handleIngestRaw}
              onOpenIncidents={() => setView("incidents")}
              busy={busy}
            />
          ) : null}

          {!authRequired && view === "incidents" ? (
            <IncidentListView incidents={incidents} onSelectIncident={(id) => void openIncident(id)} />
          ) : null}

          {!authRequired && view === "detail" && selectedIncident ? (
            <IncidentDetailView
              incident={selectedIncident}
              timeline={timeline}
              theme={theme}
              onBack={() => setView("incidents")}
              onInspectEvent={(eid) => void openEvidence(eid)}
              onSubmitDecision={handleDecision}
              onDownloadStix={handleDownloadStix}
              busy={busy}
            />
          ) : null}

          {!authRequired && view === "settings" ? (
            <SettingsView overview={overview} theme={theme} onChangeTheme={changeTheme} />
          ) : null}
        </main>

        <nav className="tl-rail" aria-label="Primary">
          <button
            type="button"
            className="tl-rail-btn"
            aria-label="Overview"
            aria-current={view === "overview" ? "page" : undefined}
            onClick={() => setView("overview")}
          >
            OV
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-label="Incidents"
            aria-current={view === "incidents" || view === "detail" ? "page" : undefined}
            onClick={() => setView("incidents")}
          >
            IN
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-label="Settings"
            aria-current={view === "settings" ? "page" : undefined}
            onClick={() => setView("settings")}
          >
            CFG
          </button>
        </nav>
      </div>

      <EvidenceDrawer
        eventId={drawerEventId}
        record={drawerRecord}
        loading={drawerLoading}
        error={drawerError}
        onClose={() => {
          setDrawerEventId(null);
          setDrawerRecord(null);
          setDrawerError(null);
        }}
      />
    </>
  );
}
