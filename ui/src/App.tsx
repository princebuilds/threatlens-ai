import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiError,
  api,
  clearStoredApiToken,
  getStoredApiToken,
  setStoredApiToken,
} from "./api/client";
import { EvaluationView } from "./components/EvaluationView";
import { EvidenceDrawer } from "./components/EvidenceDrawer";
import { GuideView } from "./components/GuideView";
import { IncidentDetailView } from "./components/IncidentDetailView";
import { IncidentListView } from "./components/IncidentListView";
import { OverviewView } from "./components/OverviewView";
import { SecurityView } from "./components/SecurityView";
import { SettingsView } from "./components/SettingsView";
import { TacticalButton } from "./components/TacticalButton";
import type {
  EvaluationResponse,
  EvidenceRecord,
  GuideProgress,
  Incident,
  InjectionReportResponse,
  LlmStatusResponse,
  OverviewData,
  RejectionItem,
  ThemePreference,
  TimelineEvent,
  ViewName,
} from "./types";

const VISITED_KEY = "tl_has_visited";
const PROGRESS_KEY = "tl_guide_progress";

const EMPTY_PROGRESS: GuideProgress = {
  dataLoaded: false,
  openedIncident: false,
  openedEvidence: false,
  recordedDecision: false,
  exportedStix: false,
};

function readInitialView(): ViewName {
  try {
    const visited = localStorage.getItem(VISITED_KEY);
    if (!visited) {
      localStorage.setItem(VISITED_KEY, "1");
      return "guide";
    }
    return "overview";
  } catch {
    return "guide";
  }
}

function readProgress(): GuideProgress {
  try {
    const raw = localStorage.getItem(PROGRESS_KEY);
    if (!raw) return { ...EMPTY_PROGRESS };
    const parsed = JSON.parse(raw) as Partial<GuideProgress>;
    return {
      dataLoaded: Boolean(parsed.dataLoaded),
      openedIncident: Boolean(parsed.openedIncident),
      openedEvidence: Boolean(parsed.openedEvidence),
      recordedDecision: Boolean(parsed.recordedDecision),
      exportedStix: Boolean(parsed.exportedStix),
    };
  } catch {
    return { ...EMPTY_PROGRESS };
  }
}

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
  const [view, setView] = useState<ViewName>(readInitialView);
  const [theme, setTheme] = useState<ThemePreference>(readInitialTheme);
  const [progress, setProgress] = useState<GuideProgress>(readProgress);
  const [initialLoading, setInitialLoading] = useState(true);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [rejections, setRejections] = useState<RejectionItem[]>([]);
  const [evaluationData, setEvaluationData] = useState<EvaluationResponse | null>(null);
  const [evaluationError, setEvaluationError] = useState<string | null>(null);
  const [llmStatus, setLlmStatus] = useState<LlmStatusResponse | null>(null);
  const [injectionReport, setInjectionReport] = useState<InjectionReportResponse | null>(null);
  const [securityError, setSecurityError] = useState<string | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [detailFocusTarget, setDetailFocusTarget] = useState<
    "investigate" | "evidence" | "decision" | null
  >(null);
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

  const updateProgress = useCallback((patch: Partial<GuideProgress>) => {
    setProgress((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(PROGRESS_KEY, JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  const resetProgress = useCallback(() => {
    const clean = { ...EMPTY_PROGRESS };
    setProgress(clean);
    try {
      localStorage.setItem(PROGRESS_KEY, JSON.stringify(clean));
    } catch {
      // ignore storage errors
    }
  }, []);

  const handleApiFailure = useCallback((err: unknown, fallback: string) => {
    if (err instanceof ApiError && err.status === 401) {
      setAuthRequired(true);
    }
    setErrorMsg(formatError(err, fallback));
  }, []);

  const refreshSecurityAndEval = useCallback(async () => {
    try {
      const [evRes, llmRes, injRes] = await Promise.all([
        api.getEvaluation(),
        api.getLlmStatus(),
        api.getInjectionReport(),
      ]);
      setEvaluationData(evRes);
      setEvaluationError(null);
      setLlmStatus(llmRes);
      setInjectionReport(injRes);
      setSecurityError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true);
      }
      const msg = formatError(err, "Failed to load evaluation or security telemetry");
      setEvaluationError(msg);
      setSecurityError(msg);
    }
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
      await refreshSecurityAndEval();
    } catch (err) {
      handleApiFailure(err, "Failed to load data");
    } finally {
      setInitialLoading(false);
    }
  }, [handleApiFailure, refreshSecurityAndEval]);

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
      guide: "Guide",
      overview: "Start",
      incidents: "Incident queue",
      detail: selectedIncidentId ? `Incident ${selectedIncidentId}` : "Incident Detail",
      evaluation: "Evaluation",
      security: "Security",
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

  const openEvidence = async (eventId: string) => {
    setDrawerEventId(eventId);
    setDrawerRecord(null);
    setDrawerError(null);
    setDrawerLoading(true);
    updateProgress({ openedEvidence: true });
    try {
      const rec = await api.getEvent(eventId);
      setDrawerRecord(rec);
    } catch (err) {
      setDrawerError(formatError(err, "Failed to load event evidence"));
    } finally {
      setDrawerLoading(false);
    }
  };

  const openIncident = async (
    incId: string,
    target: "investigate" | "evidence" | "decision" = "investigate"
  ) => {
    setSelectedIncidentId(incId);
    setDetailFocusTarget(target);
    setView("detail");
    updateProgress({ openedIncident: true });
    try {
      const tl = await api.getTimeline(incId);
      setTimeline(tl.events);
      if (target === "evidence") {
        const inc = incidents.find((i) => i.id === incId);
        const firstEid =
          inc?.report.findings.flatMap((f) => f.evidence_ids)[0] ?? tl.events[0]?.event_id;
        if (firstEid) {
          void openEvidence(firstEid);
        }
      }
    } catch (err) {
      handleApiFailure(err, "Failed to load timeline");
    }
  };

  const handleOpenTopIncident = (target: "investigate" | "evidence" | "decision") => {
    const top = incidents[0];
    if (!top) {
      setView("incidents");
      return;
    }
    void openIncident(top.id, target);
  };

  const handleLoadSynthetic = async () => {
    setBusy(true);
    try {
      const res = await api.loadSyntheticDemo();
      updateProgress({ dataLoaded: true });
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
      if (res.new_events > 0) {
        updateProgress({ dataLoaded: true });
      }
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
      updateProgress({ recordedDecision: true });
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
      updateProgress({ exportedStix: true });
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
  const dataMode = overview?.data_mode ?? "EMPTY";
  const bannerLabel =
    dataMode === "SYNTHETIC"
      ? "SYNTHETIC DEMO"
      : dataMode === "REAL"
        ? "REAL DATA"
        : dataMode === "MIXED"
          ? "MIXED (SYNTHETIC + REAL)"
          : "NO DATA YET";
  const providerName = llmStatus?.provider ?? overview?.llm_provider ?? "none";
  const budgetText = llmStatus
    ? `${llmStatus.requests_used}/${llmStatus.daily_max_requests} req · ${llmStatus.fallback_count} fallback`
    : overview?.llm_budget
      ? `${overview.llm_budget.requests_used}/${overview.llm_budget.daily_max_requests} req`
      : "fallback";

  return (
    <>
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to content
      </a>

      <header className="tl-topbar">
        <div className="tl-brand-cluster">
          <span className="tl-brand-title">THREATLENS AI</span>
          <span
            className={`tl-badge ${errorMsg ? "tl-badge-red" : "tl-badge-green"}`}
            aria-label="System status chip"
          >
            {errorMsg ? "API error" : "API ok"} · LLM: {providerName} · {budgetText}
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
        </div>
      </header>

      <div className="tl-context-banner" role="region" aria-label="Data mode and prototype notice">
        <div className="tl-row">
          <span
            className={`tl-badge ${
              dataMode === "SYNTHETIC"
                ? "tl-badge-amber"
                : dataMode === "REAL"
                  ? "tl-badge-green"
                  : dataMode === "MIXED"
                    ? "tl-badge-red"
                    : "tl-badge-teal"
            }`}
          >
            {bannerLabel}
          </span>
          <span className="tl-mono-label">
            Last ingest: {overview?.last_ingest_at ?? "none yet"}
          </span>
        </div>
        <span className="tl-mono-label">Prototype. No user accounts. Local or demo use only.</span>
      </div>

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
            <div role="alert" className="tl-panel tl-between tl-error-banner">
              <div className="tl-stack" style={{ gap: "4px" }}>
                <strong className="tl-mono-label" style={{ color: "var(--status-red)" }}>
                  Request could not complete
                </strong>
                <span>{errorMsg}</span>
              </div>
              <TacticalButton onClick={() => void refreshAll()}>Retry</TacticalButton>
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

          {!authRequired && view === "guide" ? (
            <GuideView
              progress={progress}
              hasIncidents={incidents.length > 0}
              onResetProgress={resetProgress}
              onGoStart={() => setView("overview")}
              onGoQueue={() => setView("incidents")}
              onOpenTopIncident={handleOpenTopIncident}
              onOpenEvaluation={() => setView("evaluation")}
            />
          ) : null}

          {!authRequired && view === "overview" ? (
            <OverviewView
              overview={overview}
              rejections={rejections}
              loading={initialLoading}
              onLoadSynthetic={handleLoadSynthetic}
              onIngestRaw={handleIngestRaw}
              onOpenIncidents={() => setView("incidents")}
              onOpenGuide={() => setView("guide")}
              busy={busy}
            />
          ) : null}

          {!authRequired && view === "incidents" ? (
            <IncidentListView
              incidents={incidents}
              loading={initialLoading}
              busy={busy}
              onSelectIncident={(id) => void openIncident(id, "investigate")}
              onLoadSynthetic={handleLoadSynthetic}
              onOpenGuide={() => setView("guide")}
            />
          ) : null}

          {!authRequired && view === "detail" && selectedIncident ? (
            <IncidentDetailView
              incident={selectedIncident}
              timeline={timeline}
              theme={theme}
              focusTarget={detailFocusTarget}
              onBack={() => setView("incidents")}
              onInspectEvent={(eid) => void openEvidence(eid)}
              onSubmitDecision={handleDecision}
              onDownloadStix={handleDownloadStix}
              busy={busy}
            />
          ) : null}

          {!authRequired && view === "evaluation" ? (
            <EvaluationView
              data={evaluationData}
              loading={initialLoading}
              error={evaluationError}
              onRetry={() => void refreshSecurityAndEval()}
              onOpenSecurity={() => setView("security")}
            />
          ) : null}

          {!authRequired && view === "security" ? (
            <SecurityView
              llmStatus={llmStatus}
              injectionReport={injectionReport}
              loading={initialLoading}
              error={securityError}
              onRetry={() => void refreshSecurityAndEval()}
              onOpenEvaluation={() => setView("evaluation")}
            />
          ) : null}

          {!authRequired && view === "settings" ? (
            <SettingsView
              overview={overview}
              llmStatus={llmStatus}
              theme={theme}
              onChangeTheme={changeTheme}
              onBackToStart={() => setView("overview")}
              onOpenSecurity={() => setView("security")}
            />
          ) : null}
        </main>

        <nav className="tl-rail" aria-label="Primary">
          <button
            type="button"
            className="tl-rail-btn"
            aria-current={view === "guide" ? "page" : undefined}
            onClick={() => setView("guide")}
          >
            Guide
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-current={view === "overview" ? "page" : undefined}
            onClick={() => setView("overview")}
          >
            Start
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-current={view === "incidents" || view === "detail" ? "page" : undefined}
            onClick={() => setView("incidents")}
          >
            Incident queue
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-current={view === "evaluation" ? "page" : undefined}
            onClick={() => setView("evaluation")}
          >
            Evaluation
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-current={view === "security" ? "page" : undefined}
            onClick={() => setView("security")}
          >
            Security
          </button>
          <button
            type="button"
            className="tl-rail-btn"
            aria-current={view === "settings" ? "page" : undefined}
            onClick={() => setView("settings")}
          >
            Settings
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
