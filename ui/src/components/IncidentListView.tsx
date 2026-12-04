import { useState } from "react";
import type { Incident } from "../types";
import { InjectionBadge, ModeBadge, ReviewBadge, RiskBadge } from "./StatusBadges";

type FilterKind = "all" | "campaign" | "pending" | "injection";

interface IncidentListViewProps {
  incidents: Incident[];
  onSelectIncident: (incId: string) => void;
}

export function IncidentListView({ incidents, onSelectIncident }: IncidentListViewProps) {
  const [filter, setFilter] = useState<FilterKind>("all");

  const filtered = incidents.filter((inc) => {
    if (filter === "campaign") return inc.type === "campaign";
    if (filter === "pending") return inc.review === "pending";
    if (filter === "injection") return (inc.flags?.length ?? 0) > 0;
    return true;
  });

  return (
    <div className="tl-stack tl-view-enter">
      <div className="tl-between">
        <div>
          <div className="tl-mono-label">Risk-sorted incident queue</div>
          <h1 className="tl-h1">Incidents ({filtered.length})</h1>
        </div>
        <div className="tl-nav-tabs" role="group" aria-label="Filter incidents">
          {(
            [
              ["all", "All"],
              ["campaign", "Campaigns"],
              ["pending", "Pending review"],
              ["injection", "Injection flagged"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className="tl-tab"
              aria-pressed={filter === key}
              onClick={() => setFilter(key)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="tl-panel">
          <p className="tl-muted">
            No incidents match this view. Load the SYNTHETIC demo or ingest Cowrie logs from
            Overview.
          </p>
        </div>
      ) : (
        <ul className="tl-incident-list">
          {filtered.map((inc) => {
            const attacks = Array.from(new Set(inc.rule_hits.map((h) => h.attack_id)));
            return (
              <li key={inc.id}>
                <button
                  type="button"
                  className="tl-incident-row"
                  onClick={() => onSelectIncident(inc.id)}
                >
                  <div className="tl-risk-box">
                    <div className="tl-mono-label">Risk</div>
                    <strong>{inc.risk.score}</strong>
                  </div>

                  <div className="tl-stack">
                    <div className="tl-row">
                      <strong>{inc.id}</strong>
                      <span className="tl-mono-label">
                        {inc.type === "campaign" ? "Campaign" : "Single session"} ·{" "}
                        {inc.session_ids.length} session(s) · {inc.source_ips.join(", ")}
                      </span>
                    </div>
                    <div className="tl-row">
                      <ModeBadge incident={inc} />
                      <InjectionBadge incident={inc} />
                      <ReviewBadge review={inc.review} />
                      {attacks.map((att) => (
                        <span key={att} className="tl-badge">
                          {att}
                        </span>
                      ))}
                    </div>
                  </div>

                  <span className="tl-mono-label">Inspect →</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}

      <div className="tl-panel tl-row">
        <RiskBadge label="High" score={80} />
        <span className="tl-muted">
          Risk scores and injection flags are computed strictly by code and never modified by an
          LLM.
        </span>
      </div>
    </div>
  );
}
