import { useMemo, useState } from "react";
import type { Incident } from "../types";
import { EmptyStatePanel, PageHeader, SkeletonRows } from "./PageHeader";
import { InjectionBadge, ModeBadge, ReviewBadge, RiskBadge } from "./StatusBadges";
import { TacticalButton } from "./TacticalButton";

type KindFilter = "all" | "campaign" | "pending" | "injection";
type RiskFilter = "all" | "High" | "Medium" | "Low";
type ReviewFilter = "all" | "pending" | "escalate" | "monitor" | "dismiss";
type SortOrder = "risk_desc" | "risk_asc" | "newest" | "oldest";

const PAGE_SIZE = 25;

export function escapeCsvCell(raw: unknown): string {
  const s = String(raw ?? "");
  const trimmedStart = s.replace(/^[\s\uFEFF\xA0]+/, "");
  const needsFormulaGuard =
    /^[=+\-@\t\r]/.test(s) || /^[=+\-@\t\r]/.test(trimmedStart);
  const safe = needsFormulaGuard ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function buildIncidentsCsv(incidents: Incident[]): string {
  const headers = [
    "incident_id",
    "type",
    "risk_score",
    "risk_label",
    "review",
    "sessions",
    "source_ips",
    "attck_techniques",
    "summary",
    "first_seen",
    "last_seen",
  ];
  const rows = incidents.map((inc) => {
    const attacks = Array.from(new Set(inc.rule_hits.map((h) => h.attack_id))).join(";");
    return [
      escapeCsvCell(inc.id),
      escapeCsvCell(inc.type),
      escapeCsvCell(inc.risk.score),
      escapeCsvCell(inc.risk.label),
      escapeCsvCell(inc.review),
      escapeCsvCell(inc.session_ids.join(";")),
      escapeCsvCell(inc.source_ips.join(";")),
      escapeCsvCell(attacks),
      escapeCsvCell(inc.report.summary),
      escapeCsvCell(inc.first_seen),
      escapeCsvCell(inc.last_seen),
    ].join(",");
  });
  return [headers.join(","), ...rows].join("\r\n");
}

interface IncidentListViewProps {
  incidents: Incident[];
  loading: boolean;
  busy: boolean;
  onSelectIncident: (incId: string) => void;
  onLoadSynthetic: () => Promise<void>;
  onOpenGuide: () => void;
}

export function IncidentListView({
  incidents,
  loading,
  busy,
  onSelectIncident,
  onLoadSynthetic,
  onOpenGuide,
}: IncidentListViewProps) {
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [reviewFilter, setReviewFilter] = useState<ReviewFilter>("all");
  const [sortOrder, setSortOrder] = useState<SortOrder>("risk_desc");
  const [searchQuery, setSearchQuery] = useState("");
  const [page, setPage] = useState(1);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = incidents.filter((inc) => {
      if (kindFilter === "campaign" && inc.type !== "campaign") return false;
      if (kindFilter === "pending" && inc.review !== "pending") return false;
      if (kindFilter === "injection" && (inc.flags?.length ?? 0) === 0) return false;
      if (riskFilter !== "all" && inc.risk.label !== riskFilter) return false;
      if (reviewFilter !== "all" && inc.review !== reviewFilter) return false;
      if (q) {
        const hay = [
          inc.id,
          ...inc.source_ips,
          ...inc.session_ids,
          ...inc.iocs.map((i) => i.value),
          ...inc.shared_indicators.map((s) => s.value),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortOrder === "risk_asc") return a.risk.score - b.risk.score;
      if (sortOrder === "newest") return b.last_seen.localeCompare(a.last_seen);
      if (sortOrder === "oldest") return a.first_seen.localeCompare(b.first_seen);
      return b.risk.score - a.risk.score;
    });
  }, [incidents, kindFilter, riskFilter, reviewFilter, sortOrder, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);
  const topIncident = pageItems[0] ?? filtered[0] ?? null;

  const handleExportCsv = () => {
    const csv = buildIncidentsCsv(filtered);
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "threatlens-incidents.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="tl-stack tl-view-enter">
      <PageHeader
        eyebrow="Risk-sorted incident queue"
        title={`Incident queue (${filtered.length})`}
        purpose="Everything that needs a decision, highest risk first."
        nextLabel={topIncident ? `Open top incident (${topIncident.id})` : "Open Start to load data"}
        onNext={() => {
          if (topIncident) {
            onSelectIncident(topIncident.id);
          } else {
            onOpenGuide();
          }
        }}
        action={
          <TacticalButton
            variant="teal"
            disabled={filtered.length === 0}
            onClick={handleExportCsv}
          >
            Export CSV ({filtered.length})
          </TacticalButton>
        }
      />

      {loading && incidents.length === 0 ? (
        <SkeletonRows count={4} />
      ) : incidents.length === 0 ? (
        <EmptyStatePanel
          busy={busy}
          onLoadSynthetic={() => void onLoadSynthetic()}
          onOpenGuide={onOpenGuide}
        />
      ) : (
        <>
          <section className="tl-panel tl-stack" aria-label="Search and filters">
            <search>
              <div className="tl-filter-grid">
                <div className="tl-stack">
                  <label htmlFor="queue-search" className="tl-mono-label">
                    Search ID, IP, session, or SHA-256 hash
                  </label>
                  <input
                    id="queue-search"
                    type="search"
                    className="tl-input"
                    placeholder="e.g. CAMP-, 192.0.2., sha256..."
                    value={searchQuery}
                    onChange={(e) => {
                      setSearchQuery(e.target.value);
                      setPage(1);
                    }}
                  />
                </div>

                <div className="tl-stack">
                  <label htmlFor="queue-risk-filter" className="tl-mono-label">
                    Risk level
                  </label>
                  <select
                    id="queue-risk-filter"
                    className="tl-select"
                    value={riskFilter}
                    onChange={(e) => {
                      setRiskFilter(e.target.value as RiskFilter);
                      setPage(1);
                    }}
                  >
                    <option value="all">All risks</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>

                <div className="tl-stack">
                  <label htmlFor="queue-review-filter" className="tl-mono-label">
                    Review status
                  </label>
                  <select
                    id="queue-review-filter"
                    className="tl-select"
                    value={reviewFilter}
                    onChange={(e) => {
                      setReviewFilter(e.target.value as ReviewFilter);
                      setPage(1);
                    }}
                  >
                    <option value="all">All decisions</option>
                    <option value="pending">Pending</option>
                    <option value="escalate">Escalate</option>
                    <option value="monitor">Monitor</option>
                    <option value="dismiss">Dismiss</option>
                  </select>
                </div>

                <div className="tl-stack">
                  <label htmlFor="queue-sort" className="tl-mono-label">
                    Sort order
                  </label>
                  <select
                    id="queue-sort"
                    className="tl-select"
                    value={sortOrder}
                    onChange={(e) => {
                      setSortOrder(e.target.value as SortOrder);
                      setPage(1);
                    }}
                  >
                    <option value="risk_desc">Risk: high to low</option>
                    <option value="risk_asc">Risk: low to high</option>
                    <option value="newest">Last seen: newest</option>
                    <option value="oldest">First seen: oldest</option>
                  </select>
                </div>
              </div>
            </search>

            <div className="tl-nav-tabs" role="group" aria-label="Quick incident filters">
              {(
                [
                  ["all", "All"],
                  ["campaign", "Campaigns"],
                  ["pending", "Pending review"],
                  ["injection", "Hostile text found"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className="tl-tab"
                  aria-pressed={kindFilter === key}
                  onClick={() => {
                    setKindFilter(key);
                    setPage(1);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
          </section>

          {pageItems.length === 0 ? (
            <div className="tl-panel tl-stack">
              <p className="tl-muted">No incidents match your current search or filter settings.</p>
              <div>
                <TacticalButton
                  onClick={() => {
                    setKindFilter("all");
                    setRiskFilter("all");
                    setReviewFilter("all");
                    setSearchQuery("");
                    setPage(1);
                  }}
                >
                  Reset filters
                </TacticalButton>
              </div>
            </div>
          ) : (
            <ul className="tl-incident-list">
              {pageItems.map((inc) => {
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

          <div className="tl-panel tl-between">
            <span className="tl-mono-label">
              Page {safePage} of {totalPages} ({filtered.length} matching · 25 per page)
            </span>
            <div className="tl-row">
              <TacticalButton
                disabled={safePage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous page
              </TacticalButton>
              <TacticalButton
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              >
                Next page
              </TacticalButton>
            </div>
          </div>
        </>
      )}

      <div className="tl-panel tl-row">
        <RiskBadge label="High" score={80} />
        <span className="tl-muted">
          Risk scores and hostile-text flags are computed strictly by Python code and never modified
          by an LLM.
        </span>
      </div>
    </div>
  );
}
