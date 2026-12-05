import { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import type { Incident, ThemePreference } from "../types";

interface SelectedNode {
  id: string;
  kind: string;
  label: string;
}

function resolveDarkMode(theme: ThemePreference): boolean {
  if (theme === "dark") return true;
  if (theme === "light") return false;
  return typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function CampaignGraph({
  incident,
  theme = "dark",
}: {
  incident: Incident;
  theme?: ThemePreference;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [selected, setSelected] = useState<SelectedNode | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const isDark = resolveDarkMode(theme);
    const labelColor = isDark ? "#edf2ec" : "#101410";
    const labelBg = isDark ? "#0e110e" : "#f6f8f5";
    const edgeColor = isDark ? "#4a574a" : "#7e8b7d";
    const borderColor = isDark ? "#262c26" : "#93a18f";

    const elements: cytoscape.ElementDefinition[] = [];
    const added = new Set<string>();
    const cappedSessions = incident.session_ids.slice(0, 150);
    const cappedSet = new Set(cappedSessions);

    const addNode = (id: string, label: string, kind: string) => {
      if (added.has(id)) return;
      added.add(id);
      elements.push({ data: { id, label, kind } });
    };

    for (const sid of cappedSessions) {
      addNode(`sess:${sid}`, `Session ${sid}`, "session");
    }

    for (const ip of incident.source_ips) {
      addNode(`ip:${ip}`, ip, "ip");
      for (const sid of cappedSessions) {
        elements.push({
          data: { id: `edge:ip:${ip}:${sid}`, source: `ip:${ip}`, target: `sess:${sid}` },
        });
      }
    }

    for (const ind of incident.shared_indicators) {
      const indId = `ind:${ind.kind}:${ind.value}`;
      const shortVal = ind.value.length > 14 ? `${ind.value.slice(0, 14)}…` : ind.value;
      addNode(indId, `${ind.kind}: ${shortVal}`, "indicator");
      for (const sid of ind.session_ids) {
        if (!cappedSet.has(sid)) continue;
        elements.push({
          data: { id: `edge:ind:${indId}:${sid}`, source: indId, target: `sess:${sid}` },
        });
      }
    }

    const cy = cytoscape({
      container: el,
      elements,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "font-family": "monospace",
            "font-size": "10px",
            color: labelColor,
            "text-background-color": labelBg,
            "text-background-opacity": 0.92,
            "text-background-padding": "2px",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "background-color": "#3ad6c8",
            "border-width": 1,
            "border-color": borderColor,
            width: 22,
            height: 22,
          },
        },
        {
          selector: 'node[kind = "session"]',
          style: { "background-color": "#7be340", shape: "rectangle" },
        },
        {
          selector: 'node[kind = "indicator"]',
          style: { "background-color": "#f5b83d", shape: "diamond" },
        },
        {
          selector: 'node[kind = "ip"]',
          style: { "background-color": "#3ad6c8", shape: "ellipse" },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": edgeColor,
            "target-arrow-color": edgeColor,
            "curve-style": "bezier",
          },
        },
      ],
      layout: {
        name: "circle",
        animate: false,
        padding: 42,
        avoidOverlap: true,
        spacingFactor: 1.35,
      },
    });

    cy.on("tap", "node", (evt) => {
      const data = evt.target.data() as SelectedNode;
      setSelected({ id: data.id, kind: data.kind, label: data.label });
    });

    const ro =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
            cy.resize();
            cy.fit(undefined, 24);
          })
        : null;
    ro?.observe(el);

    return () => {
      ro?.disconnect();
      cy.destroy();
    };
  }, [incident, theme]);

  return (
    <div className="tl-stack">
      <div className="tl-between">
        <h3 className="tl-h3">Campaign correlation graph</h3>
        <span className="tl-mono-label">
          Green = session · Amber = strong indicator · Teal = source IP
          {incident.session_ids.length > 150
            ? ` · showing 150 of ${incident.session_ids.length} sessions`
            : ""}
        </span>
      </div>
      <div
        ref={containerRef}
        className="tl-graph-canvas"
        role="img"
        aria-label={`Campaign correlation graph for ${incident.id} showing ${incident.session_ids.length} sessions and ${incident.shared_indicators.length} shared indicators`}
      />
      {selected ? (
        <div className="tl-mono-label">
          Selected node [{selected.kind}]: {selected.label}
        </div>
      ) : (
        <div className="tl-mono-label">Click any node in the graph to inspect its identifier.</div>
      )}
    </div>
  );
}
