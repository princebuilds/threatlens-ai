import type {
  EvidenceRecord,
  Incident,
  IngestSummary,
  OverviewData,
  RejectionItem,
  TimelineEvent,
} from "../types";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`HTTP ${res.status}: ${text.slice(0, 200)}`);
  }
  return (await res.json()) as T;
}

export const api = {
  getOverview: () => requestJson<OverviewData>("/overview"),
  getIncidents: () => requestJson<Incident[]>("/incidents"),
  getIncident: (id: string) => requestJson<Incident>(`/incidents/${encodeURIComponent(id)}`),
  getTimeline: (id: string) =>
    requestJson<{ incident_id: string; events: TimelineEvent[] }>(
      `/incidents/${encodeURIComponent(id)}/timeline`
    ),
  getEvent: (eventId: string) =>
    requestJson<EvidenceRecord>(`/events/${encodeURIComponent(eventId)}`),
  getRejections: (limit = 25) => requestJson<RejectionItem[]>(`/ingest/rejections?limit=${limit}`),
  loadSyntheticDemo: () =>
    requestJson<{ dataset_label: string; new_events: number; duplicate_events: number }>(
      "/demo/load-synthetic",
      { method: "POST" }
    ),
  ingestCowrie: (body: string, sensorId = "sensor-01") =>
    requestJson<IngestSummary>(`/ingest/cowrie?sensor_id=${encodeURIComponent(sensorId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-ndjson" },
      body,
    }),
  submitReview: (id: string, decision: "dismiss" | "monitor" | "escalate", note: string) =>
    requestJson<{ ok: boolean }>(`/incidents/${encodeURIComponent(id)}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision, note }),
    }),
  getStixText: async (id: string): Promise<string> => {
    const res = await fetch(`/incidents/${encodeURIComponent(id)}/stix`);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return res.text();
  },
};
