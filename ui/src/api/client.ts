import type {
  EvaluationResponse,
  EvidenceRecord,
  Incident,
  IngestSummary,
  InjectionReportResponse,
  LlmStatusResponse,
  OverviewData,
  RejectionItem,
  TimelineEvent,
} from "../types";

const TOKEN_STORAGE_KEY = "tl_api_token";

export class ApiError extends Error {
  status: number;
  errorCode: string;
  requestId: string | null;

  constructor(status: number, errorCode: string, message: string, requestId: string | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.requestId = requestId;
  }
}

export function getStoredApiToken(): string {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setStoredApiToken(token: string): void {
  try {
    const trimmed = token.trim();
    if (trimmed) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage restrictions
  }
}

export function clearStoredApiToken(): void {
  try {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // ignore storage restrictions
  }
}

function authHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra);
  const token = getStoredApiToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return headers;
}

async function parseError(res: Response): Promise<ApiError> {
  const headerReqId = res.headers.get("X-Request-ID");
  try {
    const body = (await res.json()) as {
      error?: string;
      message?: string;
      request_id?: string;
    };
    return new ApiError(
      res.status,
      body.error ?? "http_error",
      body.message ?? `HTTP ${res.status}`,
      body.request_id ?? headerReqId
    );
  } catch {
    return new ApiError(res.status, "http_error", `HTTP ${res.status}`, headerReqId);
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { ...init, headers: authHeaders(init?.headers) });
  if (!res.ok) {
    throw await parseError(res);
  }
  return (await res.json()) as T;
}

export const api = {
  getOverview: () => requestJson<OverviewData>("/overview"),
  getIncidents: () => requestJson<Incident[]>("/incidents"),
  getTimeline: (id: string) =>
    requestJson<{ incident_id: string; events: TimelineEvent[] }>(
      `/incidents/${encodeURIComponent(id)}/timeline`
    ),
  getEvent: (eventId: string) =>
    requestJson<EvidenceRecord>(`/events/${encodeURIComponent(eventId)}`),
  getRejections: (limit = 25) => requestJson<RejectionItem[]>(`/ingest/rejections?limit=${limit}`),
  getEvaluation: () => requestJson<EvaluationResponse>("/evaluation"),
  getLlmStatus: () => requestJson<LlmStatusResponse>("/llm/status"),
  getInjectionReport: () => requestJson<InjectionReportResponse>("/security/injection-report"),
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
    requestJson<{ ok: boolean; ts?: string }>(`/incidents/${encodeURIComponent(id)}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision, note }),
    }),
  getStixText: async (id: string): Promise<string> => {
    const res = await fetch(`/incidents/${encodeURIComponent(id)}/stix`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      throw await parseError(res);
    }
    return res.text();
  },
};
