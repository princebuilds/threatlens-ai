"""FastAPI backend. Run: uvicorn app.main:app --reload"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from starlette.exceptions import HTTPException as StarletteHTTPException

from .db import get_schema_version, init_db
from .enrich import AbuseIPDB
from .ingest_cowrie import (
    DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    DEFAULT_MAX_LINE_BYTES,
    parse_line_detailed,
)
from .llm_guard import LLMBudgetGuard, build_llm_from_env, get_provider_config_from_env
from .pipeline import run_pipeline
from .schemas import NormalizedEvent
from .stix_export import incident_to_stix

app = FastAPI(title="ThreatLens AI")
DB = os.getenv("TL_DB", "threatlens.db")
_db = init_db(DB)
_db_lock = threading.RLock()
enricher = AbuseIPDB(os.getenv("TL_ENRICH_DB", "enrich_cache.db"))
llm_guard = LLMBudgetGuard(os.getenv("TL_LLM_CACHE_DB", "llm_cache.db"))
llm = build_llm_from_env()

MAX_INGEST_BYTES = int(os.getenv("TL_MAX_INGEST_BYTES", str(5 * 1024 * 1024)))
MAX_LINE_BYTES = int(os.getenv("TL_MAX_LINE_BYTES", str(DEFAULT_MAX_LINE_BYTES)))
MAX_FUTURE_SKEW_SECONDS = int(
    os.getenv("TL_MAX_FUTURE_SKEW_SECONDS", str(DEFAULT_MAX_FUTURE_SKEW_SECONDS))
)

_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANY_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_REQ_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("TL_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(
        ","
    )
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


def _request_id_for(request: Request) -> str:
    existing = getattr(request.state, "request_id", None)
    if isinstance(existing, str) and existing:
        return existing
    raw = request.headers.get("X-Request-ID", "").strip()
    req_id = raw if _SAFE_REQ_ID.match(raw) else uuid.uuid4().hex[:12]
    request.state.request_id = req_id
    return req_id


def _error_code(status_code: int) -> str:
    return {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        413: "payload_too_large",
        422: "validation_error",
        429: "rate_limited",
    }.get(status_code, "http_error" if status_code < 500 else "internal_error")


def _is_auth_exempt(path: str, method: str) -> bool:
    if method == "OPTIONS":
        return True
    if path in ("/healthz", "/", "/theme-init.js"):
        return True
    return path.startswith("/assets/")


@app.middleware("http")
async def _security_and_auth(request: Request, call_next):
    req_id = _request_id_for(request)
    expected_token = os.getenv("TL_API_TOKEN", "").strip()
    if expected_token and not _is_auth_exempt(request.url.path, request.method):
        auth_header = request.headers.get("Authorization", "")
        scheme, _, provided = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(provided.strip(), expected_token):
            return JSONResponse(
                status_code=401,
                content={
                    "error": "unauthorized",
                    "message": "Valid Bearer token required",
                    "request_id": req_id,
                },
                headers={"WWW-Authenticate": "Bearer", "X-Request-ID": req_id},
            )

    try:
        response = await call_next(request)
    except Exception:
        return JSONResponse(
            status_code=500,
            content={
                "error": "internal_error",
                "message": "Internal server error",
                "request_id": req_id,
            },
            headers={"X-Request-ID": req_id},
        )

    response.headers.setdefault("X-Request-ID", req_id)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'",
        )
    return response


@app.exception_handler(StarletteHTTPException)
async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    req_id = _request_id_for(request)
    headers = dict(exc.headers or {})
    headers["X-Request-ID"] = req_id
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": _error_code(exc.status_code),
            "message": str(exc.detail),
            "request_id": req_id,
        },
        headers=headers,
    )


@app.exception_handler(RequestValidationError)
async def _validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    req_id = _request_id_for(request)
    first = exc.errors()[0] if exc.errors() else {}
    loc = ".".join(str(part) for part in first.get("loc", []))
    msg = first.get("msg", "Invalid request input")
    summary = f"{loc}: {msg}" if loc else str(msg)
    return JSONResponse(
        status_code=422,
        content={
            "error": "validation_error",
            "message": summary[:240],
            "request_id": req_id,
        },
        headers={"X-Request-ID": req_id},
    )


def _validate_sensor_id(sensor_id: str) -> str:
    cleaned = sensor_id.strip()
    if not cleaned or len(cleaned) > 128 or _ANY_CTRL_CHARS.search(cleaned):
        raise HTTPException(422, "Invalid sensor_id")
    return cleaned


def _events():
    with _db_lock:
        rows = _db.execute("SELECT body FROM events").fetchall()
    return [NormalizedEvent.model_validate_json(r[0]) for r in rows]


def _incidents():
    with _db_lock:
        rev = {
            r[0]: r[1] for r in _db.execute("SELECT incident_id, decision FROM reviews").fetchall()
        }
        hist_rows = _db.execute(
            "SELECT incident_id, decision, note, ts FROM review_history ORDER BY id DESC"
        ).fetchall()
        evs = _events()
    history_map: dict[str, list[dict[str, str]]] = {}
    for inc_id, dec, note, ts in hist_rows:
        history_map.setdefault(inc_id, []).append({"decision": dec, "note": note, "ts": ts})
    items = run_pipeline(evs, enricher, llm, rev, llm_guard=llm_guard)
    for item in items:
        item["review_history"] = history_map.get(item["id"], [])
    return items


def _record_data_mode(source_mode: str, ts_iso: str) -> None:
    row = _db.execute("SELECT value FROM app_meta WHERE key='data_mode'").fetchone()
    current = row[0] if row else "EMPTY"
    if current in ("EMPTY", source_mode):
        next_mode = source_mode
    else:
        next_mode = "MIXED"
    _db.execute("INSERT OR REPLACE INTO app_meta(key, value) VALUES('data_mode', ?)", (next_mode,))
    _db.execute(
        "INSERT OR REPLACE INTO app_meta(key, value) VALUES('last_ingest_at', ?)", (ts_iso,)
    )


def _record_rejection(sensor_id: str, reason: str, raw_ref: Optional[str], preview: str) -> None:
    _db.execute(
        "INSERT INTO ingest_rejections(sensor_id, reason, raw_ref, raw_preview) VALUES(?,?,?,?)",
        (sensor_id, reason, raw_ref, preview[:500]),
    )


async def _iter_bounded_lines(
    request: Request, max_body_bytes: int, max_line_bytes: int
) -> AsyncIterator[tuple[Optional[str], Optional[str]]]:
    """Stream request body into bounded-length lines without buffering oversized lines."""
    total_bytes = 0
    buf = bytearray()
    dropping_line = False
    oversized_preview = ""

    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > max_body_bytes:
            raise HTTPException(413, "Payload exceeds max body size")
        while chunk:
            if dropping_line:
                nl = chunk.find(b"\n")
                if nl == -1:
                    chunk = b""
                else:
                    yield (None, oversized_preview)
                    dropping_line = False
                    oversized_preview = ""
                    chunk = chunk[nl + 1 :]
            else:
                nl = chunk.find(b"\n")
                if nl == -1:
                    if len(buf) + len(chunk) > max_line_bytes:
                        head = bytes(buf) + chunk[: max(0, 500 - len(buf))]
                        oversized_preview = head.decode("utf-8", errors="replace")[:500]
                        buf.clear()
                        dropping_line = True
                    else:
                        buf.extend(chunk)
                    chunk = b""
                else:
                    line_bytes = bytes(buf) + chunk[:nl]
                    buf.clear()
                    chunk = chunk[nl + 1 :]
                    if line_bytes.endswith(b"\r"):
                        line_bytes = line_bytes[:-1]
                    if len(line_bytes) > max_line_bytes:
                        yield (None, line_bytes[:500].decode("utf-8", errors="replace"))
                    else:
                        yield (line_bytes.decode("utf-8", errors="replace"), None)

    if dropping_line:
        yield (None, oversized_preview)
    elif buf:
        line_bytes = bytes(buf)
        if line_bytes.endswith(b"\r"):
            line_bytes = line_bytes[:-1]
        if len(line_bytes) > max_line_bytes:
            yield (None, line_bytes[:500].decode("utf-8", errors="replace"))
        else:
            yield (line_bytes.decode("utf-8", errors="replace"), None)


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/llm/status")
def llm_status():
    provider, key_configured, model = get_provider_config_from_env()
    return llm_guard.status(
        provider=provider,
        key_configured=key_configured,
        model=model,
    )


@app.get("/security/injection-report")
def security_injection_report():
    default_path = Path(__file__).resolve().parent.parent / "reports" / "e5_injection.json"
    report_path = Path(os.getenv("TL_INJECTION_REPORT_PATH", str(default_path)))
    if not report_path.is_file():
        return {
            "available": False,
            "reason": "Injection report not generated yet. Run python tasks.py eval-llm.",
        }
    try:
        summary = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {
            "available": False,
            "reason": "Injection report file is unreadable or invalid JSON.",
        }
    return {
        "available": True,
        "summary": summary,
    }


@app.get("/evaluation")
def evaluation():
    default_path = Path(__file__).resolve().parent.parent / "reports" / "metrics.json"
    metrics_path = Path(os.getenv("TL_EVAL_METRICS_PATH", str(default_path)))
    if not metrics_path.is_file():
        return {
            "available": False,
            "reason": "Evaluation report not generated yet. Run python tasks.py eval.",
        }
    try:
        data = json.loads(metrics_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {
            "available": False,
            "reason": "Evaluation metrics file is unreadable or invalid JSON.",
        }
    return {
        "available": True,
        "data_mode": data.get("data_mode", "UNKNOWN"),
        "stamp": data.get("stamp", ""),
        "notes": [
            (
                "The cohen_kappa value comes from two synthetic label files generated by the "
                "project and is NOT evidence of human annotator agreement."
            ),
            (
                "The date in metrics.json is the dataset manifest date, not the run date, "
                "chosen so repeated runs are byte-identical."
            ),
        ],
        "metrics": data,
    }


@app.post("/ingest/cowrie")
async def ingest(request: Request, sensor_id: str = "sensor-01"):
    clean_sensor = _validate_sensor_id(sensor_id)
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_INGEST_BYTES:
                raise HTTPException(413, "Payload exceeds max body size")
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length header")

    new_events = duplicate_events = skipped_events = malformed_lines = rejected_events = 0
    now_utc = datetime.now(timezone.utc)
    accepted: list[tuple[NormalizedEvent, str]] = []
    rejections: list[tuple[str, Optional[str], str]] = []

    async for line, oversized_preview in _iter_bounded_lines(
        request, MAX_INGEST_BYTES, MAX_LINE_BYTES
    ):
        if oversized_preview is not None:
            malformed_lines += 1
            raw_ref = hashlib.sha256(oversized_preview.encode("utf-8")).hexdigest()
            rejections.append(("line_too_long", raw_ref, oversized_preview))
            continue

        assert line is not None
        res = parse_line_detailed(
            line,
            clean_sensor,
            now_utc=now_utc,
            max_future_skew_s=MAX_FUTURE_SKEW_SECONDS,
            max_line_bytes=MAX_LINE_BYTES,
        )
        if res.status == "blank":
            continue
        if res.status == "skipped_unknown":
            skipped_events += 1
            continue
        if res.status == "malformed":
            malformed_lines += 1
            rejections.append((res.reason or "malformed", res.raw_ref, line))
            continue
        if res.status == "rejected":
            rejected_events += 1
            rejections.append((res.reason or "rejected", res.raw_ref, line))
            continue

        assert res.event is not None
        accepted.append((res.event, line))

    with _db_lock:
        try:
            for reason, raw_ref, preview in rejections:
                _record_rejection(clean_sensor, reason, raw_ref, preview)
            for ev, line in accepted:
                c = _db.execute(
                    "INSERT OR IGNORE INTO raw_events(raw_ref, line) VALUES(?,?)",
                    (ev.raw_event_ref, line),
                )  # raw kept untouched
                _db.execute(
                    """
                    INSERT OR IGNORE INTO events(
                        event_id, session_id, source_ip, timestamp_utc, body
                    )
                    VALUES(?,?,?,?,?)
                    """,
                    (
                        ev.event_id,
                        ev.session_id,
                        ev.source_ip,
                        ev.timestamp_utc.isoformat(),
                        ev.model_dump_json(),
                    ),
                )
                if c.rowcount:
                    new_events += 1
                else:
                    duplicate_events += 1
            if new_events > 0 or accepted:
                _record_data_mode("REAL", now_utc.isoformat())
            _db.commit()
        except Exception:
            _db.rollback()
            raise

    return {
        "new_events": new_events,
        "duplicate_events": duplicate_events,
        "skipped_events": skipped_events,
        "malformed_lines": malformed_lines,
        "rejected_events": rejected_events,
        "skipped_lines": skipped_events + malformed_lines + rejected_events,
    }


@app.post("/demo/load-synthetic")
def load_synthetic_demo(sensor_id: str = "sensor-01"):
    from tests.synthetic import dataset

    clean_sensor = _validate_sensor_id(sensor_id)
    new_events = duplicate_events = 0
    now_utc = datetime.now(timezone.utc)
    with _db_lock:
        for line in dataset().splitlines():
            res = parse_line_detailed(
                line,
                clean_sensor,
                now_utc=now_utc,
                max_future_skew_s=MAX_FUTURE_SKEW_SECONDS,
                max_line_bytes=MAX_LINE_BYTES,
            )
            if res.status != "ok" or res.event is None:
                continue
            ev = res.event
            c = _db.execute(
                "INSERT OR IGNORE INTO raw_events(raw_ref, line) VALUES(?,?)",
                (ev.raw_event_ref, line),
            )
            _db.execute(
                """
                INSERT OR IGNORE INTO events(
                    event_id, session_id, source_ip, timestamp_utc, body
                )
                VALUES(?,?,?,?,?)
                """,
                (
                    ev.event_id,
                    ev.session_id,
                    ev.source_ip,
                    ev.timestamp_utc.isoformat(),
                    ev.model_dump_json(),
                ),
            )
            if c.rowcount:
                new_events += 1
            else:
                duplicate_events += 1
        _record_data_mode("SYNTHETIC", now_utc.isoformat())
        _db.commit()
    return {
        "dataset_label": "SYNTHETIC",
        "new_events": new_events,
        "duplicate_events": duplicate_events,
    }


@app.get("/overview")
def overview():
    evs = _events()
    incs = _incidents()
    with _db_lock:
        rej_count = _db.execute("SELECT COUNT(*) FROM ingest_rejections").fetchone()[0]
        schema_ver = get_schema_version(_db)
        meta = dict(_db.execute("SELECT key, value FROM app_meta").fetchall())
    sensors = sorted({e.sensor_id for e in evs})
    sessions = {e.session_id for e in evs}
    provider, key_configured, model = get_provider_config_from_env()
    budget = llm_guard.status(provider=provider, key_configured=key_configured, model=model)
    data_mode = meta.get("data_mode", "EMPTY") if len(evs) > 0 else "EMPTY"
    return {
        "events_count": len(evs),
        "sessions_count": len(sessions),
        "incidents_count": len(incs),
        "rejections_count": int(rej_count),
        "sensor_ids": sensors,
        "schema_version": schema_ver,
        "data_mode": data_mode,
        "last_ingest_at": meta.get("last_ingest_at") if len(evs) > 0 else None,
        "llm_configured": llm is not None,
        "llm_provider": provider,
        "llm_budget": {
            "requests_used": budget["requests_used"],
            "requests_remaining": budget["requests_remaining"],
            "daily_max_requests": budget["daily_max_requests"],
            "fallback_count": budget["fallback_count"],
        },
        "llm_mode_default": "llm_validated" if llm is not None else "deterministic_fallback",
        "abuseipdb_configured": bool(enricher.key),
        "p2_auth_enabled": False,
        "token_protection_enabled": bool(os.getenv("TL_API_TOKEN", "").strip()),
    }


@app.get("/ingest/rejections")
def ingest_rejections(limit: int = Query(default=100, ge=1, le=500)):
    with _db_lock:
        rows = _db.execute(
            """
            SELECT id, ts, sensor_id, reason, raw_ref, raw_preview
            FROM ingest_rejections
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "id": r[0],
            "ts": r[1],
            "sensor_id": r[2],
            "reason": r[3],
            "raw_ref": r[4],
            "raw_preview": r[5],
        }
        for r in rows
    ]


@app.get("/incidents")
def incidents():
    return _incidents()


@app.get("/incidents/{inc_id}")
def incident(inc_id: str):
    if _ANY_CTRL_CHARS.search(inc_id) or len(inc_id) > 128:
        raise HTTPException(422, "Invalid incident id")
    for i in _incidents():
        if i["id"] == inc_id:
            return i
    raise HTTPException(404, "not found")


@app.get("/incidents/{inc_id}/timeline")
def incident_timeline(inc_id: str):
    inc = incident(inc_id)
    sids = set(inc["session_ids"])
    evs = [e for e in _events() if e.session_id in sids]
    evs.sort(key=lambda e: e.timestamp_utc)
    return {
        "incident_id": inc_id,
        "events": [
            {
                "event_id": e.event_id,
                "session_id": e.session_id,
                "sensor_id": e.sensor_id,
                "source_ip": e.source_ip,
                "timestamp_utc": e.timestamp_utc.isoformat(),
                "event_type": e.event_type,
                "fields": {k: v for k, v in e.fields.items() if k != "password"},
            }
            for e in evs
        ],
    }


@app.get("/incidents/{inc_id}/stix", response_class=PlainTextResponse)
def stix(inc_id: str):
    return incident_to_stix(incident(inc_id))


class Review(BaseModel):
    decision: Literal["dismiss", "monitor", "escalate"]
    note: str = Field(default="", max_length=500)

    @field_validator("note")
    @classmethod
    def _reject_control_chars(cls, v: str) -> str:
        if _CTRL_CHARS.search(v):
            raise ValueError("note contains disallowed control characters")
        return v


@app.post("/incidents/{inc_id}/review")
def review(inc_id: str, r: Review):
    incident(inc_id)
    now_iso = datetime.now(timezone.utc).isoformat()
    with _db_lock:
        _db.execute(
            "INSERT OR REPLACE INTO reviews(incident_id, decision, note, ts) VALUES(?,?,?,?)",
            (inc_id, r.decision, r.note, now_iso),
        )
        _db.execute(
            "INSERT INTO review_history(incident_id, decision, note, ts) VALUES(?,?,?,?)",
            (inc_id, r.decision, r.note, now_iso),
        )
        _db.commit()
    return {"ok": True, "ts": now_iso}


@app.get("/events/{event_id}")  # evidence drawer: normalized + untouched raw line
def event(event_id: str):
    if _ANY_CTRL_CHARS.search(event_id) or len(event_id) > 128:
        raise HTTPException(422, "Invalid event id")
    with _db_lock:
        row = _db.execute("SELECT body FROM events WHERE event_id=?", (event_id,)).fetchone()
        if not row:
            raise HTTPException(404, "not found")
        ev = json.loads(row[0])
        raw = _db.execute(
            "SELECT line FROM raw_events WHERE raw_ref=?", (ev["raw_event_ref"],)
        ).fetchone()
    return {"normalized": ev, "raw": raw[0] if raw else None}


_UI_DIST = Path(__file__).resolve().parent.parent / "ui" / "dist"
if (_UI_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(_UI_DIST / "assets")), name="ui-assets")


@app.get("/theme-init.js", include_in_schema=False)
def ui_theme_init():
    theme_file = _UI_DIST / "theme-init.js"
    if not theme_file.is_file():
        raise HTTPException(404, "Not found")
    return FileResponse(str(theme_file), media_type="application/javascript")


@app.get("/", include_in_schema=False)
def ui_index():
    index_file = _UI_DIST / "index.html"
    if not index_file.is_file():
        raise HTTPException(404, "UI not built. Run npm run build in ui/ or open /docs.")
    return FileResponse(str(index_file))
