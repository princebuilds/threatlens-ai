"""FastAPI backend. Run: uvicorn app.main:app --reload"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Literal, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .db import get_schema_version, init_db
from .enrich import AbuseIPDB
from .ingest_cowrie import (
    DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    DEFAULT_MAX_LINE_BYTES,
    parse_line_detailed,
)
from .llm_guard import OpenAIChat
from .pipeline import run_pipeline
from .schemas import NormalizedEvent
from .stix_export import incident_to_stix

app = FastAPI(title="ThreatLens AI")
DB = os.getenv("TL_DB", "threatlens.db")
_db = init_db(DB)
_db_lock = threading.RLock()
enricher = AbuseIPDB(os.getenv("TL_ENRICH_DB", "enrich_cache.db"))
llm = (
    OpenAIChat(os.getenv("TL_LLM_MODEL", "gpt-4o-mini"), os.environ["OPENAI_API_KEY"])
    if os.getenv("OPENAI_API_KEY")
    else None
)

MAX_INGEST_BYTES = int(os.getenv("TL_MAX_INGEST_BYTES", str(5 * 1024 * 1024)))
MAX_LINE_BYTES = int(os.getenv("TL_MAX_LINE_BYTES", str(DEFAULT_MAX_LINE_BYTES)))
MAX_FUTURE_SKEW_SECONDS = int(
    os.getenv("TL_MAX_FUTURE_SKEW_SECONDS", str(DEFAULT_MAX_FUTURE_SKEW_SECONDS))
)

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
    allow_headers=["Content-Type", "X-API-Key"],
)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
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


def _events():
    with _db_lock:
        rows = _db.execute("SELECT body FROM events").fetchall()
    return [NormalizedEvent.model_validate_json(r[0]) for r in rows]


def _incidents():
    with _db_lock:
        rev = {
            r[0]: r[1] for r in _db.execute("SELECT incident_id, decision FROM reviews").fetchall()
        }
        evs = _events()
    return run_pipeline(evs, enricher, llm, rev)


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


@app.post("/ingest/cowrie")
async def ingest(request: Request, sensor_id: str = "sensor-01"):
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
            sensor_id,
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
                _record_rejection(sensor_id, reason, raw_ref, preview)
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

    new_events = duplicate_events = 0
    now_utc = datetime.now(timezone.utc)
    with _db_lock:
        for line in dataset().splitlines():
            res = parse_line_detailed(
                line,
                sensor_id,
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
                INSERT OR IGNORE INTO events(event_id, session_id, source_ip, timestamp_utc, body)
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
    sensors = sorted({e.sensor_id for e in evs})
    sessions = {e.session_id for e in evs}
    return {
        "events_count": len(evs),
        "sessions_count": len(sessions),
        "incidents_count": len(incs),
        "rejections_count": int(rej_count),
        "sensor_ids": sensors,
        "schema_version": schema_ver,
        "llm_configured": llm is not None,
        "llm_mode_default": "llm_validated" if llm is not None else "deterministic_fallback",
        "abuseipdb_configured": bool(enricher.key),
        "p2_auth_enabled": False,
    }


@app.get("/ingest/rejections")
def ingest_rejections(limit: int = 100):
    bounded = max(1, min(limit, 500))
    with _db_lock:
        rows = _db.execute(
            """
            SELECT id, ts, sensor_id, reason, raw_ref, raw_preview
            FROM ingest_rejections
            ORDER BY id DESC
            LIMIT ?
            """,
            (bounded,),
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
    note: str = ""


@app.post("/incidents/{inc_id}/review")
def review(inc_id: str, r: Review):
    incident(inc_id)
    with _db_lock:
        _db.execute(
            "INSERT OR REPLACE INTO reviews(incident_id, decision, note) VALUES(?,?,?)",
            (inc_id, r.decision, r.note[:500]),
        )
        _db.commit()
    return {"ok": True}


@app.get("/events/{event_id}")  # evidence drawer: normalized + untouched raw line
def event(event_id: str):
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
