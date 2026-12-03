"""FastAPI backend. Run: uvicorn app.main:app --reload"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import AsyncIterator, Literal, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from .db import init_db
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


def _events():
    return [
        NormalizedEvent.model_validate_json(r[0]) for r in _db.execute("SELECT body FROM events")
    ]


def _incidents():
    rev = {r[0]: r[1] for r in _db.execute("SELECT incident_id, decision FROM reviews")}
    return run_pipeline(_events(), enricher, llm, rev)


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

    try:
        async for line, oversized_preview in _iter_bounded_lines(
            request, MAX_INGEST_BYTES, MAX_LINE_BYTES
        ):
            if oversized_preview is not None:
                malformed_lines += 1
                raw_ref = hashlib.sha256(oversized_preview.encode("utf-8")).hexdigest()
                _record_rejection(sensor_id, "line_too_long", raw_ref, oversized_preview)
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
                _record_rejection(sensor_id, res.reason or "malformed", res.raw_ref, line)
                continue
            if res.status == "rejected":
                rejected_events += 1
                _record_rejection(sensor_id, res.reason or "rejected", res.raw_ref, line)
                continue

            ev = res.event
            assert ev is not None
            c = _db.execute(
                "INSERT OR IGNORE INTO raw_events(raw_ref, line) VALUES(?,?)",
                (ev.raw_event_ref, line),
            )  # raw kept untouched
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
    except HTTPException:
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


@app.get("/ingest/rejections")
def ingest_rejections(limit: int = 100):
    bounded = max(1, min(limit, 500))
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


@app.get("/incidents/{inc_id}/stix", response_class=PlainTextResponse)
def stix(inc_id: str):
    return incident_to_stix(incident(inc_id))


class Review(BaseModel):
    decision: Literal["dismiss", "monitor", "escalate"]
    note: str = ""


@app.post("/incidents/{inc_id}/review")
def review(inc_id: str, r: Review):
    incident(inc_id)
    _db.execute(
        "INSERT OR REPLACE INTO reviews(incident_id, decision, note) VALUES(?,?,?)",
        (inc_id, r.decision, r.note[:500]),
    )
    _db.commit()
    return {"ok": True}


@app.get("/events/{event_id}")  # evidence drawer: normalized + untouched raw line
def event(event_id: str):
    row = _db.execute("SELECT body FROM events WHERE event_id=?", (event_id,)).fetchone()
    if not row:
        raise HTTPException(404, "not found")
    ev = json.loads(row[0])
    raw = _db.execute(
        "SELECT line FROM raw_events WHERE raw_ref=?", (ev["raw_event_ref"],)
    ).fetchone()
    return {"normalized": ev, "raw": raw[0] if raw else None}
