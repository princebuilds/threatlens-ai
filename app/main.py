"""FastAPI backend. Run: uvicorn app.main:app --reload"""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from .enrich import AbuseIPDB
from .ingest_cowrie import parse_line
from .llm_guard import OpenAIChat
from .pipeline import run_pipeline
from .schemas import NormalizedEvent
from .stix_export import incident_to_stix

app = FastAPI(title="ThreatLens AI")
DB = os.getenv("TL_DB", "threatlens.db")
_db = sqlite3.connect(DB, check_same_thread=False)
_db.executescript("""
CREATE TABLE IF NOT EXISTS raw_events(raw_ref TEXT PRIMARY KEY, line TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reviews(
    incident_id TEXT PRIMARY KEY, decision TEXT, note TEXT, ts TEXT DEFAULT CURRENT_TIMESTAMP
);
""")
enricher = AbuseIPDB(os.getenv("TL_ENRICH_DB", "enrich_cache.db"))
llm = (
    OpenAIChat(os.getenv("TL_LLM_MODEL", "gpt-4o-mini"), os.environ["OPENAI_API_KEY"])
    if os.getenv("OPENAI_API_KEY")
    else None
)


def _events():
    return [
        NormalizedEvent.model_validate_json(r[0]) for r in _db.execute("SELECT body FROM events")
    ]


def _incidents():
    rev = {r[0]: r[1] for r in _db.execute("SELECT incident_id, decision FROM reviews")}
    return run_pipeline(_events(), enricher, llm, rev)


@app.post("/ingest/cowrie")
async def ingest(request: Request, sensor_id: str = "sensor-01"):
    new = bad = 0
    for line in (await request.body()).decode(errors="replace").splitlines():
        ev = parse_line(line, sensor_id)
        if ev is None:
            bad += bool(line.strip())
            continue
        c = _db.execute(
            "INSERT OR IGNORE INTO raw_events VALUES(?,?)", (ev.raw_event_ref, line)
        )  # raw kept untouched
        _db.execute("INSERT OR IGNORE INTO events VALUES(?,?)", (ev.event_id, ev.model_dump_json()))
        new += c.rowcount
    _db.commit()
    return {"new_events": new, "skipped_lines": bad}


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
