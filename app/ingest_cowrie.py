"""Cowrie JSON adapter.

Event ids/attributes verified against docs.cowrie.org (Output Event Code Reference)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Optional

from .schemas import NormalizedEvent

EVENT_MAP = {
    "cowrie.session.connect": "connect",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_upload": "file_upload",
    "cowrie.session.closed": "close",
}


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def parse_line(line: str, sensor_id: str = "sensor-01") -> Optional[NormalizedEvent]:
    line = line.strip()
    if not line:
        return None
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    etype = EVENT_MAP.get(d.get("eventid"))
    if etype is None or not all(k in d for k in ("session", "src_ip", "timestamp")):
        return None
    raw_ref = hashlib.sha256(line.encode()).hexdigest()
    f: dict = {}
    if etype in ("login_failed", "login_success"):
        f = {"username": d.get("username"), "password": d.get("password")}
    elif etype == "command":
        f = {"input": d.get("input", "")}
    elif etype in ("file_download", "file_upload"):
        f = {
            "url": d.get("url"),
            "filename": d.get("filename"),
            "sha256": d.get("shasum"),
            "outfile": d.get("outfile"),
        }
    elif etype == "close":
        ms = d.get("duration_ms")
        if ms is None and d.get("duration") is not None:  # some Cowrie versions log seconds
            ms = float(d["duration"]) * 1000
        f = {"duration_ms": ms}
    return NormalizedEvent(
        event_id="EVT-" + raw_ref[:10],
        sensor_id=sensor_id,
        timestamp_utc=_ts(d["timestamp"]),
        source_ip=d["src_ip"],
        source_port=d.get("src_port"),
        destination_port=d.get("dst_port"),
        protocol=d.get("protocol"),
        session_id=d["session"],
        event_type=etype,
        raw_event_ref=raw_ref,
        fields=f,
    )


def parse_text(text: str, sensor_id: str = "sensor-01") -> list[NormalizedEvent]:
    out = [parse_line(line, sensor_id) for line in text.splitlines()]
    return [e for e in out if e]
