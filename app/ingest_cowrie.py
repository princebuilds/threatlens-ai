"""Cowrie JSON adapter.

Event ids/attributes verified against docs.cowrie.org (Output Event Code Reference)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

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

DEFAULT_MAX_LINE_BYTES = 65_536
DEFAULT_MAX_FUTURE_SKEW_SECONDS = 300
MAX_DURATION_MS = 365 * 86_400 * 1000.0

ParseStatus = Literal["ok", "blank", "malformed", "skipped_unknown", "rejected"]


@dataclass(frozen=True)
class ParseResult:
    status: ParseStatus
    event: Optional[NormalizedEvent] = None
    reason: Optional[str] = None
    raw_ref: Optional[str] = None


def _ts(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _valid_port(val: object) -> bool:
    if val is None:
        return True
    if isinstance(val, bool) or not isinstance(val, int):
        return False
    return 0 <= val <= 65_535


def parse_line_detailed(
    line: str,
    sensor_id: str = "sensor-01",
    *,
    now_utc: Optional[datetime] = None,
    max_future_skew_s: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> ParseResult:
    raw_bytes = line.encode("utf-8", errors="replace")
    if len(raw_bytes) > max_line_bytes:
        return ParseResult(
            status="malformed",
            reason="line_too_long",
            raw_ref=hashlib.sha256(raw_bytes[:max_line_bytes]).hexdigest(),
        )

    stripped = line.strip()
    if not stripped:
        return ParseResult(status="blank")

    raw_ref = hashlib.sha256(stripped.encode("utf-8")).hexdigest()
    try:
        d = json.loads(stripped)
    except json.JSONDecodeError:
        return ParseResult(status="malformed", reason="invalid_json", raw_ref=raw_ref)

    if not isinstance(d, dict):
        return ParseResult(status="malformed", reason="json_not_object", raw_ref=raw_ref)

    eventid = d.get("eventid")
    if not isinstance(eventid, str) or not eventid.strip():
        return ParseResult(status="malformed", reason="missing_eventid", raw_ref=raw_ref)

    etype = EVENT_MAP.get(eventid)
    if etype is None:
        return ParseResult(
            status="skipped_unknown",
            reason=f"unknown_eventid:{eventid[:64]}",
            raw_ref=raw_ref,
        )

    if not all(k in d for k in ("session", "src_ip", "timestamp")):
        return ParseResult(status="malformed", reason="missing_required_fields", raw_ref=raw_ref)

    session = d.get("session")
    if not isinstance(session, str) or not session.strip() or len(session) > 256:
        return ParseResult(status="rejected", reason="invalid_session", raw_ref=raw_ref)

    src_ip = d.get("src_ip")
    if not isinstance(src_ip, str):
        return ParseResult(status="rejected", reason="invalid_source_ip", raw_ref=raw_ref)
    try:
        ipaddress.ip_address(src_ip)
    except ValueError:
        return ParseResult(status="rejected", reason="invalid_source_ip", raw_ref=raw_ref)

    ts_raw = d.get("timestamp")
    if not isinstance(ts_raw, str):
        return ParseResult(status="rejected", reason="invalid_timestamp", raw_ref=raw_ref)
    try:
        ts = _ts(ts_raw)
    except ValueError:
        return ParseResult(status="rejected", reason="invalid_timestamp", raw_ref=raw_ref)

    ref_now = now_utc or datetime.now(timezone.utc)
    if max_future_skew_s >= 0 and ts > ref_now + timedelta(seconds=max_future_skew_s):
        return ParseResult(status="rejected", reason="future_timestamp", raw_ref=raw_ref)

    src_port = d.get("src_port")
    dst_port = d.get("dst_port")
    if not (_valid_port(src_port) and _valid_port(dst_port)):
        return ParseResult(status="rejected", reason="invalid_port", raw_ref=raw_ref)

    f: dict = {}
    if etype in ("login_failed", "login_success"):
        f = {"username": d.get("username"), "password": d.get("password")}
    elif etype == "command":
        cmd = d.get("input", "")
        if cmd is None:
            cmd = ""
        if not isinstance(cmd, str):
            return ParseResult(status="rejected", reason="invalid_command_type", raw_ref=raw_ref)
        f = {"input": cmd}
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
            raw_dur = d["duration"]
            if isinstance(raw_dur, bool) or not isinstance(raw_dur, (int, float)):
                return ParseResult(status="rejected", reason="invalid_duration", raw_ref=raw_ref)
            ms = float(raw_dur) * 1000.0
        elif ms is not None:
            if isinstance(ms, bool) or not isinstance(ms, (int, float)):
                return ParseResult(status="rejected", reason="invalid_duration", raw_ref=raw_ref)
            ms = float(ms)
        if ms is not None and (not math.isfinite(ms) or ms < 0 or ms > MAX_DURATION_MS):
            return ParseResult(status="rejected", reason="invalid_duration", raw_ref=raw_ref)
        f = {"duration_ms": ms}

    ev = NormalizedEvent(
        event_id="EVT-" + raw_ref[:10],
        sensor_id=sensor_id,
        timestamp_utc=ts,
        source_ip=src_ip,
        source_port=src_port,
        destination_port=dst_port,
        protocol=d.get("protocol") if isinstance(d.get("protocol"), str) else None,
        session_id=session,
        event_type=etype,
        raw_event_ref=raw_ref,
        fields=f,
    )
    return ParseResult(status="ok", event=ev, raw_ref=raw_ref)


def parse_line(line: str, sensor_id: str = "sensor-01") -> Optional[NormalizedEvent]:
    return parse_line_detailed(line, sensor_id).event


def parse_text(text: str, sensor_id: str = "sensor-01") -> list[NormalizedEvent]:
    out = [parse_line(line, sensor_id) for line in text.splitlines()]
    return [e for e in out if e]
