"""Common event schema.

Every source adapter (Cowrie now, Zeek/MQTT later) outputs NormalizedEvent."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class NormalizedEvent(BaseModel):
    event_id: str  # deterministic: EVT-<sha256(raw line)[:10]> -> idempotent ingestion
    schema_version: str = "1.0"
    sensor_id: str
    source_type: str = "cowrie"
    timestamp_utc: datetime
    source_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    session_id: str
    event_type: str  # connect|login_failed|login_success|command|file_download|file_upload|close
    raw_event_ref: str  # sha256 of the raw line; raw line is stored separately and never modified
    fields: dict[str, Any] = Field(default_factory=dict)  # ATTACKER-CONTROLLED content lives here
