from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .schemas import NormalizedEvent

# hash of an empty file: never a link
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@dataclass
class Session:
    session_id: str
    sensor_id: str
    source_ip: str
    protocol: str | None
    events: list[NormalizedEvent]

    @property
    def start(self):
        return self.events[0].timestamp_utc

    @property
    def end(self):
        return self.events[-1].timestamp_utc

    def of_type(self, t):
        return [e for e in self.events if e.event_type == t]

    @property
    def commands(self):
        return [e.fields.get("input", "") for e in self.of_type("command")]

    @property
    def hashes(self):
        hs = {
            e.fields.get("sha256")
            for e in self.events
            if e.event_type in ("file_download", "file_upload")
        }
        return {h for h in hs if h and h != EMPTY_SHA256}

    @property
    def urls(self):
        return {e.fields["url"] for e in self.of_type("file_download") if e.fields.get("url")}


def build_sessions(events: list[NormalizedEvent]) -> list[Session]:
    g = defaultdict(list)
    for e in events:
        g[e.session_id].append(e)
    out = []
    for sid, evs in g.items():
        evs.sort(key=lambda x: x.timestamp_utc)
        proto = next((e.protocol for e in evs if e.protocol), None)
        out.append(Session(sid, evs[0].sensor_id, evs[0].source_ip, proto, evs))
    return sorted(out, key=lambda s: s.start)
