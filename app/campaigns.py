"""Cross-session campaign correlation. Strong indicators MERGE sessions; weak ones only annotate."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field

MIN_CMDS = (
    3  # a fingerprint of 1-2 generic commands (e.g. 'uname -a') would merge unrelated scanners
)

_URL = re.compile(r"(?:https?|ftp|tftp)://\S+")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_RAND = re.compile(r"\b[a-zA-Z0-9]{12,}\b")
_NUM = re.compile(r"\b\d+\b")


def normalize_command(c: str) -> str:
    c = c.lower().strip()
    c = _URL.sub("<url>", c)
    c = _IP.sub("<ip>", c)
    c = _RAND.sub("<rand>", c)
    c = _NUM.sub("<n>", c)
    return re.sub(r"\s+", " ", c)


def command_fingerprint(commands: list[str]) -> str | None:
    if len(commands) < MIN_CMDS:
        return None
    norm = "\n".join(normalize_command(c) for c in commands)
    return hashlib.sha256(norm.encode()).hexdigest()[:16]


class _UF:
    def __init__(self):
        self.p = {}

    def add(self, x):
        self.p.setdefault(x, x)

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


@dataclass
class Campaign:
    campaign_id: str
    session_ids: list[str]
    shared_indicators: list[dict] = field(
        default_factory=list
    )  # [{kind, value, session_ids}] all STRONG
    source_ips: list[str] = field(default_factory=list)  # weak context only
    first_seen: str = ""
    last_seen: str = ""


def correlate(sessions) -> list[Campaign]:
    uf, index, by_id = _UF(), defaultdict(set), {s.session_id: s for s in sessions}
    for s in sessions:
        uf.add(s.session_id)
        for h in s.hashes:
            index[("sha256", h)].add(s.session_id)
        for u in s.urls:
            index[("url", u)].add(s.session_id)
        fp = command_fingerprint(s.commands)
        if fp:
            index[("cmd_fingerprint", fp)].add(s.session_id)
    shared = {k: v for k, v in index.items() if len(v) >= 2}
    for sids in shared.values():
        first, *rest = sorted(sids)
        for r in rest:
            uf.union(first, r)
    groups = defaultdict(list)
    for sid in by_id:
        groups[uf.find(sid)].append(sid)
    out = []
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort()
        ind = [
            {"kind": k, "value": v, "session_ids": sorted(sids)}
            for (k, v), sids in shared.items()
            if set(sids) <= set(members)
        ]
        ss = [by_id[m] for m in members]
        out.append(
            Campaign(
                campaign_id="CAMP-" + hashlib.sha1("|".join(members).encode()).hexdigest()[:8],
                session_ids=members,
                shared_indicators=ind,
                source_ips=sorted({s.source_ip for s in ss}),
                first_seen=min(s.start for s in ss).isoformat(),
                last_seen=max(s.end for s in ss).isoformat(),
            )
        )
    return out
