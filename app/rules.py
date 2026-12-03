"""Deterministic detection rules. Only ATT&CK techniques Cowrie events can support are mapped.
(T1046 port scanning is NOT mapped here: Cowrie cannot see scans. That belongs to Zeek.)"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

RECON = re.compile(
    r"\b(uname|whoami|lscpu|nproc|free\s+-m)\b|/proc/(cpuinfo|version|meminfo)|/etc/issue"
)
TRANSFER = re.compile(r"\b(wget|curl|tftp|ftpget)\b")
CHMOD = re.compile(r"chmod\s+(\+x|[0-7]*[1357][0-7]*)\b")
RUN = re.compile(r"(^|[;&|\s])(\./\S+|sh\s+\S+|bash\s+\S+)")
CLEAN = re.compile(r"rm\s+-rf?\s+\S+|history\s+-c|unset\s+HISTFILE")


@dataclass
class RuleHit:
    rule_id: str
    name: str
    attack_id: str
    severity: str  # low | medium | high
    session_id: str | None
    evidence_ids: list[str] = field(default_factory=list)


def _session_rules(s):
    hits = []
    fails = s.of_type("login_failed")
    if len(fails) >= 3:
        hits.append(
            RuleHit(
                "R-BRUTE-S",
                "Repeated failed logins in one session",
                "T1110",
                "medium",
                s.session_id,
                [e.event_id for e in fails],
            )
        )
    cmds = s.of_type("command")
    rec = [e for e in cmds if RECON.search(e.fields.get("input", "").lower())]
    if rec:
        hits.append(
            RuleHit(
                "R-RECON",
                "System information discovery commands",
                "T1082",
                "low",
                s.session_id,
                [e.event_id for e in rec],
            )
        )
    dl = s.of_type("file_download")
    tr = [e for e in cmds if TRANSFER.search(e.fields.get("input", "").lower())]
    if dl or tr:
        sev = "high" if any(e.fields.get("sha256") for e in dl) else "medium"
        hits.append(
            RuleHit(
                "R-TRANSFER",
                "Tool/payload transfer to honeypot",
                "T1105",
                sev,
                s.session_id,
                [e.event_id for e in dl + tr],
            )
        )
    idx = [i for i, e in enumerate(cmds) if CHMOD.search(e.fields.get("input", "").lower())]
    for i in idx:
        later = [e for e in cmds[i + 1 :] if RUN.search(e.fields.get("input", "").lower())]
        if later:
            hits.append(
                RuleHit(
                    "R-EXEC",
                    "Make-executable then run payload",
                    "T1059.004",
                    "high",
                    s.session_id,
                    [cmds[i].event_id, later[0].event_id],
                )
            )
            break
    cl = [e for e in cmds if CLEAN.search(e.fields.get("input", "").lower())]
    if cl:
        hits.append(
            RuleHit(
                "R-CLEAN",
                "Artifact/history cleanup",
                "T1070",
                "low",
                s.session_id,
                [e.event_id for e in cl],
            )
        )
    return hits


def _ip_bruteforce(events, window=timedelta(minutes=10), threshold=10):
    by_ip = defaultdict(list)
    for e in events:
        if e.event_type == "login_failed":
            by_ip[e.source_ip].append(e)
    hits = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda x: x.timestamp_utc)
        j = 0
        for i in range(len(evs)):
            while evs[i].timestamp_utc - evs[j].timestamp_utc > window:
                j += 1
            if i - j + 1 >= threshold:
                chunk = evs[j : i + 1]
                hits.append(
                    RuleHit(
                        "R-BRUTE-IP",
                        f"{len(chunk)}+ failed logins from {ip} within 10 min",
                        "T1110",
                        "high",
                        None,
                        [e.event_id for e in chunk],
                    )
                )
                break
    return hits


def evaluate(sessions, events) -> list[RuleHit]:
    hits = []
    for s in sessions:
        hits += _session_rules(s)
    return hits + _ip_bruteforce(events)
