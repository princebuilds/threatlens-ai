from __future__ import annotations

import hashlib
from dataclasses import asdict

from .campaigns import correlate
from .llm_guard import build_context, generate_report
from .rules import evaluate
from .scoring import risk
from .sessions import build_sessions


def run_pipeline(events, enricher=None, llm=None, reviews=None, llm_guard=None) -> list[dict]:
    reviews = reviews or {}
    sessions = build_sessions(events)
    by_id = {s.session_id: s for s in sessions}
    hits = evaluate(sessions, events)
    camps = correlate(sessions)
    in_camp = {sid for c in camps for sid in c.session_ids}
    units = [(c.campaign_id, c.session_ids, c.shared_indicators, c) for c in camps]
    for s in sessions:  # single-session incidents only if a rule fired
        if s.session_id not in in_camp and any(h.session_id == s.session_id for h in hits):
            units.append(
                (
                    "INC-" + hashlib.sha1(s.session_id.encode()).hexdigest()[:8],
                    [s.session_id],
                    [],
                    None,
                )
            )
    out = []
    for inc_id, sids, shared, camp in units:
        ss = [by_id[x] for x in sids]
        ev_ids = {e.event_id for s in ss for e in s.events}
        my_hits = [
            h
            for h in hits
            if (h.session_id in sids) or (h.session_id is None and set(h.evidence_ids) & ev_ids)
        ]
        ips = sorted({s.source_ip for s in ss})
        enr = [enricher.check(ip) for ip in ips] if enricher else []
        scores = [
            e["abuse_score"]
            for e in enr
            if e.get("status") == "ok" and e.get("abuse_score") is not None
        ]
        iocs = [{"kind": "ip", "value": ip} for ip in ips]
        iocs += [{"kind": "sha256", "value": h} for s in ss for h in sorted(s.hashes)]
        iocs += [{"kind": "url", "value": u} for s in ss for u in sorted(s.urls)]
        seen, uniq = set(), []
        for i in iocs:
            if (i["kind"], i["value"]) not in seen:
                seen.add((i["kind"], i["value"]))
                uniq.append(i)
        ctx = build_context(inc_id, ss, my_hits, shared, enr)
        out.append(
            {
                "id": inc_id,
                "type": "campaign" if camp else "single_session",
                "session_ids": sids,
                "source_ips": ips,
                "first_seen": min(s.start for s in ss).isoformat(),
                "last_seen": max(s.end for s in ss).isoformat(),
                "rule_hits": [asdict(h) for h in my_hits],
                "shared_indicators": shared,
                "iocs": uniq,
                "enrichment": enr,
                "flags": ctx["flags"],
                "risk": risk(my_hits, len(ss), max(scores) if scores else None),
                "report": generate_report(ctx, llm, guard=llm_guard),
                "review": reviews.get(inc_id, "pending"),
            }
        )
    return sorted(out, key=lambda x: -x["risk"]["score"])
