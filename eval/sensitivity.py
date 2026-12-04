"""Risk weight sensitivity analysis (+20% / -20% perturbation per component)."""

from __future__ import annotations

from app.campaigns import correlate
from app.rules import RuleHit, evaluate
from app.scoring import SEV, risk
from app.sessions import Session

BASE_WEIGHTS = {
    "rule_severity": 40.0,
    "campaign_size": 25.0,
    "abuse_score": 20.0,
    "ml_prob": 15.0,
}


def _weighted_label(
    rule_hits: list[RuleHit],
    n_sessions: int,
    abuse_score: int | None,
    ml_prob: float | None,
    weights: dict[str, float],
) -> tuple[int, str]:
    w_sev = weights["rule_severity"]
    w_size = weights["campaign_size"]
    w_abuse = weights["abuse_score"]
    w_ml = weights["ml_prob"]

    parts = [
        (max([SEV[h.severity] for h in rule_hits], default=0) / 3.0 * w_sev, w_sev),
        (min(n_sessions, 10) / 10.0 * w_size, w_size),
    ]
    if abuse_score is not None:
        parts.append((abuse_score / 100.0 * w_abuse, w_abuse))
    if ml_prob is not None:
        parts.append((ml_prob * w_ml, w_ml))
    score = round(sum(v for v, _ in parts) / sum(m for _, m in parts) * 100)
    label = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
    return score, label


def run_sensitivity(sessions: list[Session], events: list) -> dict[str, object]:
    """Vary each active weight by ±20% and report incident label flip counts."""
    hits = evaluate(sessions, events)
    by_id = {s.session_id: s for s in sessions}
    camps = correlate(sessions)
    in_camp = {sid for c in camps for sid in c.session_ids}

    units: list[tuple[str, list[RuleHit], int]] = []
    for c in camps:
        ev_ids = {e.event_id for sid in c.session_ids for e in by_id[sid].events}
        my_hits = [
            h
            for h in hits
            if (h.session_id in c.session_ids)
            or (h.session_id is None and bool(set(h.evidence_ids) & ev_ids))
        ]
        units.append((c.campaign_id, my_hits, len(c.session_ids)))

    for s in sessions:
        if s.session_id not in in_camp:
            my_hits = [h for h in hits if h.session_id == s.session_id]
            if my_hits:
                units.append((s.session_id, my_hits, 1))

    baseline = {uid: risk(my_hits, n_sess, None) for uid, my_hits, n_sess in units}
    scenarios: list[dict[str, object]] = []
    for key in ("rule_severity", "campaign_size", "abuse_score", "ml_prob"):
        for factor, tag in ((0.8, "-20%"), (1.2, "+20%")):
            perturbed = dict(BASE_WEIGHTS)
            perturbed[key] = BASE_WEIGHTS[key] * factor
            flips = 0
            max_delta = 0
            for uid, my_hits, n_sess in units:
                new_score, new_lbl = _weighted_label(my_hits, n_sess, None, None, perturbed)
                base_res = baseline[uid]
                if new_lbl != base_res["label"]:
                    flips += 1
                max_delta = max(max_delta, abs(new_score - int(base_res["score"])))
            scenarios.append(
                {
                    "weight": key,
                    "delta": tag,
                    "incidents_evaluated": len(units),
                    "label_flips": flips,
                    "max_score_delta": max_delta,
                }
            )

    return {
        "incidents_evaluated": len(units),
        "note": (
            "Offline benchmark runs with abuse_score=None and ml_prob=None; "
            "perturbing inactive components produces 0 flips."
        ),
        "scenarios": scenarios,
    }
