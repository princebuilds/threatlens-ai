"""E2 evaluation: deterministic rules vs ground-truth session labels + naive baselines."""

from __future__ import annotations

from collections import Counter, defaultdict

from app.rules import RuleHit, evaluate
from app.sessions import Session
from eval.stats import (
    BEHAVIOUR_CLASSES,
    classification_metrics,
    cohen_kappa,
    wilson_ci,
)

RULE_EXPECTED_CLASS = {
    "R-TRANSFER": "payload_drop",
    "R-EXEC": "payload_drop",
    "R-CLEAN": "payload_drop",
    "R-RECON": "recon",
    "R-BRUTE-S": "brute_force",
    "R-BRUTE-IP": "brute_force",
}


def predict_session_class(session: Session, session_hits: list[RuleHit]) -> str:
    """Map deterministic rule hits for one session to a behaviour class."""
    rule_ids = {h.rule_id for h in session_hits}
    if rule_ids & {"R-TRANSFER", "R-EXEC", "R-CLEAN"}:
        return "payload_drop"
    if "R-RECON" in rule_ids:
        return "recon"
    if rule_ids & {"R-BRUTE-S", "R-BRUTE-IP"}:
        return "brute_force"
    if (
        not session.of_type("command")
        and not session.of_type("login_failed")
        and not session.of_type("login_success")
    ):
        return "scan_only"
    return "other"


def _simple_rule_predict(session: Session) -> str:
    """Simple naive baseline: login count >= 3 or wget/curl substring only."""
    if len(session.of_type("login_failed")) >= 3:
        return "brute_force"
    joined = " ".join(session.commands).lower()
    if "wget" in joined or "curl" in joined or "tftp" in joined:
        return "payload_drop"
    return "other"


def _pick_error_examples(
    sessions_by_id: dict[str, Session],
    labels_a1: dict[str, str],
    labels_a2: dict[str, str],
    preds: dict[str, str],
    hits_by_sid: dict[str, list[RuleHit]],
) -> list[dict[str, object]]:
    fp_ex: dict[str, object] | None = None
    miss_ex: dict[str, object] | None = None
    ambig_ex: dict[str, object] | None = None

    for sid in sorted(labels_a1):
        true_lbl = labels_a1[sid]
        pred_lbl = preds[sid]
        sess = sessions_by_id[sid]
        fired = sorted({h.rule_id for h in hits_by_sid.get(sid, [])})
        sample_cmds = sess.commands[:3]

        if fp_ex is None and true_lbl == "other" and pred_lbl != "other":
            fp_ex = {
                "kind": "false_positive",
                "session_id": sid,
                "true_label": true_lbl,
                "predicted_label": pred_lbl,
                "rules_fired": fired,
                "sample_commands": sample_cmds,
                "reason": "Benign command matched recon signature.",
            }
        if miss_ex is None and true_lbl in ("brute_force", "payload_drop") and pred_lbl != true_lbl:
            miss_ex = {
                "kind": "miss",
                "session_id": sid,
                "true_label": true_lbl,
                "predicted_label": pred_lbl,
                "rules_fired": fired,
                "sample_commands": sample_cmds,
                "reason": "Activity fell below threshold or used an unmapped transfer method.",
            }
        if ambig_ex is None and sid in labels_a2 and labels_a2[sid] != true_lbl:
            ambig_ex = {
                "kind": "ambiguous",
                "session_id": sid,
                "annotator_1": true_lbl,
                "annotator_2": labels_a2[sid],
                "predicted_label": pred_lbl,
                "rules_fired": fired,
                "sample_commands": sample_cmds,
                "reason": (
                    "Annotators disagreed on whether probe-only URL check counts as "
                    "payload_drop or recon."
                ),
            }

    return [ex for ex in (fp_ex, miss_ex, ambig_ex) if ex is not None]


def run_e2(
    sessions: list[Session],
    events: list,
    labels_a1: dict[str, str],
    labels_a2: dict[str, str],
) -> dict[str, object]:
    hits = evaluate(sessions, events)
    sessions_by_id = {s.session_id: s for s in sessions}
    ev_to_sid = {e.event_id: e.session_id for e in events}

    hits_by_sid: dict[str, list[RuleHit]] = defaultdict(list)
    rule_hit_sessions: dict[str, set[str]] = defaultdict(set)
    for h in hits:
        if h.session_id is not None:
            hits_by_sid[h.session_id].append(h)
            rule_hit_sessions[h.rule_id].add(h.session_id)
        else:
            for eid in h.evidence_ids:
                sid = ev_to_sid.get(eid)
                if sid:
                    hits_by_sid[sid].append(h)
                    rule_hit_sessions[h.rule_id].add(sid)

    eval_sids = sorted(sid for sid in labels_a1 if sid in sessions_by_id)
    y_true = [labels_a1[sid] for sid in eval_sids]
    preds = {
        sid: predict_session_class(sessions_by_id[sid], hits_by_sid.get(sid, []))
        for sid in eval_sids
    }
    y_pred = [preds[sid] for sid in eval_sids]

    majority_lbl = Counter(y_true).most_common(1)[0][0] if y_true else "other"
    y_maj = [majority_lbl for _ in eval_sids]
    y_simple = [_simple_rule_predict(sessions_by_id[sid]) for sid in eval_sids]

    per_rule: dict[str, dict[str, object]] = {}
    total_sessions = len(eval_sids)
    for rule_id in sorted(
        {"R-BRUTE-S", "R-BRUTE-IP", "R-RECON", "R-TRANSFER", "R-EXEC", "R-CLEAN"}
    ):
        sids_hit = sorted(sid for sid in rule_hit_sessions.get(rule_id, set()) if sid in labels_a1)
        expected_cls = RULE_EXPECTED_CLASS[rule_id]
        correct_hits = sum(1 for sid in sids_hit if labels_a1[sid] == expected_cls)
        per_rule[rule_id] = {
            "target_class": expected_cls,
            "hits": len(sids_hit),
            "coverage": wilson_ci(len(sids_hit), total_sessions),
            "precision_on_hits": wilson_ci(correct_hits, len(sids_hit)),
        }

    return {
        "evaluated_sessions": total_sessions,
        "classes": list(BEHAVIOUR_CLASSES),
        "rules_model": classification_metrics(y_true, y_pred),
        "baselines": {
            "majority_class": {
                "majority_label": majority_lbl,
                **classification_metrics(y_true, y_maj),
            },
            "simple_keyword_rule": classification_metrics(y_true, y_simple),
        },
        "per_rule": per_rule,
        "annotator_agreement": cohen_kappa(labels_a1, labels_a2),
        "error_examples": _pick_error_examples(
            sessions_by_id, labels_a1, labels_a2, preds, hits_by_sid
        ),
    }
