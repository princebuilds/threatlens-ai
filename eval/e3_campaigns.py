"""E3 evaluation: campaign correlation metrics, review sheet, and false-merge guards."""

from __future__ import annotations

from collections import Counter

from app.campaigns import correlate
from app.ingest_cowrie import parse_text
from app.sessions import EMPTY_SHA256, Session, build_sessions
from eval.stats import wilson_ci
from tests.synthetic import dataset as baseline_synthetic_dataset


def run_false_merge_guards() -> dict[str, bool]:
    """Verify strong-indicator correlation guards against known false-merge traps."""
    sessions = build_sessions(parse_text(baseline_synthetic_dataset()))
    camps = correlate(sessions)
    merged_sets = [set(c.session_ids) for c in camps]

    # s-E & s-F share EMPTY_SHA256 only -> must NOT merge
    empty_hash_ok = not any("s-E" in m or "s-F" in m for m in merged_sets)
    # s-C has only 2 generic commands ('uname -a', 'whoami') -> must NOT merge
    short_cmd_ok = not any("s-C" in m for m in merged_sets)

    # Extra explicit shared-IP-only guard test (same src_ip, no shared hash/url/fingerprint)
    ip_only_raw = "\n".join(
        [
            '{"eventid":"cowrie.session.connect","session":"ipg-1",'
            '"src_ip":"192.0.2.250","timestamp":"2026-01-20T10:00:00Z"}',
            '{"eventid":"cowrie.command.input","session":"ipg-1",'
            '"src_ip":"192.0.2.250","timestamp":"2026-01-20T10:00:01Z","input":"uname -a"}',
            '{"eventid":"cowrie.session.connect","session":"ipg-2",'
            '"src_ip":"192.0.2.250","timestamp":"2026-01-20T10:05:00Z"}',
            '{"eventid":"cowrie.command.input","session":"ipg-2",'
            '"src_ip":"192.0.2.250","timestamp":"2026-01-20T10:05:01Z","input":"id"}',
        ]
    )
    ip_camps = correlate(build_sessions(parse_text(ip_only_raw)))
    shared_ip_ok = len(ip_camps) == 0

    return {
        "empty_sha256_not_merged": empty_hash_ok,
        "short_command_list_not_merged": short_cmd_ok,
        "shared_ip_only_not_merged": shared_ip_ok,
    }


def run_e3(sessions: list[Session], labels: dict[str, str]) -> dict[str, object]:
    camps = sorted(correlate(sessions), key=lambda c: (-len(c.session_ids), c.campaign_id))
    size_counts = Counter(len(c.session_ids) for c in camps)
    in_campaign = {sid for c in camps for sid in c.session_ids}

    payload_sids = [sid for sid, lbl in labels.items() if lbl == "payload_drop"]
    payload_grouped = [sid for sid in payload_sids if sid in in_campaign]

    review_sheet = []
    for c in camps[:20]:
        review_sheet.append(
            {
                "campaign_id": c.campaign_id,
                "session_count": len(c.session_ids),
                "session_ids": c.session_ids,
                "source_ips": c.source_ips,
                "shared_indicators": c.shared_indicators,
                "first_seen": c.first_seen,
                "last_seen": c.last_seen,
                "manual_precision_verdict": "PENDING_HUMAN_REVIEW",
            }
        )

    guards = run_false_merge_guards()
    return {
        "campaign_count": len(camps),
        "total_sessions": len(sessions),
        "sessions_in_campaigns": len(in_campaign),
        "campaign_size_distribution": {str(k): size_counts[k] for k in sorted(size_counts)},
        "payload_sessions_grouped": wilson_ci(len(payload_grouped), len(payload_sids)),
        "false_merge_guards": guards,
        "all_false_merge_guards_passed": all(guards.values()),
        "empty_sha256_constant": EMPTY_SHA256,
        "review_sheet": review_sheet,
    }
