"""CLI tool for labeling Cowrie sessions and computing inter-annotator agreement."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app.ingest_cowrie import parse_text
from app.sessions import Session, build_sessions
from eval.stats import BEHAVIOUR_CLASSES, cohen_kappa

LABEL_CHOICES = list(BEHAVIOUR_CLASSES)


def load_labels(path: Path) -> dict[str, str]:
    """Load latest label per session_id from a JSONL annotations file."""
    labels: dict[str, str] = {}
    if not path.exists():
        return labels
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        sid = str(row["session_id"])
        lbl = str(row["label"])
        if lbl in BEHAVIOUR_CLASSES:
            labels[sid] = lbl
    return labels


def format_session_summary(session: Session) -> str:
    """Render a session safely (passwords excluded) for human labeling."""
    lines = [
        f"Session: {session.session_id} | IP: {session.source_ip} | "
        f"Proto: {session.protocol or 'unknown'} | Events: {len(session.events)}"
    ]
    for ev in session.events[:25]:
        safe_fields = {k: v for k, v in ev.fields.items() if k != "password" and v is not None}
        lines.append(f"  - [{ev.event_type}] {json.dumps(safe_fields, ensure_ascii=True)}")
    if len(session.events) > 25:
        lines.append(f"  ... ({len(session.events) - 25} more events omitted)")
    return "\n".join(lines)


def run_labeling_session(
    events_path: Path,
    out_path: Path,
    annotator_id: str,
    *,
    data_mode: str = "SYNTHETIC",
    input_fn: Callable[[str], str] = input,
    limit: Optional[int] = None,
) -> int:
    """Interactively display unlabeled sessions and append recorded labels to JSONL."""
    events = parse_text(events_path.read_text(encoding="utf-8", errors="replace"))
    sessions = build_sessions(events)
    existing = load_labels(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    recorded = 0
    menu = " / ".join(f"{i + 1}={lbl}" for i, lbl in enumerate(LABEL_CHOICES))
    with out_path.open("a", encoding="utf-8", newline="\n") as fh:
        for sess in sessions:
            if sess.session_id in existing:
                continue
            if limit is not None and recorded >= limit:
                break
            print("\n" + format_session_summary(sess))
            print(f"Choices: {menu} (s=skip, q=quit)")
            while True:
                raw = input_fn("Label: ").strip().lower()
                if raw == "q":
                    return recorded
                if raw == "s":
                    break
                chosen: Optional[str] = None
                if raw in BEHAVIOUR_CLASSES:
                    chosen = raw
                elif raw.isdigit() and 1 <= int(raw) <= len(LABEL_CHOICES):
                    chosen = LABEL_CHOICES[int(raw) - 1]
                if chosen is None:
                    print(f"Invalid choice. Enter 1..{len(LABEL_CHOICES)}, label name, s, or q.")
                    continue
                record = {
                    "session_id": sess.session_id,
                    "label": chosen,
                    "annotator_id": annotator_id,
                    "data_mode": data_mode,
                    "ts": datetime.now(timezone.utc).isoformat(),
                }
                fh.write(json.dumps(record, sort_keys=True) + "\n")
                recorded += 1
                break
    return recorded


def compute_agreement_from_files(path_a: Path, path_b: Path) -> dict[str, float | int]:
    return cohen_kappa(load_labels(path_a), load_labels(path_b))


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ThreatLens session labeling & agreement CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_label = sub.add_parser("label", help="Interactively label Cowrie sessions")
    p_label.add_argument("--events", required=True, help="Input Cowrie JSONL path")
    p_label.add_argument("--out", required=True, help="Output annotations JSONL path")
    p_label.add_argument("--annotator", required=True, help="Annotator ID")
    p_label.add_argument("--mode", choices=["SYNTHETIC", "REAL"], default="SYNTHETIC")
    p_label.add_argument("--limit", type=int, default=None)

    p_agree = sub.add_parser("agreement", help="Compute raw agreement and Cohen's kappa")
    p_agree.add_argument("--a", required=True, help="Annotator A JSONL path")
    p_agree.add_argument("--b", required=True, help="Annotator B JSONL path")

    args = parser.parse_args(argv)
    if args.cmd == "label":
        count = run_labeling_session(
            Path(args.events),
            Path(args.out),
            args.annotator,
            data_mode=args.mode,
            limit=args.limit,
        )
        print(f"Recorded {count} labels to {args.out}")
        return 0

    res = compute_agreement_from_files(Path(args.a), Path(args.b))
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
