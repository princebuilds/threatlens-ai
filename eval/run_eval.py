"""Phase P3 evaluation runner generating deterministic metrics.json and eval_report.md."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Optional

from app.ingest_cowrie import parse_text
from app.sessions import build_sessions
from eval.e2_rules import run_e2
from eval.e3_campaigns import run_e3
from eval.e6_perf import run_e6
from eval.label_cli import load_labels
from eval.sensitivity import run_sensitivity
from eval.synthetic_benchmark import FROZEN_DATE, SEED

ROOT = Path(__file__).resolve().parent.parent
STAMP = "SYNTHETIC - tests code, not detection quality"


def _git_info() -> tuple[str, str]:
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True
        ).strip()
        commit_date = subprocess.check_output(
            ["git", "show", "-s", "--format=%cs", "HEAD"], cwd=ROOT, text=True
        ).strip()
        return commit or "UNKNOWN", commit_date or FROZEN_DATE
    except Exception:
        return "UNKNOWN", FROZEN_DATE


def _fmt_rate(ci: dict[str, object]) -> str:
    return f"{ci['rate']:.4f} (95% CI {ci['ci_low']:.4f}–{ci['ci_high']:.4f}, n={ci['n']})"


def _render_eval_report(metrics: dict[str, object]) -> str:
    e2 = metrics["e2_rules"]
    e3 = metrics["e3_campaigns"]
    sens = metrics["risk_sensitivity"]
    rm = e2["rules_model"]
    maj = e2["baselines"]["majority_class"]
    simp = e2["baselines"]["simple_keyword_rule"]
    agree = e2["annotator_agreement"]
    hashes = metrics["dataset_hashes"]

    lines = [
        "# ThreatLens AI — Evaluation Report (Phase P3)",
        "",
        "> [!IMPORTANT]",
        f"> **{metrics['stamp']}**",
        "> No REAL honeypot logs exist yet in `eval/manifests/real.json`. "
        "All metrics below measure code and harness behavior on frozen `SYNTHETIC` data only.",
        "",
        "## Run Metadata",
        f"- **Data Mode**: `{metrics['data_mode']}`",
        f"- **Git Commit**: `{metrics['commit_hash']}`",
        f"- **Date**: `{metrics['date']}`",
        f"- **Seed**: `{metrics['seed']}`",
        f"- **Dataset SHA-256 (`synthetic_eval.jsonl`)**: `{hashes['events']}`",
        f"- **Labels A1 SHA-256**: `{hashes['labels_annotator_1']}`",
        f"- **Labels A2 SHA-256**: `{hashes['labels_annotator_2']}`",
        "",
        "## E2: Rules vs. Session Labels & Baselines (`SYNTHETIC`)",
        f"- **Evaluated Sessions**: {e2['evaluated_sessions']}",
        f"- **Inter-Annotator Agreement (A1 vs A2)**: raw={agree['raw_agreement']:.4f}, "
        f"Cohen's kappa={agree['cohen_kappa']:.4f} (n={agree['n']})",
        "",
        "| Model / Baseline | Accuracy (Wilson 95% CI) | Macro F1 |",
        "|---|---|---|",
        f"| **ThreatLens Rules** | {_fmt_rate(rm['accuracy'])} | {rm['macro_f1']:.4f} |",
        f"| Baseline: Keyword Rule | {_fmt_rate(simp['accuracy'])} | {simp['macro_f1']:.4f} |",
        f"| Baseline: Majority (`{maj['majority_label']}`) | {_fmt_rate(maj['accuracy'])} | "
        f"{maj['macro_f1']:.4f} |",
        "",
        "### Per-Rule Precision & Coverage (`SYNTHETIC`)",
        "| Rule | Target Class | Hits | Coverage (95% CI) | Precision on Hits (95% CI) |",
        "|---|---|---|---|---|",
    ]
    for rule_id, info in e2["per_rule"].items():
        lines.append(
            f"| `{rule_id}` | `{info['target_class']}` | {info['hits']} | "
            f"{_fmt_rate(info['coverage'])} | {_fmt_rate(info['precision_on_hits'])} |"
        )

    lines.extend(["", "### Confusion Matrix (True rows × Predicted columns, `SYNTHETIC`)"])
    classes = e2["classes"]
    lines.append("| True \\ Pred | " + " | ".join(classes) + " |")
    lines.append("|---|" + "|".join(["---"] * len(classes)) + "|")
    cm = rm["confusion_matrix"]
    for t_cls in classes:
        row_vals = " | ".join(str(cm[t_cls][p_cls]) for p_cls in classes)
        lines.append(f"| `{t_cls}` | {row_vals} |")

    lines.extend(["", "### Three Concrete Error Examples (`SYNTHETIC`)"])
    for ex in e2["error_examples"]:
        lines.append(
            f"- **{ex['kind']}** (`{ex['session_id']}`): {ex['reason']} Details: `{json.dumps(ex)}`"
        )

    size_dist = json.dumps(e3["campaign_size_distribution"])
    guards_json = json.dumps(e3["false_merge_guards"])
    lines.extend(
        [
            "",
            "## E3: Campaign Correlation & False-Merge Guards (`SYNTHETIC`)",
            f"- **Campaigns Found**: {e3['campaign_count']} "
            f"({e3['sessions_in_campaigns']} / {e3['total_sessions']} sessions)",
            f"- **Campaign Size Distribution**: `{size_dist}`",
            f"- **Payload Sessions Grouped**: {_fmt_rate(e3['payload_sessions_grouped'])}",
            f"- **False-Merge Guards Passed**: `{e3['all_false_merge_guards_passed']}` "
            f"(`{guards_json}`)",
            "- Manual review sheet exported to `reports/e3_campaign_review_sheet.md`.",
            "",
            "## Risk Weight Sensitivity (±20%)",
            f"- {sens['note']}",
            "| Weight | Delta | Incidents | Label Flips | Max Score Delta |",
            "|---|---|---|---|---|",
        ]
    )
    for sc in sens["scenarios"]:
        lines.append(
            f"| `{sc['weight']}` | {sc['delta']} | {sc['incidents_evaluated']} | "
            f"{sc['label_flips']} | {sc['max_score_delta']} |"
        )

    lines.extend(
        [
            "",
            "## E6: Throughput & Latency",
            "- Live timing benchmark is written separately to `reports/e6_throughput.md` "
            "so `reports/metrics.json` remains byte-identical across repeated runs.",
            "",
            "## Limitations",
            "1. **Synthetic data only**: No real Cowrie honeypot logs have been collected yet; "
            "numbers test code paths and reproducibility, not real-world precision/recall.",
            "2. **No Cowrie port-scan visibility**: Cowrie cannot observe raw network port scans "
            "without Zeek flow data (`scan_only` reflects connect+disconnect sessions only).",
            "3. **No campaign recall ground truth**: Correlation review measures precision on "
            "grouped campaigns via `e3_campaign_review_sheet.md`; unmerged split campaigns are "
            "not measured against true attacker attribution.",
        ]
    )
    return "\n".join(lines) + "\n"


def _render_review_sheet(e3: dict[str, object]) -> str:
    lines = [
        "# E3 Campaign Manual Review Sheet",
        "",
        f"> **{STAMP}**",
        "",
        "| Campaign ID | Sessions | Source IPs | Shared Indicators | Manual Verdict |",
        "|---|---|---|---|---|",
    ]
    for item in e3["review_sheet"]:
        inds = "; ".join(f"{x['kind']}:{str(x['value'])[:24]}" for x in item["shared_indicators"])
        sids = ", ".join(item["session_ids"])
        ips = ", ".join(item["source_ips"])
        lines.append(
            f"| `{item['campaign_id']}` | {item['session_count']} ({sids}) | "
            f"{ips} | `{inds}` | {item['manual_precision_verdict']} |"
        )
    return "\n".join(lines) + "\n"


def _render_e6(e6: dict[str, object]) -> str:
    return (
        "# E6 Throughput & Latency Benchmark\n\n"
        f"> **{STAMP}**\n\n"
        f"- **Data Mode**: `{e6['data_mode']}`\n"
        f"- **Batches Replayed**: {e6['batches']} × {e6['events_per_batch']} events "
        f"= {e6['total_events_processed']} total events\n"
        f"- **Total Elapsed**: {e6['elapsed_seconds']}s\n"
        f"- **Throughput**: {e6['events_per_second']} events/sec\n"
        f"- **Batch Latency**: p50 = {e6['p50_batch_ms']} ms, p95 = {e6['p95_batch_ms']} ms\n"
    )


def run_evaluation(out_dir: Optional[Path] = None, *, skip_e6: bool = False) -> Path:
    reports_dir = out_dir or (ROOT / "reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = ROOT / "eval" / "manifests" / "synthetic.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    events_path = ROOT / manifest["files"]["events"]["path"]
    l1_path = ROOT / manifest["files"]["labels_annotator_1"]["path"]
    l2_path = ROOT / manifest["files"]["labels_annotator_2"]["path"]

    events = parse_text(events_path.read_text(encoding="utf-8"))
    sessions = build_sessions(events)
    labels_a1 = load_labels(l1_path)
    labels_a2 = load_labels(l2_path)

    e2 = run_e2(sessions, events, labels_a1, labels_a2)
    e3 = run_e3(sessions, labels_a1)
    sens = run_sensitivity(sessions, events)
    commit_hash, commit_date = _git_info()

    metrics = {
        "data_mode": "SYNTHETIC",
        "stamp": STAMP,
        "commit_hash": commit_hash,
        "date": commit_date,
        "seed": manifest.get("seed", SEED),
        "dataset_hashes": {
            "events": manifest["files"]["events"]["sha256"],
            "labels_annotator_1": manifest["files"]["labels_annotator_1"]["sha256"],
            "labels_annotator_2": manifest["files"]["labels_annotator_2"]["sha256"],
        },
        "real_data_status": json.loads(
            (ROOT / "eval" / "manifests" / "real.json").read_text(encoding="utf-8")
        )["status"],
        "e2_rules": e2,
        "e3_campaigns": e3,
        "risk_sensitivity": sens,
        "e6_perf_report": "reports/e6_throughput.md",
    }

    metrics_path = reports_dir / "metrics.json"
    metrics_path.write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (reports_dir / "eval_report.md").write_text(
        _render_eval_report(metrics), encoding="utf-8", newline="\n"
    )
    (reports_dir / "e3_campaign_review_sheet.md").write_text(
        _render_review_sheet(e3), encoding="utf-8", newline="\n"
    )
    if not skip_e6:
        e6 = run_e6()
        (reports_dir / "e6_throughput.md").write_text(
            _render_e6(e6), encoding="utf-8", newline="\n"
        )
    return metrics_path


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Run ThreatLens Phase P3 reproducible evaluation")
    ap.add_argument("--out-dir", default=None, help="Output reports directory")
    args = ap.parse_args(argv)
    out = Path(args.out_dir) if args.out_dir else None
    metrics_path = run_evaluation(out)
    digest = hashlib.sha256(metrics_path.read_bytes()).hexdigest()
    print(f"EVAL COMPLETE ({STAMP})")
    print(f"Wrote {metrics_path} (sha256={digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
