"""Phase P3 reproducibility, stats, labeling CLI, E2/E3/sensitivity, and /evaluation API tests."""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from eval.label_cli import compute_agreement_from_files, run_labeling_session
from eval.run_eval import STAMP, run_evaluation
from eval.stats import cohen_kappa, wilson_ci


def test_eval_twice_produces_identical_metrics_hash(tmp_path: Path) -> None:
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"

    m1 = run_evaluation(out1, skip_e6=True)
    m2 = run_evaluation(out2, skip_e6=True)

    h1 = hashlib.sha256(m1.read_bytes()).hexdigest()
    h2 = hashlib.sha256(m2.read_bytes()).hexdigest()
    assert h1 == h2

    data = json.loads(m1.read_text(encoding="utf-8"))
    assert data["data_mode"] == "SYNTHETIC"
    assert data["stamp"] == STAMP
    assert data["real_data_status"] == "absent"
    assert data["seed"] == 202703
    assert data["dataset_hashes"]["events"]

    e2 = data["e2_rules"]
    assert e2["evaluated_sessions"] == 60
    assert len(e2["error_examples"]) == 3
    assert {ex["kind"] for ex in e2["error_examples"]} == {
        "false_positive",
        "miss",
        "ambiguous",
    }
    assert 0.0 < e2["annotator_agreement"]["cohen_kappa"] < 1.0
    assert "majority_class" in e2["baselines"]
    assert "simple_keyword_rule" in e2["baselines"]

    e3 = data["e3_campaigns"]
    assert e3["all_false_merge_guards_passed"] is True
    assert 1 <= len(e3["review_sheet"]) <= 20

    sens = data["risk_sensitivity"]
    assert len(sens["scenarios"]) == 8

    report_md = (out1 / "eval_report.md").read_text(encoding="utf-8")
    assert STAMP in report_md
    assert "Limitations" in report_md


def test_wilson_ci_and_cohen_kappa_math() -> None:
    ci = wilson_ci(8, 10)
    assert ci["rate"] == 0.8
    assert 0.4 < ci["ci_low"] < 0.8 < ci["ci_high"] < 1.0
    assert wilson_ci(0, 0)["rate"] == 0.0

    perfect = cohen_kappa(
        {"s1": "recon", "s2": "brute_force"}, {"s1": "recon", "s2": "brute_force"}
    )
    assert perfect["raw_agreement"] == 1.0
    assert perfect["cohen_kappa"] == 1.0


def test_labeling_cli_records_without_leaking_passwords(tmp_path: Path, capsys) -> None:
    sample_events = tmp_path / "events.jsonl"
    sample_events.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "eventid": "cowrie.login.failed",
                        "session": "s-lbl-1",
                        "src_ip": "192.0.2.5",
                        "timestamp": "2026-01-20T10:00:00Z",
                        "username": "root",
                        "password": "ULTRA-SECRET-PASSWORD",
                    }
                ),
                json.dumps(
                    {
                        "eventid": "cowrie.command.input",
                        "session": "s-lbl-2",
                        "src_ip": "192.0.2.6",
                        "timestamp": "2026-01-20T10:01:00Z",
                        "input": "uname -a",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    a1 = tmp_path / "a1.jsonl"
    a2 = tmp_path / "a2.jsonl"

    ans1 = iter(["2", "3"])
    assert run_labeling_session(sample_events, a1, "ann-1", input_fn=lambda _: next(ans1)) == 2
    captured = capsys.readouterr().out
    assert "ULTRA-SECRET-PASSWORD" not in captured

    ans2 = iter(["brute_force", "other"])
    assert run_labeling_session(sample_events, a2, "ann-2", input_fn=lambda _: next(ans2)) == 2
    agree = compute_agreement_from_files(a1, a2)
    assert agree["n"] == 2
    assert agree["raw_agreement"] == 0.5


def test_evaluation_endpoint_available_missing_and_auth(tmp_path: Path, monkeypatch) -> None:
    metrics_file = tmp_path / "metrics.json"
    monkeypatch.setenv("TL_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("TL_ENRICH_DB", str(tmp_path / "e.db"))
    monkeypatch.setenv("TL_EVAL_METRICS_PATH", str(metrics_file))
    monkeypatch.delenv("TL_API_TOKEN", raising=False)

    import app.main as main_mod

    importlib.reload(main_mod)
    client = TestClient(main_mod.app)

    missing = client.get("/evaluation")
    assert missing.status_code == 200
    assert missing.json()["available"] is False
    assert "reason" in missing.json()

    run_evaluation(tmp_path, skip_e6=True)
    present = client.get("/evaluation")
    assert present.status_code == 200
    body = present.json()
    assert body["available"] is True
    assert body["data_mode"] == "SYNTHETIC"
    assert body["stamp"] == STAMP
    assert body["metrics"]["e2_rules"]["evaluated_sessions"] == 60

    # Respects TL_API_TOKEN when set
    monkeypatch.setenv("TL_API_TOKEN", "eval-secret")
    assert client.get("/evaluation").status_code == 401
    assert (
        client.get("/evaluation", headers={"Authorization": "Bearer eval-secret"}).status_code
        == 200
    )
