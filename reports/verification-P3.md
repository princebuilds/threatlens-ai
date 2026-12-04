# Verification Report — Phase P3 (Detection, Correlation & Evaluation Harness)

- **Date**: 2026-12-04
- **Data Mode**: `SYNTHETIC - tests code, not detection quality` (no REAL honeypot data exists yet)
- **Environment**: Windows PowerShell, Python 3.13.15 (`.venv`), no GNU `make`, no Docker locally.

## Commands Run & Exact Output Summary

1. `.\.venv\Scripts\python.exe tasks.py lint`
   - Exit code: `0`
   - Output: `All checks passed!`
2. `.\.venv\Scripts\python.exe -m ruff format --check .`
   - Exit code: `0`
   - Output: `57 files already formatted`
3. `.\.venv\Scripts\python.exe tasks.py eval` (Run 1)
   - Exit code: `0`
   - `reports/metrics.json` SHA-256: `02F114FD0F7AE92B8F3437D58924E576FA6F1FA0365A50CC63CB07D4A311935E`
4. `.\.venv\Scripts\python.exe tasks.py eval` (Run 2)
   - Exit code: `0`
   - `reports/metrics.json` SHA-256: `02F114FD0F7AE92B8F3437D58924E576FA6F1FA0365A50CC63CB07D4A311935E` (`identical=True`)
5. `.\.venv\Scripts\python.exe -m pytest -q tests/test_eval_reproducible.py`
   - Exit code: `0`
   - Output: `4 passed, 1 warning in 1.70s`
6. `.\.venv\Scripts\python.exe tasks.py test`
   - Exit code: `0`
   - Output: `33 passed, 1 warning in 4.17s` (all 16 baseline + 8 P1 + 2 P6 + 3 Audit + 4 P3 tests)
7. `.\.venv\Scripts\python.exe scripts\scan_secrets.py`
   - Exit code: `0`
   - Output: `Secret scan clean: 87 tracked files + full git history scanned, 0 matches.`

## Verified
- Separate frozen manifests (`eval/manifests/synthetic.json` and absent `eval/manifests/real.json`) with fixed `seed=202703` and SHA-256 hashes.
- Session labeling CLI (`eval/label_cli.py`) redacting passwords, recording labels, and computing raw agreement + Cohen's kappa (`0.9369` on synthetic dual-annotator set).
- E2 rule vs label evaluation, 5-class confusion matrix, Wilson 95% CIs, majority-class & simple-keyword baselines, per-rule precision/coverage, and 3 concrete error examples (`false_positive`, `miss`, `ambiguous`).
- E3 campaign correlation metrics, `reports/e3_campaign_review_sheet.md`, and false-merge guards (`empty_sha256_not_merged`, `short_command_list_not_merged`, `shared_ip_only_not_merged` all `True`).
- Risk weight `±20%` sensitivity analysis (`rule_severity`, `campaign_size`, `abuse_score`, `ml_prob`).
- E6 replay throughput (`28324.8 events/sec`, p50 `1.28 ms`, p95 `2.37 ms` on `SYNTHETIC` batches) written to `reports/e6_throughput.md`.
- `GET /evaluation` endpoint returning `{available: true, data_mode, stamp, metrics}` when present, `{available: false, reason}` when absent, and enforcing `TL_API_TOKEN`.

## NOT Verified
- **Real Cowrie honeypot precision/recall/manual campaign review**: No real honeypot logs exist yet (`eval/manifests/real.json` is `absent`); all numbers test code paths on `SYNTHETIC` data only.
- **Python 3.12 / Linux CI run for P3**: Pending user commit & `git push` to GitHub Actions.
- **UI Evaluation page**: Scheduled for Prompt D (Phase P6b).
