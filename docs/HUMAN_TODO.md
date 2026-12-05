# Human Action Checklist (`docs/HUMAN_TODO.md`)

Tasks below cannot be performed by code or AI agents on synthetic fixtures and require human execution in a real environment.

## 1. Real Honeypot Data Collection (Isolated VPS Only)
- Deploy Cowrie strictly on an isolated cloud VPS (`docker compose -f docker-compose.cowrie.yml up -d`) inside an approved lab network.
- Confirm your hosting provider's Acceptable Use Policy permits operating a passive SSH/Telnet honeypot.
- Collect 2–4 weeks of real Cowrie JSON logs (`./cowrie-log/cowrie.json`), ship them into ThreatLens using `shipper/threatlens_shipper.py`, and re-run `python tasks.py eval` so metrics reflect real telemetry instead of `SYNTHETIC`.
- Never execute, unpack, or open captured honeypot binaries on your workstation.

## 2. Official IoT-23 Dataset Verification
- Download the official IoT-23 labeled dataset from Stratosphere IPS and place it locally (outside git).
- Run `python ml/train_flow_rf.py` against the real IoT-23 capture scenarios (leaving synthetic benchmark mode behind) and record scenario-split PR-AUC, Brier score, and baseline comparisons.

## 3. Dual-Annotator Labeling & E4 Faithfulness Review
- Independently label 100–200 real captured honeypot sessions with two human analysts (`eval/label_cli.py`) to compute genuine inter-annotator Cohen's kappa (replacing the current synthetic two-file kappa).
- Complete all 30 rows in `eval/e4_ratings_template.csv` (`reviewer_rating`, `unsupported_claims_count`, `reviewer_notes`) against a live narrative provider and compute the measured unsupported-claim rate via `python -m eval.e4_faithfulness --ratings eval/e4_ratings_template.csv`.

## 4. On-Demand Live LLM Evaluation
- If you decide to test a non-`none` LLM provider (`TL_LLM_PROVIDER=gemini`, `openai_compatible`, or local Ollama/vLLM), supply your API key or local endpoint outside git and run:
  `python -m eval.e5_injection --live`
- Never commit API keys to git or enable Gemini free-tier logging on sensitive customer/honeypot credentials.

## 5. External Verification & Independent Reproduction
- Verify any external GitHub repositories, baseline numbers, or tool comparisons directly from upstream sources before including them in slides or final docs.
- Have one independent person clone the repository cleanly on another machine (Linux/macOS/Windows) and reproduce `install`, `test`, `eval`, `demo`, and `ui` build/Playwright results.
- Run `git push` manually so GitHub Actions verifies the Linux `Python 3.12` + `docker-smoke` CI jobs, and decide whether to clean up deprecated Phase P6 screenshots in `docs/screenshots/`.
