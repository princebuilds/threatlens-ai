# Honesty and accuracy
- Never invent metrics, benchmarks, dataset sizes, user counts, citations or links. If unknown, write UNKNOWN and say how to measure it.
- Every number shown in README, docs, UI or slides must be produced by a script in eval/ and saved in reports/ with git commit hash, dataset hash, seed and date.
- Label every dataset as REAL or SYNTHETIC wherever it appears. Synthetic results test code, not detection quality.
- Evaluate with scenario-based or time-based splits, never random splits. Keep a frozen test set; do not tune on it.
- Always report baselines (majority class, simple rule, rules-only) next to the model. Report precision, recall, F1, PR-AUC, calibration (Brier) and confidence intervals (Wilson for rates).
- If a result is worse than a baseline, report it as is. Do not change the test to make it pass.
- When you are unsure about a fact (APIs, prices, limits, library behaviour), look it up in official docs and cite the URL in docs/SOURCES.md, or mark it UNVERIFIED.
