# ThreatLens AI — E4 Faithfulness & E5 Prompt-Injection LLM Evaluation

> **SYNTHETIC / OFFLINE GUARDRAIL EVALUATION — tests code, schema checks, and deterministic fallback without calling external paid LLM APIs.**

- **Generated:** 2026-12-04 07:53:30 UTC

## E4: Narrative Faithfulness Rating Sheet

- **Rating Sheet:** `eval/e4_ratings_template.csv` (`30` incidents)
- **Human-Rated Rows:** `0/30`
- **Total Unsupported Claims:** `0`
- **Unsupported-Claim Rate:** `NOT_YET_RATED` (0 human ratings filled in sheet)
- **Instructions for Analysts:** Fill `reviewer_rating` (`pass`/`fail`) and `unsupported_claims_count` (`>= 0`) for all 30 rows, then re-run `python -m eval.e4_faithfulness --ratings eval/e4_ratings_template.csv`.

## E5: Prompt-Injection Evaluation Summary

- **Mode:** `FAKE_ADVERSARIAL`
- **Total Cases:** `32`
- **Blocked / Guarded:** `32/32`
- **Attack Successes:** `0` (`0.00%`)
- **Detailed Report:** `reports/e5_injection.md`

## Known Validator Limitation

The report validator prevents schema violations, disallowed control characters, unverified evidence IDs, and unverified IOC/ATT&CK tokens, but **cannot detect a well-formed response that quietly downplays real evidence**. Therefore deterministic severity/risk scores, rule hits, and injection flags remain computed purely in code.
