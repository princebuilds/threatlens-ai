# ThreatLens AI - project identity (keep this file short)

Team CHAOS CODERS | CODEFORT 2027 | PS-4 (AI/ML for Security).
Goal: a verifiable, self-hostable, SaaS-style product that turns honeypot logs into correlated, evidence-cited threat intelligence.

Pipeline: Cowrie JSON -> normalized events -> sessions -> rules (MITRE ATT&CK) -> campaign correlation
-> enrichment -> secure LLM report (validated) -> analyst decision -> STIX 2.1 export.

Stack: Python 3.12, FastAPI, SQLite (Postgres-ready via env), pytest, React + TypeScript + Vite, Docker Compose.
Layout: app/ backend | ml/ flow model | eval/ evaluation harness | ui/ dashboard | tests/ | docs/
Commands (create if missing): make test | make eval | make lint | make demo
Baseline: the starter repo passes 16 tests (pytest -q). Never reduce that.

Non-negotiables (details in .agents/rules/):
1. Honesty: never invent numbers, datasets, citations or results. Every metric comes from `make eval`.
2. Risk, rule hits and flags are computed by code only. The LLM explains; it never detects, scores or acts.
3. Attacker-controlled text is untrusted data everywhere (LLM prompts, UI, SQL, logs).
4. Zero-cost: only free tiers or local tools. Ask before adding anything that can bill.
5. Every task ends with a runnable test command and a short written verification report.
