# ThreatLens AI — Architecture

## 1. End-to-End Pipeline

```text
+-------------------+     +---------------------+     +--------------------+
| Cowrie JSON Logs  | --> | Normalize & Store   | --> | Session Builder    |
| (POST /ingest/    |     | (app/ingest_cowrie) |     | (app/sessions.py)  |
|  cowrie)          |     | raw_events + events |     | per-session IOCs   |
+-------------------+     +---------------------+     +--------------------+
                                                               |
                                                               v
+-------------------+     +---------------------+     +--------------------+
| STIX 2.1 Bundle   | <-- | Analyst Decision    | <-- | Rule Engine        |
| (app/stix_export) |     | (POST /review)      |     | (app/rules.py)     |
| escaped patterns  |     | dismiss/monitor/esc |     | MITRE ATT&CK hits  |
+-------------------+     +---------------------+     +--------------------+
                                   ^                           |
                                   |                           v
+-------------------+     +---------------------+     +--------------------+
| Validated Report  | <-- | Enrichment & Risk   | <-- | Campaign Correlator|
| (app/llm_guard)   |     | (app/enrich.py,     |     | (app/campaigns.py) |
| LLM OR fallback   |     |  app/scoring.py)    |     | Union-Find (strong)|
+-------------------+     +---------------------+     +--------------------+
```

## 2. Module Responsibilities

| Path | Responsibility |
|---|---|
| `app/main.py` | FastAPI HTTP API (`/ingest/cowrie`, `/incidents`, `/incidents/{id}`, `/incidents/{id}/review`, `/incidents/{id}/stix`, `/events/{id}`, `/evaluation`, `/llm/status`, `/security/injection-report`) and SQLite storage. |
| `app/schemas.py` | `NormalizedEvent` Pydantic schema shared across adapters. |
| `app/ingest_cowrie.py` | Maps Cowrie event IDs to `NormalizedEvent` and computes deterministic `event_id` and `raw_event_ref` (SHA-256 of raw line). |
| `app/sessions.py` | Groups normalized events by `session_id`, collects commands, URLs, and non-empty SHA-256 hashes. |
| `app/rules.py` | Deterministic detection rules (`R-BRUTE-S`, `R-BRUTE-IP`, `R-RECON`, `R-TRANSFER`, `R-EXEC`, `R-CLEAN`) mapped to MITRE ATT&CK techniques. |
| `app/campaigns.py` | Union-Find campaign grouping on strong shared indicators only (SHA-256, URL, normalized command fingerprint with `MIN_CMDS = 3`). Never merges on IP alone or empty SHA-256. |
| `app/enrich.py` | AbuseIPDB v2 lookup with local SQLite TTL cache; skips non-public IPs and degrades to `no_api_key` offline. |
| `app/scoring.py` | Code-only deterministic risk priority score (`0–100`, `Low`/`Medium`/`High`). |
| `app/llm_guard.py` | Provider adapters (`none` default, `GeminiClient`, `OpenAIChat`), secret redaction, control-char stripping, injection flagging, strict schema + evidence-ID/IOC/ATT&CK + output-size validator, daily budget guard + content-hash cache, and deterministic fallback. |
| `app/stix_export.py` | Exports STIX 2.1 bundles (`AttackPattern`, `Indicator`, `Relationship`) with escaped STIX patterns. |
| `ml/train_flow_rf.py` | Separate Zeek IoT-23 flow Random Forest prototype using leave-scenario-out splitting (not yet wired into Cowrie pipeline). |
| `tasks.py` / `Makefile` | Cross-platform task runner (`install`, `lint`, `test`, `eval`, `eval-llm`, `demo`, `screenshots`, `up`, `down`). |

## 3. Trust Boundaries & Security Invariants

1. **Untrusted input**: Every Cowrie field (`username`, `password`, `input`, `url`, `filename`) is attacker-controlled data. Raw lines are stored untouched in `raw_events` for evidence inspection and never executed.
2. **Code owns detection & risk**: Rules, injection flags, and risk scores are computed exclusively by deterministic Python code (`app/rules.py`, `app/scoring.py`, `app/llm_guard.py`). The LLM only writes explanatory JSON and cannot alter severity, rule hits, or flags.
3. **LLM output validation & known limit**: Reports must match the strict Pydantic schema and pass size, control-char, evidence-ID, IP/URL/SHA-256, and ATT&CK-ID allowlist checks (`validate_report`). Two failures or daily budget overflow trigger `deterministic_fallback`. Known limit: validation cannot detect a well-formed narrative that quietly downplays real evidence, which is why `risk`, `rule_hits`, and `flags` never depend on LLM output.
4. **Zero-cost / offline default**: `TL_LLM_PROVIDER` defaults to `none`. Without external keys (`ABUSEIPDB_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`), the full API and pipeline run locally at \$0.
