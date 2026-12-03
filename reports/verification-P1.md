# Verification Report — Phase P1 (Ingestion, Sensor Onboarding & Data Integrity)

- **Date**: 2026-12-03
- **Environment**: Windows PowerShell, Python 3.13.15 (`.venv`), `make` not installed, Docker Desktop not installed.

## Commands Run & Exact Output Summary

1. `.\.venv\Scripts\python.exe -m ruff format --check .`
   - Exit code: `0`
   - Output: `37 files already formatted`
2. `.\.venv\Scripts\python.exe tasks.py lint`
   - Exit code: `0`
   - Output: `All checks passed!` (`ruff check .`)
3. `.\.venv\Scripts\python.exe -m pytest -q tests/test_ingest_hardening.py tests/test_shipper.py`
   - Exit code: `0`
   - Output: `8 passed, 1 warning in 3.16s`
4. `.\.venv\Scripts\python.exe tasks.py test`
   - Exit code: `0`
   - Output: `24 passed, 1 warning in 2.82s` (16 baseline tests + 8 Phase P1 tests; `StarletteDeprecationWarning` on `httpx` in `fastapi.testclient`)
5. `.\.venv\Scripts\python.exe tasks.py demo`
   - Exit code: `0`
   - Output: `DEMO DATASET: SYNTHETIC (39 normalized events, 5 incidents)`
6. `.\.venv\Scripts\python.exe shipper/threatlens_shipper.py --file tests/data/synthetic_cowrie.jsonl --url http://localhost:8000 --key TEST --dry-run`
   - Exit code: `0`
   - Output: `DRY-RUN: batches=1 lines=39 new_events=0 offset=6734 target=http://localhost:8000/ingest/cowrie sensor_id=sensor-01`

## Verified
- Streaming `/ingest/cowrie` body limit (`TL_MAX_INGEST_BYTES`, HTTP 413 with transaction rollback) and per-line byte limit (`TL_MAX_LINE_BYTES`, bounded-memory drop + `line_too_long` rejection).
- Unknown-event tolerance (`skipped_events`), malformed JSON/missing fields (`malformed_lines`), and validation of future timestamps (`TL_MAX_FUTURE_SKEW_SECONDS`), invalid IPs, invalid ports, invalid durations, and empty session IDs (`rejected_events`).
- Rejection persistence in `ingest_rejections` and inspection via `GET /ingest/rejections` (zero silent drops).
- Idempotent re-ingest returning accurate `new_events` and `duplicate_events` counts.
- SQLite `WAL` journal mode, `schema_version` table, idempotent migration from legacy v0 schema (backfilling `session_id`, `source_ip`, `timestamp_utc`), and indexes (`idx_events_session_id`, `idx_events_source_ip`, `idx_events_timestamp_utc`).
- Standalone `shipper/threatlens_shipper.py` (stdlib + `requests` only) tested against a local fake HTTP server: batching, `X-API-Key` header, position file persistence across restarts, exponential backoff retry, partial batch recovery, and `--dry-run`.
- Detection, risk scoring, and LLM guard logic remain untouched; all 16 baseline tests continue to pass.

## NOT Verified
- **Python 3.12 / Linux & Docker Compose runtime**: Not run locally (no Docker Desktop or Python 3.12 installed locally); relies on GitHub Actions CI (`lint-and-test` and `docker-smoke`).
- **Continuous `--follow` tailing against a live Cowrie VPS**: Tested `ship_once` and restart semantics against a local fake server, not a live multi-day Cowrie deployment with OS logrotate.
- **Server-side API key enforcement**: Shipper sends `X-API-Key`, and server-side multi-tenant authentication/key validation is scheduled for Phase P2.

## Assumptions Made
- With user approval, `T0` in `tests/synthetic.py` was moved from `2027-01-20` to `2026-01-20` so the default `TL_MAX_FUTURE_SKEW_SECONDS=300` guard works without disabling future-timestamp rejection.
- Next risk: verify `shipper/` and `app/db.py` under Python 3.12 in GitHub Actions CI, and enforce `X-API-Key` validation in Phase P2.
