# ThreatLens AI — Audit Report (Prompt A)

- **Date**: 2026-12-04
- **Workspace**: `C:\Users\princ\Downloads\CU hackathon\threatlens` (via `c:\Users\princ\Downloads\hackathon saloni\threatlens`)

## 1. Phase Inventory (Verified Against Files on Disk)

| Phase | Status | Code, Tests & Reports Found on Disk |
|---|---|---|
| **P0** | Done | `tasks.py`, `Makefile`, `pyproject.toml`, `requirements.lock`, `requirements-dev.txt`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `docs/ARCHITECTURE.md`, `docs/SOURCES.md`, `reports/verification-P0.md` |
| **P1** | Done | `app/db.py`, `app/ingest_cowrie.py`, `app/main.py` (`/ingest/cowrie`, `/ingest/rejections`), `shipper/threatlens_shipper.py`, `tests/test_ingest_hardening.py`, `tests/test_shipper.py`, `reports/verification-P1.md` |
| **P2** | **NOT DONE** | Intentionally skipped; no multi-tenant `tenant_id`, user accounts, RBAC, or audit_log tables exist. |
| **P3** | **NOT DONE** | `eval/` directory does not exist; `tasks.py eval` is a no-fabrication stub. |
| **P4** | **NOT DONE** | `data/iot23/` missing; only starter prototype `ml/train_flow_rf.py` exists (`SYNTHETIC` note). |
| **P5** | **NOT DONE** | Only starter `app/llm_guard.py` + `tests/test_llm_security.py` exist; no budget guard, Gemini adapter, or 30+ case injection suite. |
| **P6** | Done | `ui/` (React + TS + Vite + Cytoscape + Playwright E2E/XSS), `app/main.py` (`/overview`, `/incidents/{id}/timeline`, `/demo/load-synthetic`, `/theme-init.js`, `/`), `tests/test_ui_api.py`, `docs/screenshots/`, `reports/verification-P6.md` |
| **P7** | **NOT DONE** | `/healthz` added in Audit; `/readyz`, `/metrics`, backup/restore, `SECURITY.md`, `docs/THREAT_MODEL.md`, `pip-audit` CI not done yet. |
| **P8** | **NOT DONE** | `docs/REPRODUCE.md`, `docs/CLAIMS.md`, `docs/LIMITS.md`, `reports/slide_numbers.json` not done yet. |
| *Note* | Missing doc | `docs/MASTER_PROMPT.md` does not exist on disk yet. |

## 2. Audit Findings Table

| Finding | Severity | Fixed? | Evidence |
|---|---|---|---|
| API had zero authentication when P2 was skipped (`TL_API_TOKEN` not supported; `/healthz` missing) | High | Yes | Added `/healthz` and optional `TL_API_TOKEN` Bearer auth (`hmac.compare_digest`) in `app/main.py`, `sessionStorage` token prompt in `ui/src/App.tsx` + `ui/src/api/client.ts`; verified by `test_optional_bearer_token_and_healthz_exempt` and Playwright test 4. |
| `docker-compose.yml` bound host port `8000:8000` (`0.0.0.0`) instead of `127.0.0.1` | Medium | Yes | Updated `docker-compose.yml` to `127.0.0.1:8000:8000` and passed `TL_API_TOKEN`; verified `tasks.py` and `ui/playwright.config.ts` bind `127.0.0.1`. |
| Missing explicit local/demo exposure warning in `README.md` | Low | Yes | Added required notice in `README.md` (`"No user accounts. For local or demo use. Never expose this API to the internet without TL_API_TOKEN and a reverse proxy."`). |
| Error responses were inconsistent (`{"detail": ...}` vs validation shapes) and `Review.note` silently truncated `>500` chars | Medium | Yes | Added `_request_id_for`, `HTTPException`, `RequestValidationError`, and `500` handlers returning `{error, message, request_id}` with zero tracebacks; validated `Review.note` (`max_length=500`, no control chars), `sensor_id`, and `limit`; verified by `test_consistent_error_contract_and_input_validation_all_routes`. |
| No automated secret regex scanner for repo & git history | Medium | Yes | Added stdlib `scripts/scan_secrets.py`; ran across 82+ tracked files + `git log -p --all` -> `0` matches. |
| No concurrent multi-thread ingest or restart-persistence tests | Medium | Yes | Added `test_concurrent_ingest_idempotency_wal_and_restart_persistence` in `tests/test_audit_security_validation.py` (2 threads, WAL check, idempotency, reload persistence). |
| Unused dead method `api.getIncident` in `ui/src/api/client.ts` | Low | Yes | Removed unused `getIncident` from `ui/src/api/client.ts`; `ruff --select F401,F841,F811` and `tsc --noEmit` (`noUnusedLocals`) clean. |
| `reports/verification-P6.md` had stale timing/test snapshot from before `theme-init.js` + `_db_lock` fix | Low | Yes | Reconciled `reports/verification-P6.md` with post-fix P6 outputs (`26 passed in 3.24s`, `3 passed in 12.5s`). |
| `dangerouslySetInnerHTML`, SQL injection, CSP, CORS, request size limits | Info | Verified clean | `git grep dangerouslySetInnerHTML -- ui/` returned 0 matches; all SQL uses `?` bindings; CSP has `script-src 'self'`; CORS locked to `TL_CORS_ORIGINS`; `TL_MAX_INGEST_BYTES` enforced. |
| Multi-tenant isolation, RBAC, rate limiting (Phase P2) | High (known gap) | No (out of scope) | P2 intentionally skipped; mitigated for single-user local/demo via `127.0.0.1` bind + optional `TL_API_TOKEN`. |
| Docker multi-stage build & Python 3.12 Linux CI execution for latest audit commit | Info | Pending CI | Docker Desktop is not installed locally; verified only by GitHub Actions after user pushes. |

## 3. Baseline Re-Run & Post-Fix Verification Outputs

- `.\.venv\Scripts\python.exe tasks.py lint`: `All checks passed!`
- `.\.venv\Scripts\python.exe -m ruff format --check .`: `44 files already formatted`
- `.\.venv\Scripts\python.exe tasks.py test`: `29 passed, 1 warning in 3.32s` (all 16 baseline + 8 P1 + 2 P6 + 3 audit tests pass)
- `.\.venv\Scripts\python.exe tasks.py demo`: `DEMO DATASET: SYNTHETIC (39 normalized events, 5 incidents)`
- `.\.venv\Scripts\python.exe scripts\scan_secrets.py`: `Secret scan clean: 82 tracked files + full git history scanned, 0 matches.`
- `cd ui && npm.cmd ci && npm.cmd run lint && npm.cmd run build && npx.cmd playwright test --reporter=list`:
  - `npm ci`: `added 135 packages, and audited 136 packages`, `found 0 vulnerabilities`
  - `npm run lint`: `eslint .` clean
  - `npm run build`: `tsc --noEmit && vite build` clean (`523ms`)
  - `npx playwright test`: `4 passed (8.8s)`
