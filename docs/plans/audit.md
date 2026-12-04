# Audit Plan (Prompt A) — ThreatLens AI

- **Workspace**: `c:\Users\princ\Downloads\hackathon saloni\threatlens` (junction to `C:\Users\princ\Downloads\CU hackathon\threatlens`)
- **Date**: 2026-12-04

## Assumptions & Scope
- Do **not** add new product features outside Prompt A security, validation, integrity, audit, and cleanup fixes.
- Do **not** alter detection rules, thresholds, risk weights, or LLM guard logic, and do **not** weaken or delete any of the 26 existing tests.
- No GNU `make` or Docker Desktop locally; Docker/CI remains verified by GitHub Actions only.

## Planned Actions
1. **Inventory & Baseline Re-run**: Inspect tracked files (`git ls-files`) and re-run `tasks.py lint`, `ruff format --check .`, `tasks.py test`, `tasks.py demo`, and `ui` (`npm ci`, `npm run lint`, `npm run build`, `npx playwright test`); reconcile outputs against `reports/verification-P0.md`, `P1.md`, and `P6.md`.
2. **Secret & Static Security Scan**: Create `scripts/scan_secrets.py` (stdlib regex scanner over working tree + `git log -p`), verify zero `dangerouslySetInnerHTML`, verify parameterized SQL, CSP, locked CORS, and size limits.
3. **Optional `TL_API_TOKEN` & `/healthz`**: Add `/healthz` (`{"ok": true}`), enforce `Authorization: Bearer <token>` on all API routes except `/healthz` and static UI files when `TL_API_TOKEN` is set, and add a `sessionStorage` token prompt in the React UI.
4. **Consistent Validation & Error Contract**: Return `{error, message, request_id}` JSON with `X-Request-ID` and zero stack traces across `HTTPException`, `RequestValidationError`, and `500` errors; reject oversized/control-char `Review.note`, invalid `sensor_id`, and out-of-range `limit`.
5. **Data Integrity & Dead Code**: Add concurrent 2-thread ingest, idempotency, WAL, and restart-persistence tests; inspect and remove any dead code or unused files without changing behavior.
6. **Verify & Report**: Re-run all checks, update `README.md` with the required local/token warning, reconcile `reports/verification-P*.md`, and write `reports/audit.md` + `reports/verification-audit.md`.
