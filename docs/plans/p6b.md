# Phase P6b Implementation Plan — Guide, Clarity & UI Completeness (Prompt D)

Status: Approved (`2026-12-04`)

1. Additive DB migration v2 in `app/db.py` + `app/main.py`: `review_history` table (timestamped decision history per incident) and `app_meta` (`data_mode`, `last_ingest_at`), plus `llm_provider` and `llm_budget` summary on `GET /overview`.
2. In-app **Guide** view (`GuideView.tsx`) shown first to new visitors with the 5-step flow, copy, `localStorage` progress checklist (`5/5` + Reset), 12-term alphabetical glossary, "What this tool does NOT do", and "Connect your own sensor".
3. Purpose line + `Next:` link under every screen heading; accessible native Popover API `?` help popovers on Incident Detail headings (`Risk`, `Campaign graph`, `Timeline`, `ATT&CK`, `Indicators`, `Summary`, `Decision`).
4. Plain-language nav & badge labels with keyboard-accessible tooltips (`Validated AI summary`, `Rule-based summary, no AI`, `Hostile text found in logs`, `Not enough evidence`).
5. Always-visible Data-Mode banner + System Status chip + Token prompt (`TL_API_TOKEN`), plus `ErrorBoundary`, loading skeletons, API error alert (`request_id` + Retry), empty state (`"No data yet."`), and inline field validation.
6. Live `EvaluationView` (`GET /evaluation`), live `SecurityView` (`GET /llm/status`, `GET /security/injection-report`), Queue search/filter/sort/25-per-page pagination/formula-safe CSV export, Incident JSON download/ID copy, and timestamped Decision History.
7. Updated Playwright E2E suite, screenshots (`docs/screenshots/`), `docs/USER_GUIDE.md`, and `reports/verification-P6b.md`.
