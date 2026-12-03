# Engineering quality
- Small, reviewable steps. One phase at a time. Commit after each green test run with a clear message.
- Write tests first for new behaviour. Never delete or weaken an existing test to get green. Existing 16 tests must keep passing.
- Type hints on all Python functions; ruff for lint and format; mypy or pyright on app/ if practical.
- Deterministic code paths: fixed seeds, stable ordering, no hidden network calls in tests (mock external APIs).
- Deliverable for each phase: code + tests + docs + a verification report (what was run, exact output summary, what was NOT verified).
- Prefer simple, boring solutions. No new dependency without a one-line justification and licence check.
- Keep functions pure where possible so the pipeline stays testable: events in, incidents out.
