# Verification Report — Phase P0 (Foundation & Reproducible Build)

- **Date**: 2026-12-03
- **Environment**: Windows PowerShell, Python 3.13.15 (`.venv`), `make` not installed, Docker Desktop not installed.

## Commands Run & Exact Output Summary

1. `.\.venv\Scripts\python.exe tasks.py install`
   - Exit code: `0`
   - Output: Installed/verified 41 pinned packages from `requirements.lock` and `ruff==0.17.6` from `requirements-dev.txt`.
2. `.\.venv\Scripts\python.exe tasks.py lint`
   - Exit code: `0`
   - Output: `All checks passed!` (`ruff check .`)
3. `.\.venv\Scripts\python.exe -m ruff format --check .`
   - Exit code: `0`
   - Output: `31 files already formatted`
4. `.\.venv\Scripts\python.exe tasks.py test`
   - Exit code: `0`
   - Output: `16 passed, 1 warning in 1.27s` (`StarletteDeprecationWarning` on `httpx` in `fastapi.testclient`)
5. `.\.venv\Scripts\python.exe tasks.py eval`
   - Exit code: `0`
   - Output: `EVAL STATUS: Phase P3 evaluation harness (eval/) is not implemented yet. No metrics generated (0 fabricated numbers).`
6. `.\.venv\Scripts\python.exe tasks.py demo`
   - Exit code: `0`
   - Output: `DEMO DATASET: SYNTHETIC (39 normalized events, 5 incidents)` (`CAMP-bf7fd875` risk=69 Medium, 3x Medium risk=65, 1x Low risk=24, all `mode=deterministic_fallback`).
7. FastAPI `/docs` check via `TestClient(app).get('/docs')`
   - Exit code: `0`
   - Output: `/docs status: 200`
8. `.\.venv\Scripts\python.exe tasks.py up`
   - Exit code: `1` (expected on host without Docker)
   - Output: `Docker is not installed or not on PATH. Docker build/compose is UNVERIFIED locally; see .github/workflows/ci.yml.`

## Verified
- Reproducible dependency pinning (`requirements.lock`, `requirements-dev.txt`) and virtual-env installation via `python -m pip`.
- Cross-platform task runner (`tasks.py`) and `Makefile` targets (`install`, `lint`, `test`, `eval`, `demo`, `up`, `down`).
- `ruff` lint (`0` errors) and format checks across all Python files without modifying detection, risk, or LLM logic.
- All 16 baseline tests in `tests/` passing after final lint cleanup.
- Offline synthetic demo works with zero API keys and deterministic fallback.
- GitHub Actions free-tier limits verified from official GitHub Docs (`docs/SOURCES.md`).

## NOT Verified
- **`Dockerfile` and `docker-compose.yml` runtime build/startup**: Docker Desktop is not installed on this machine, so `docker compose up -d` and `curl localhost:8000/docs` inside a container are **UNVERIFIED locally** (scheduled for verification in `.github/workflows/ci.yml` `docker-smoke` job on GitHub push).
- **`Makefile` via GNU `make`**: `make` is not installed on this Windows host; `tasks.py` provides the verified cross-platform equivalent.
- **GitHub Actions CI execution**: `.github/workflows/ci.yml` has not run yet because the repository has not been pushed to GitHub.
- **AbuseIPDB pricing page URL**: Marked partial (`UNVERIFIED` URL in P0) in `docs/SOURCES.md`.

## Assumptions & Risks
- `.venv\Scripts\pip.exe` (and similar `.exe` script shims) are blocked by Windows Application Control policy on this host; `tasks.py` invokes `sys.executable -m <module>` to avoid those shims.
- Next risk: until `.github/workflows/ci.yml` runs on a Linux runner with Docker, container build/runtime issues (such as Python 3.12 compatibility with packages resolved under Python 3.13) remain unverified.
