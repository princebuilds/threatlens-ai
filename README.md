# ThreatLens AI — CHAOS CODERS (CODEFORT 2027 · PS-4)

Evidence-grounded IoT threat intelligence and attack-campaign correlation from honeypot logs.

Pipeline: `Cowrie JSON -> normalize -> sessions -> rules (ATT&CK) -> campaign correlation -> enrichment -> secure LLM report (validated) -> analyst review -> STIX 2.1`.

## Quickstart (3 Commands, Zero Keys Required)

**Windows PowerShell** (also works on macOS/Linux):
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe tasks.py install
.\.venv\Scripts\python.exe tasks.py lint; .\.venv\Scripts\python.exe tasks.py test
```

**macOS / Linux (`make`)**:
```bash
make install
make lint
make test
```

Additional commands:
- `python tasks.py demo` (or `make demo`) — runs the pipeline offline on `SYNTHETIC` Cowrie data.
- `python tasks.py eval` (or `make eval`) — evaluation stub (full `eval/` harness scheduled for Phase P3).
- `cp .env.example .env` then `docker compose up -d && curl -s localhost:8000/docs` (or `make up` / `make down`) — containerized API on port `8000` with persistent SQLite volume. *(Local Docker run is `UNVERIFIED` on a host without Docker Desktop; verified in `.github/workflows/ci.yml` on push.)*

## Status (Honest Baseline — Phase P1)

| Component | Status in this repo |
|---|---|
| Build, pinned deps (`requirements.lock`), `tasks.py`, `Makefile`, `ruff` | Implemented and verified locally (Phase P0) |
| `Dockerfile`, `docker-compose.yml`, `.env.example` | Added in Phase P0; **UNVERIFIED locally** (Docker not installed here); smoke-tested in GitHub Actions CI |
| GitHub Actions CI (`.github/workflows/ci.yml`) | Added in Phase P0; runs on push/PR to `main`/`master` (pending remote push) |
| Ingestion hardening, SQLite WAL + indexes + migrations, rejection audit (`GET /ingest/rejections`) | Implemented and verified on SYNTHETIC/test inputs (Phase P1) |
| Standalone Cowrie shipper (`shipper/threatlens_shipper.py`) | Implemented and verified against a local fake HTTP server + `--dry-run` (Phase P1) |
| Cowrie adapter, sessions, 5 session rules + IP brute-force rule | Implemented, unit-tested (SYNTHETIC data) |
| Campaign correlation (union-find on sha256 / URL / command fingerprint) | Implemented, unit-tested (SYNTHETIC data) |
| Deterministic risk score | Implemented, tested |
| LLM guard (sanitize, schema, evidence-ID/IOC/ATT&CK validator, fallback) | Implemented, tested with an adversarial fake LLM |
| OpenAIChat client | UNTESTED sketch (needs your API key) |
| AbuseIPDB enrichment + cache | Implemented; NOT run against the live API (no key in test env) |
| STIX 2.1 export | Implemented, round-trip parsed with `stix2` |
| FastAPI backend | Implemented, end-to-end test passes |
| `ml/train_flow_rf.py` | Runs on a SYNTHETIC IoT-23-format file only; run on the real dataset yourself |
| Multi-tenant auth, `eval/` harness, React dashboard | NOT implemented yet (scheduled for Phases P2, P3, P6) |

## Configuration

Copy `.env.example` to `.env`. All keys are optional (`TL_DB`, `TL_ENRICH_DB`, `TL_LLM_MODEL`, `OPENAI_API_KEY`, `ABUSEIPDB_API_KEY`). Without API keys, enrichment reports `no_api_key` and incident narratives use `deterministic_fallback`.

## Honeypot & Sensor Shipper (Isolated VPS Only)

```bash
docker compose -f docker-compose.cowrie.yml up -d
```

Real logs appear in `./cowrie-log/cowrie.json`. Never execute captured files. Never commit logs or credentials.

To stream logs from a sensor host (`stdlib` + `requests` only):
```powershell
python shipper/threatlens_shipper.py --file ./cowrie-log/cowrie.json --url http://localhost:8000 --key YOUR_KEY --follow
```

Dry-run on the bundled `SYNTHETIC` fixture:
```powershell
.\.venv\Scripts\python.exe shipper/threatlens_shipper.py --file tests/data/synthetic_cowrie.jsonl --url http://localhost:8000 --key TEST --dry-run
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SOURCES.md](docs/SOURCES.md).
