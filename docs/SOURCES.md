# External Sources, Limits & Pricing Verification

All external services used or planned by ThreatLens AI are tracked here with official documentation links and verification dates so the project stays strictly zero-cost.

| Service / Tool | Free Tier / Limits | Credit Card / Auto-Bill Risk | Official Source | Checked Date | Status |
|---|---|---|---|---|---|
| **GitHub Actions** | **Public repos:** standard GitHub-hosted runners are free and unlimited; artifacts/caches do not count against paid storage. **Private repos (GitHub Free):** 2,000 Linux-equivalent minutes/month (Windows 2x, macOS 10x multipliers) and 500 MB storage; runs stop when limits are reached unless a spending limit is enabled. | No credit card needed for public repos or Free private allowance; spending limit defaults to $0 unless raised. | [About billing for GitHub Actions](https://docs.github.com/en/billing/managing-billing-for-your-github-account/about-billing-for-github-actions) | 2026-12-03 | Verified |
| **AbuseIPDB v2 API** | 1,000 checks/day on free tier (cached locally in SQLite with 24h TTL by `app/enrich.py`). | No API key required to run ThreatLens (`status: "no_api_key"`). | Pricing page URL not fetched in P0 (`UNVERIFIED` URL in P0; rate noted in starter `app/enrich.py`). | 2026-12-03 | Partial (`UNVERIFIED` URL) |
| **OpenAI-compatible / Gemini LLM** | Optional; disabled by default (`OPENAI_API_KEY` unset -> deterministic fallback). | Can bill if a paid API key is configured. Never enable without explicit approval. | To be verified per provider in Phase P5. | — | `UNVERIFIED` (unused in P0) |
| **Docker / SQLite / Python / Ruff** | Local open-source tools; $0. | None. | Local runtime | 2026-12-03 | Local OSS |
