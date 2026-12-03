# Zero-cost constraint
- Allowed: free tiers, open-source tools, local development, GitHub (free), Docker, SQLite.
- Before using any hosted service, open its official pricing/limits page, record the date and limits in docs/SOURCES.md, and flag anything that needs a credit card or can auto-bill.
- Never enable paid APIs, paid tiers or usage-based billing without explicit approval from the user.
- Design hosting-agnostic: everything runs with `docker compose up` on a laptop. No vendor-specific code in app/.
- LLM calls must go through a provider interface with a daily token/request budget and a deterministic no-LLM fallback so the product works with $0 and without any API key.
