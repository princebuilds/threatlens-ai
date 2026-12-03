# Security
- Treat every field from honeypot logs as hostile: usernames, passwords, commands, URLs, file names, HTTP strings.
- UI: render attacker text as plain text only. No dangerouslySetInnerHTML, no unsanitized markdown/HTML. Add a Content-Security-Policy.
- Database: parameterized queries or ORM only. Never build SQL from input.
- Never execute, import, or open captured payloads. Store hashes and metadata only; keep binaries out of git and out of the app.
- Secrets only from environment variables. Never commit keys, logs, credentials or captured files. Maintain .gitignore and .env.example.
- API: authentication on every route except /healthz; request size limits; rate limiting; strict CORS; audit log for decisions and key use.
- Multi-tenant: tenant_id on every row; every query is tenant-scoped; add tests proving tenant A cannot read or write tenant B data.
- Run dependency audits (pip-audit, npm audit) in CI and fix or document findings.
