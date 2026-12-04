# Environment
- Windows PowerShell. No GNU `make` and no Docker Desktop on this machine. Use `tasks.py` for local commands.
- Docker and `docker-compose` are verified only by the GitHub Actions `docker-smoke` job. Never claim they work locally.
- Local Python is 3.13; Docker and CI use 3.12. Tests must pass on both. Never regenerate `requirements.lock` without checking it installs on 3.12.
- Project folder: `C:\Users\princ\Downloads\CU hackathon\threatlens`
- `docs/MASTER_PROMPT.md` contains the phases P0 to P8. Read only the phase named in my message.
- Always show a plan and wait for approval before editing code. Never edit baseline tests without asking.
- Never edit `.agents/rules/01` to `05` without asking me. Never run `git push`; I push.
