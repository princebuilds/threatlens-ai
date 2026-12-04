# Environment and workflow constraints
- Project folder: `C:\Users\princ\Downloads\CU hackathon\threatlens`.
- Windows PowerShell; no GNU `make` and no Docker Desktop on this machine. Use `tasks.py` (via `.\.venv\Scripts\python.exe tasks.py <target>`) for local commands.
- Docker and `docker-compose` are verified only by the GitHub Actions `docker-smoke` job; never claim they work locally.
- Local Python is 3.13; Docker and CI use 3.12. Tests must pass on both. Never regenerate `requirements.lock` without checking it installs on 3.12.
- `docs/MASTER_PROMPT.md` contains the full phases P0–P8. Read the phase named in the user's message only.
- Before editing, always show the user a plan and wait for approval. Never edit baseline tests without asking.
