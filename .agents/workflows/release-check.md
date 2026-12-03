# /release-check
Checklist before tagging a release: tests green; make eval reproducible from a clean clone (docker compose); no secrets in git history (scan); pip-audit and npm audit reviewed; SECURITY.md, docs/THREAT_MODEL.md, docs/MODEL_CARD.md, docs/DATA_SHEET.md, docs/SOURCES.md present; README status table matches reality; demo runs offline with no API keys.
