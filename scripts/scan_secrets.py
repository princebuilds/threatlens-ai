"""Regex-based secret scanner for tracked files and git commit history (stdlib only)."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("openai_like_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "hardcoded_api_env",
        re.compile(
            r"(?:OPENAI_API_KEY|ABUSEIPDB_API_KEY|TL_API_TOKEN|GEMINI_API_KEY)"
            r"\s*=\s*['\"]?(?!YOUR_|TEST|changeme)[A-Za-z0-9_\-]{12,}"
        ),
    ),
]


def scan_text(source: str, text: str) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        for name, rx in PATTERNS:
            if rx.search(line):
                hits.append((source, idx, name))
    return hits


def main() -> int:
    findings: list[tuple[str, int, str]] = []
    files_out = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True)
    for rel in files_out.splitlines():
        if not rel or rel == "scripts/scan_secrets.py":
            continue
        p = ROOT / rel
        if not p.is_file():
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(f"file:{rel}", content))

    history = subprocess.check_output(
        ["git", "log", "-p", "--all", "--", ".", ":!scripts/scan_secrets.py"],
        cwd=ROOT,
        text=True,
        errors="ignore",
    )
    findings.extend(scan_text("git-history", history))

    if findings:
        for src, line_no, kind in findings:
            print(f"SECRET MATCH: {kind} at {src}:{line_no}", file=sys.stderr)
        return 1

    tracked_count = len([x for x in files_out.splitlines() if x])
    print(
        f"Secret scan clean: {tracked_count} tracked files + full git history scanned, 0 matches."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
