"""Cross-platform task runner for ThreatLens AI (Windows PowerShell, macOS, Linux).

Uses `sys.executable -m ...` so tasks work inside virtual environments even on
Windows systems where `.venv/Scripts/*.exe` wrappers are restricted.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run(cmd: list[str]) -> int:
    print(f"+ {' '.join(cmd)}", flush=True)
    return subprocess.call(cmd, cwd=ROOT)


def cmd_install() -> int:
    lock = ROOT / "requirements.lock"
    req_file = lock if lock.exists() else ROOT / "requirements.txt"
    rc = _run([sys.executable, "-m", "pip", "install", "-r", str(req_file)])
    if rc != 0:
        return rc
    dev_req = ROOT / "requirements-dev.txt"
    if dev_req.exists():
        return _run([sys.executable, "-m", "pip", "install", "-r", str(dev_req)])
    return 0


def cmd_lint() -> int:
    return _run([sys.executable, "-m", "ruff", "check", "."])


def cmd_test() -> int:
    return _run([sys.executable, "-m", "pytest", "-q"])


def cmd_eval() -> int:
    print(
        "EVAL STATUS: Phase P3 evaluation harness (eval/) is not implemented yet. "
        "No metrics generated (0 fabricated numbers)."
    )
    return 0


def cmd_demo() -> int:
    from app.ingest_cowrie import parse_text
    from app.pipeline import run_pipeline
    from tests.synthetic import dataset

    events = parse_text(dataset())
    incidents = run_pipeline(events)
    print(f"DEMO DATASET: SYNTHETIC ({len(events)} normalized events, {len(incidents)} incidents)")
    for inc in incidents:
        print(
            f"  - {inc['id']} | type={inc['type']} | risk={inc['risk']['score']} "
            f"({inc['risk']['label']}) | mode={inc['report']['mode']}"
        )
    return 0


def _require_docker() -> bool:
    if shutil.which("docker") is None:
        print(
            "Docker is not installed or not on PATH. "
            "Docker build/compose is UNVERIFIED locally; see .github/workflows/ci.yml.",
            file=sys.stderr,
        )
        return False
    return True


def cmd_up() -> int:
    if not _require_docker():
        return 1
    return _run(["docker", "compose", "up", "-d", "--build"])


def cmd_down() -> int:
    if not _require_docker():
        return 1
    return _run(["docker", "compose", "down"])


TARGETS = {
    "install": cmd_install,
    "lint": cmd_lint,
    "test": cmd_test,
    "eval": cmd_eval,
    "demo": cmd_demo,
    "up": cmd_up,
    "down": cmd_down,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="ThreatLens AI cross-platform task runner")
    parser.add_argument("target", choices=sorted(TARGETS), help="Task to run")
    args = parser.parse_args()
    return TARGETS[args.target]()


if __name__ == "__main__":
    raise SystemExit(main())
