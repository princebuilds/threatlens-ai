"""Cross-platform task runner for ThreatLens AI (Windows PowerShell, macOS, Linux).

Uses `sys.executable -m ...` so tasks work inside virtual environments even on
Windows systems where `.venv/Scripts/*.exe` wrappers are restricted.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run(cmd: list[str], cwd: Path = ROOT) -> int:
    print(f"+ {' '.join(cmd)}", flush=True)
    return subprocess.call(cmd, cwd=cwd)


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
    from eval.run_eval import main as eval_main

    return eval_main([])


def cmd_eval_llm() -> int:
    rc = _run([sys.executable, "-m", "eval.e5_injection"])
    if rc != 0:
        return rc
    return _run([sys.executable, "-m", "eval.e4_faithfulness", "--regenerate-template"])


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


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def cmd_screenshots() -> int:
    ui_dir = ROOT / "ui"
    node_bin = shutil.which("node")
    if node_bin is None:
        print("Node.js is required for screenshots.", file=sys.stderr)
        return 1
    if not (ui_dir / "dist" / "index.html").is_file():
        npm_bin = shutil.which("npm.cmd" if os.name == "nt" else "npm")
        if npm_bin is None:
            print("npm is required to build ui/dist before capturing screenshots.", file=sys.stderr)
            return 1
        rc = _run([npm_bin, "run", "build"], cwd=ui_dir)
        if rc != 0:
            return rc

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    out_dir = ROOT / "docs" / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        env = os.environ.copy()
        env["TL_DB"] = str(Path(tmpdir) / "screenshots.db")
        env["TL_ENRICH_DB"] = str(Path(tmpdir) / "screenshots_enrich.db")
        env.pop("OPENAI_API_KEY", None)
        env.pop("ABUSEIPDB_API_KEY", None)

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"{base_url}/overview", timeout=1) as resp:
                        if resp.status == 200:
                            break
                except Exception:
                    time.sleep(0.25)
            else:
                print("Timed out waiting for local API server for screenshots.", file=sys.stderr)
                return 1

            shot_env = os.environ.copy()
            shot_env["SCREENSHOT_BASE_URL"] = base_url
            shot_env["SCREENSHOT_OUT_DIR"] = str(out_dir)
            rc = subprocess.call(
                [node_bin, str(ui_dir / "scripts" / "capture_screenshots.mjs")],
                cwd=ui_dir,
                env=shot_env,
            )
            if rc != 0:
                return rc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    (out_dir / "README.md").write_text(
        "# ThreatLens AI Screenshots (SYNTHETIC Demo Flow)\n\n"
        "> [!NOTE]\n"
        "> All screenshots below were captured from the **SYNTHETIC** Cowrie fixture "
        "(`tests/synthetic.py`) and **SYNTHETIC** evaluation report (`reports/metrics.json`) "
        "with zero external LLM/API keys (`TL_LLM_PROVIDER=none`).\n\n"
        "1. **Guide (How ThreatLens works — First Visit)**: ![Guide](01-guide-dark.png)\n"
        "2. **Start (SYNTHETIC Demo Loaded)**: ![Start](02-start-synthetic.png)\n"
        "3. **Incident Queue (SYNTHETIC)**: ![Incident Queue](03-queue-synthetic.png)\n"
        "4. **Incident Detail & Campaign Graph (SYNTHETIC)**: "
        "![Incident Detail](04-incident-detail-synthetic.png)\n"
        "5. **Evidence Drawer Inspector (SYNTHETIC)**: "
        "![Evidence Drawer](05-evidence-drawer-synthetic.png)\n"
        "6. **Evaluation Benchmarks (SYNTHETIC — tests code, not detection quality)**: "
        "![Evaluation](06-evaluation-synthetic.png)\n",
        encoding="utf-8",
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


def cmd_verify_all() -> int:
    return _run([sys.executable, str(ROOT / "scripts" / "verify_all.py")])


TARGETS = {
    "install": cmd_install,
    "lint": cmd_lint,
    "test": cmd_test,
    "eval": cmd_eval,
    "eval-llm": cmd_eval_llm,
    "demo": cmd_demo,
    "screenshots": cmd_screenshots,
    "verify-all": cmd_verify_all,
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
