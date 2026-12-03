"""Tests for shipper/threatlens_shipper.py using a local fake HTTP server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from shipper.threatlens_shipper import main as shipper_main
from shipper.threatlens_shipper import ship_once
from tests.synthetic import dataset


class _FakeIngestState:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.fail_on_call: dict[int, int] = {}
        self.call_count = 0


def _start_fake_server(state: _FakeIngestState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            state.call_count += 1
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            lines = [ln for ln in raw.splitlines() if ln.strip()]
            state.requests.append(
                {
                    "path": self.path,
                    "api_key": self.headers.get("X-API-Key"),
                    "lines": lines,
                }
            )
            status = state.fail_on_call.get(state.call_count, 200)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if status == 200:
                payload = json.dumps({"new_events": len(lines)}).encode("utf-8")
            else:
                payload = b'{"detail":"temporary error"}'
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def test_shipper_batches_header_and_restart_no_resend(tmp_path: Path) -> None:
    log_file = tmp_path / "cowrie.json"
    state_file = tmp_path / "cowrie.pos.json"
    lines = dataset().splitlines()
    first_half = lines[:15]
    second_half = lines[15:]
    log_file.write_text("\n".join(first_half) + "\n", encoding="utf-8")

    state = _FakeIngestState()
    server, url = _start_fake_server(state)
    try:
        res1 = ship_once(
            log_file,
            url,
            "TEST-KEY-123",
            sensor_id="sensor-alpha",
            state_path=state_file,
            batch_size=6,
            sleep_fn=lambda _: None,
        )
        assert res1["lines"] == len(first_half)
        assert res1["batches"] == 3  # 6 + 6 + 3
        assert state_file.exists()
        assert all(req["api_key"] == "TEST-KEY-123" for req in state.requests)
        assert all("sensor_id=sensor-alpha" in req["path"] for req in state.requests)

        # Restart with no new lines -> sends nothing
        calls_before = len(state.requests)
        res_empty = ship_once(
            log_file,
            url,
            "TEST-KEY-123",
            sensor_id="sensor-alpha",
            state_path=state_file,
            batch_size=6,
            sleep_fn=lambda _: None,
        )
        assert res_empty["lines"] == 0
        assert len(state.requests) == calls_before

        # Append remaining lines and restart -> ships only new lines
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(second_half) + "\n")

        res2 = ship_once(
            log_file,
            url,
            "TEST-KEY-123",
            sensor_id="sensor-alpha",
            state_path=state_file,
            batch_size=6,
            sleep_fn=lambda _: None,
        )
        assert res2["lines"] == len(second_half)
        shipped_all = [ln for req in state.requests for ln in req["lines"]]
        assert shipped_all == lines
    finally:
        server.shutdown()
        server.server_close()


def test_shipper_retries_with_backoff_and_recovers_partial_batch_failure(tmp_path: Path) -> None:
    log_file = tmp_path / "cowrie.json"
    state_file = tmp_path / "cowrie.pos.json"
    lines = dataset().splitlines()[:10]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    state = _FakeIngestState()
    # Batch 1 succeeds (call 1 -> 200). Batch 2 fails on calls 2 & 3 (503) so max_retries=1 aborts.
    state.fail_on_call = {2: 503, 3: 503}
    sleeps: list[float] = []
    server, url = _start_fake_server(state)
    try:
        with pytest.raises(RuntimeError, match="HTTP 503"):
            ship_once(
                log_file,
                url,
                "KEY",
                state_path=state_file,
                batch_size=5,
                max_retries=1,
                backoff_base=0.25,
                sleep_fn=sleeps.append,
            )
        assert sleeps == [0.25]

        # Batch 1 was committed to state file; restart resumes at batch 2 without resending batch 1
        state.fail_on_call.clear()
        res = ship_once(
            log_file,
            url,
            "KEY",
            state_path=state_file,
            batch_size=5,
            max_retries=1,
            backoff_base=0.25,
            sleep_fn=sleeps.append,
        )
        assert res["lines"] == 5
        successful = [
            req["lines"] for idx, req in enumerate(state.requests, start=1) if idx not in (2, 3)
        ]
        assert successful == [lines[:5], lines[5:]]
    finally:
        server.shutdown()
        server.server_close()


def test_shipper_dry_run_does_not_mutate_state_or_send(tmp_path: Path) -> None:
    log_file = Path("tests/data/synthetic_cowrie.jsonl")
    state_file = tmp_path / "dryrun.pos.json"
    rc = shipper_main(
        [
            "--file",
            str(log_file),
            "--url",
            "http://127.0.0.1:9",
            "--key",
            "TEST",
            "--state-file",
            str(state_file),
            "--dry-run",
        ]
    )
    assert rc == 0
    assert not state_file.exists()
