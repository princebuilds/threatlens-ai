"""Standalone Cowrie JSON log shipper for ThreatLens AI.

Standard library + `requests` only so it can run directly on a honeypot host.
Tails `cowrie.json`, batches lines, POSTs with `X-API-Key`, retries with
exponential backoff, and persists a position file across restarts.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import requests

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


@dataclass(frozen=True)
class PositionState:
    offset: int = 0
    inode: int = 0
    size: int = 0


def load_state(state_path: Path) -> PositionState:
    if not state_path.exists():
        return PositionState()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return PositionState(
            offset=max(0, int(data.get("offset", 0))),
            inode=max(0, int(data.get("inode", 0))),
            size=max(0, int(data.get("size", 0))),
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return PositionState()


def save_state(state_path: Path, state: PositionState) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_suffix(state_path.suffix + ".tmp")
    payload = json.dumps({"offset": state.offset, "inode": state.inode, "size": state.size})
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, state_path)


def _resolve_start_offset(log_path: Path, saved: PositionState) -> tuple[int, int, int]:
    st = log_path.stat()
    inode = int(getattr(st, "st_ino", 0) or 0)
    size = int(st.st_size)
    offset = saved.offset
    if saved.inode and inode and saved.inode != inode:
        offset = 0
    elif size < offset:
        offset = 0
    return offset, inode, size


def read_next_batch(
    log_path: Path,
    offset: int,
    *,
    batch_size: int = 100,
    max_batch_bytes: int = 1_000_000,
    include_partial_eof: bool = True,
) -> tuple[list[bytes], int]:
    """Read up to `batch_size` lines (and `max_batch_bytes`) starting at `offset`."""
    lines: list[bytes] = []
    cur = offset
    total_bytes = 0
    with log_path.open("rb") as fh:
        fh.seek(offset)
        while len(lines) < batch_size:
            raw = fh.readline()
            if not raw:
                break
            if not raw.endswith(b"\n") and not include_partial_eof:
                break
            if lines and total_bytes + len(raw) > max_batch_bytes:
                break
            cur += len(raw)
            stripped = raw.rstrip(b"\r\n")
            if stripped.strip():
                lines.append(stripped)
                total_bytes += len(stripped) + 1
    return lines, cur


def post_batch_with_retry(
    session: requests.Session,
    endpoint: str,
    api_key: str,
    sensor_id: str,
    lines: list[bytes],
    *,
    max_retries: int = 4,
    backoff_base: float = 0.5,
    timeout_s: float = 10.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict:
    """POST one batch with exponential backoff on transient failures."""
    payload = b"\n".join(lines) + b"\n"
    headers = {
        "Content-Type": "application/x-ndjson",
        "X-API-Key": api_key,
    }
    params = {"sensor_id": sensor_id}
    last_error: Optional[Exception] = None

    for attempt in range(max_retries + 1):
        try:
            resp = session.post(
                endpoint,
                params=params,
                headers=headers,
                data=payload,
                timeout=timeout_s,
            )
            if 200 <= resp.status_code < 300:
                return resp.json() if resp.content else {"ok": True}
            if resp.status_code in RETRYABLE_STATUS and attempt < max_retries:
                sleep_fn(backoff_base * (2**attempt))
                continue
            raise RuntimeError(f"Ingest failed with HTTP {resp.status_code}: {resp.text[:200]}")
        except requests.RequestException as exc:
            last_error = exc
            if attempt >= max_retries:
                break
            sleep_fn(backoff_base * (2**attempt))

    raise RuntimeError(f"Ingest failed after {max_retries + 1} attempts: {last_error}")


def ship_once(
    log_path: Path,
    url: str,
    api_key: str,
    *,
    sensor_id: str = "sensor-01",
    state_path: Optional[Path] = None,
    batch_size: int = 100,
    max_batch_bytes: int = 1_000_000,
    max_retries: int = 4,
    backoff_base: float = 0.5,
    dry_run: bool = False,
    include_partial_eof: bool = True,
    session: Optional[requests.Session] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, int]:
    """Ship all currently available lines from `log_path` in batches."""
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    resolved_state = state_path or Path(f"{log_path}.pos.json")
    saved = load_state(resolved_state)
    offset, inode, size = _resolve_start_offset(log_path, saved)

    batches = 0
    lines_sent = 0
    new_events = 0
    http_session = session or requests.Session()
    endpoint = f"{url.rstrip('/')}/ingest/cowrie"

    try:
        while True:
            lines, next_offset = read_next_batch(
                log_path,
                offset,
                batch_size=batch_size,
                max_batch_bytes=max_batch_bytes,
                include_partial_eof=include_partial_eof,
            )
            if next_offset == offset:
                break
            if lines:
                batches += 1
                lines_sent += len(lines)
                if not dry_run:
                    res = post_batch_with_retry(
                        http_session,
                        endpoint,
                        api_key,
                        sensor_id,
                        lines,
                        max_retries=max_retries,
                        backoff_base=backoff_base,
                        sleep_fn=sleep_fn,
                    )
                    new_events += int(res.get("new_events", 0))
            offset = next_offset
            if not dry_run:
                save_state(resolved_state, PositionState(offset=offset, inode=inode, size=size))
    finally:
        if session is None:
            http_session.close()

    return {
        "batches": batches,
        "lines": lines_sent,
        "new_events": new_events,
        "final_offset": offset,
    }


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Ship Cowrie JSON logs to ThreatLens AI")
    parser.add_argument("--file", required=True, help="Path to Cowrie cowrie.json log file")
    parser.add_argument("--url", required=True, help="ThreatLens API base URL")
    parser.add_argument(
        "--key",
        default=os.getenv("THREATLENS_API_KEY", ""),
        help="API key sent in X-API-Key header (or set THREATLENS_API_KEY)",
    )
    parser.add_argument("--sensor-id", default="sensor-01", help="Sensor identifier")
    parser.add_argument("--state-file", default=None, help="Position file path")
    parser.add_argument("--batch-size", type=int, default=100, help="Lines per HTTP POST")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Follow sleep seconds")
    parser.add_argument("--max-retries", type=int, default=4, help="Retries per failed batch")
    parser.add_argument("--backoff-base", type=float, default=0.5, help="Initial backoff seconds")
    parser.add_argument(
        "--follow", action="store_true", help="Continuously tail file for new lines"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Read and batch lines without sending HTTP requests or modifying state",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = _parse_args(argv)
    if not args.key:
        print("Error: --key or THREATLENS_API_KEY is required", file=sys.stderr)
        return 2

    log_path = Path(args.file)
    state_path = Path(args.state_file) if args.state_file else None

    if args.dry_run or not args.follow:
        summary = ship_once(
            log_path,
            args.url,
            args.key,
            sensor_id=args.sensor_id,
            state_path=state_path,
            batch_size=args.batch_size,
            max_retries=args.max_retries,
            backoff_base=args.backoff_base,
            dry_run=args.dry_run,
            include_partial_eof=True,
        )
        mode = "DRY-RUN" if args.dry_run else "SHIPPED"
        print(
            f"{mode}: batches={summary['batches']} lines={summary['lines']} "
            f"new_events={summary['new_events']} offset={summary['final_offset']} "
            f"target={args.url.rstrip('/')}/ingest/cowrie sensor_id={args.sensor_id}"
        )
        return 0

    try:
        while True:
            if log_path.exists():
                ship_once(
                    log_path,
                    args.url,
                    args.key,
                    sensor_id=args.sensor_id,
                    state_path=state_path,
                    batch_size=args.batch_size,
                    max_retries=args.max_retries,
                    backoff_base=args.backoff_base,
                    dry_run=False,
                    include_partial_eof=False,
                )
            time.sleep(args.poll_interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
