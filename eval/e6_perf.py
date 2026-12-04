"""E6 evaluation: deterministic local throughput and latency benchmark (SYNTHETIC)."""

from __future__ import annotations

import statistics
import time

from app.campaigns import correlate
from app.ingest_cowrie import parse_text
from app.rules import evaluate
from app.scoring import risk
from app.sessions import build_sessions
from tests.synthetic import dataset as baseline_dataset


def run_e6(repeats: int = 50) -> dict[str, object]:
    """Replay `repeats` batches of SYNTHETIC events and report throughput & latency."""
    raw_batch = baseline_dataset()
    batch_lines = len(raw_batch.splitlines())
    latencies_ms: list[float] = []
    total_events = 0

    t_start = time.perf_counter()
    for _ in range(repeats):
        t0 = time.perf_counter()
        evs = parse_text(raw_batch)
        ss = build_sessions(evs)
        hits = evaluate(ss, evs)
        camps = correlate(ss)
        for c in camps:
            c_hits = [h for h in hits if h.session_id in c.session_ids]
            risk(c_hits, len(c.session_ids), None)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        total_events += len(evs)
    elapsed_s = max(time.perf_counter() - t_start, 1e-6)

    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(len(sorted_lat) * 0.95))
    return {
        "data_mode": "SYNTHETIC",
        "batches": repeats,
        "events_per_batch": batch_lines,
        "total_events_processed": total_events,
        "elapsed_seconds": round(elapsed_s, 4),
        "events_per_second": round(total_events / elapsed_s, 1),
        "p50_batch_ms": round(statistics.median(sorted_lat), 2),
        "p95_batch_ms": round(sorted_lat[p95_idx], 2),
    }
