"""Tests for Phase P1 ingest hardening, validation, WAL, indexes, and migrations."""

from __future__ import annotations

import importlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.db import apply_migrations, get_schema_version
from tests.synthetic import dataset


def _load_app(tmp_path: Path, monkeypatch, **env_overrides: str) -> tuple[TestClient, Path]:
    db_path = tmp_path / "threatlens.db"
    enrich_path = tmp_path / "enrich_cache.db"
    monkeypatch.setenv("TL_DB", str(db_path))
    monkeypatch.setenv("TL_ENRICH_DB", str(enrich_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    for key, val in env_overrides.items():
        monkeypatch.setenv(key, val)

    import app.main as main_mod

    importlib.reload(main_mod)
    return TestClient(main_mod.app), db_path


def _cowrie_line(**overrides: object) -> str:
    base: dict[str, object] = {
        "eventid": "cowrie.session.connect",
        "session": "s-test-1",
        "src_ip": "192.0.2.15",
        "timestamp": (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat(),
    }
    base.update(overrides)
    return json.dumps(base)


def test_sqlite_wal_indexes_and_legacy_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE raw_events(raw_ref TEXT PRIMARY KEY, line TEXT NOT NULL);
        CREATE TABLE events(event_id TEXT PRIMARY KEY, body TEXT NOT NULL);
        CREATE TABLE reviews(incident_id TEXT PRIMARY KEY, decision TEXT, note TEXT, ts TEXT);
        """
    )
    sample_body = json.dumps(
        {
            "event_id": "EVT-abc",
            "sensor_id": "sensor-01",
            "timestamp_utc": "2026-01-20T10:00:00+00:00",
            "source_ip": "192.0.2.10",
            "session_id": "s-legacy",
            "event_type": "connect",
            "raw_event_ref": "r1",
            "fields": {},
        }
    )
    conn.execute("INSERT INTO events(event_id, body) VALUES(?, ?)", ("EVT-abc", sample_body))
    conn.commit()
    conn.close()

    import app.db as db_mod

    migrated = db_mod.init_db(str(db_path))
    try:
        mode = migrated.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert get_schema_version(migrated) >= 1
        # Second run is idempotent
        assert apply_migrations(migrated) == 1

        indexes = {
            row[0]
            for row in migrated.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
        }
        assert {
            "idx_events_session_id",
            "idx_events_source_ip",
            "idx_events_timestamp_utc",
        } <= indexes

        row = migrated.execute(
            "SELECT session_id, source_ip, timestamp_utc FROM events WHERE event_id='EVT-abc'"
        ).fetchone()
        assert row == ("s-legacy", "192.0.2.10", "2026-01-20T10:00:00+00:00")
    finally:
        migrated.close()


def test_idempotent_reingest_counts(tmp_path: Path, monkeypatch) -> None:
    client, _ = _load_app(tmp_path, monkeypatch)
    body = dataset()

    first = client.post("/ingest/cowrie", content=body)
    assert first.status_code == 200
    d1 = first.json()
    assert d1["new_events"] > 20
    assert d1["duplicate_events"] == 0
    assert d1["malformed_lines"] == 0
    assert d1["rejected_events"] == 0

    second = client.post("/ingest/cowrie", content=body)
    assert second.status_code == 200
    d2 = second.json()
    assert d2["new_events"] == 0
    assert d2["duplicate_events"] == d1["new_events"]


def test_partial_batch_unknown_malformed_and_rejections_recorded(
    tmp_path: Path, monkeypatch
) -> None:
    client, _ = _load_app(tmp_path, monkeypatch)
    lines = [
        "",
        _cowrie_line(session="s-ok-1"),
        json.dumps(
            {
                "eventid": "cowrie.client.version",
                "session": "s-ok-1",
                "src_ip": "192.0.2.15",
                "timestamp": "2026-01-20T10:00:00Z",
            }
        ),
        "{not-valid-json",
        json.dumps([1, 2, 3]),
        json.dumps({"eventid": "cowrie.session.connect", "session": "s-missing"}),
        _cowrie_line(session="s-bad-ip", src_ip="999.999.999.999"),
        _cowrie_line(session="s-bad-port", dst_port=70000),
        _cowrie_line(
            session="s-bad-dur",
            eventid="cowrie.session.closed",
            duration_ms=-5,
        ),
        _cowrie_line(session=""),
        _cowrie_line(session="s-ok-2"),
    ]
    resp = client.post("/ingest/cowrie?sensor_id=sensor-99", content="\n".join(lines))
    assert resp.status_code == 200
    counts = resp.json()
    assert counts["new_events"] == 2
    assert counts["duplicate_events"] == 0
    assert counts["skipped_events"] == 1
    assert counts["malformed_lines"] == 3
    assert counts["rejected_events"] == 4

    rejections = client.get("/ingest/rejections").json()
    reasons = [r["reason"] for r in rejections]
    assert "invalid_json" in reasons
    assert "json_not_object" in reasons
    assert "missing_required_fields" in reasons
    assert "invalid_source_ip" in reasons
    assert "invalid_port" in reasons
    assert "invalid_duration" in reasons
    assert "invalid_session" in reasons
    assert all(r["sensor_id"] == "sensor-99" for r in rejections)


def test_huge_line_and_max_body_size(tmp_path: Path, monkeypatch) -> None:
    client, _ = _load_app(
        tmp_path,
        monkeypatch,
        TL_MAX_LINE_BYTES="256",
        TL_MAX_INGEST_BYTES="1024",
    )

    huge_cmd = _cowrie_line(
        eventid="cowrie.command.input",
        session="s-huge",
        input="A" * 400,
    )
    ok_line = _cowrie_line(session="s-after-huge")
    resp = client.post("/ingest/cowrie", content=f"{huge_cmd}\n{ok_line}\n")
    assert resp.status_code == 200
    assert resp.json()["new_events"] == 1
    assert resp.json()["malformed_lines"] == 1
    assert any(r["reason"] == "line_too_long" for r in client.get("/ingest/rejections").json())

    # Exceeding TL_MAX_INGEST_BYTES must reject with 413 and roll back partial events
    oversized_body = "\n".join(_cowrie_line(session=f"s-over-{idx}") for idx in range(20))
    assert len(oversized_body.encode("utf-8")) > 1024
    too_big = client.post("/ingest/cowrie", content=oversized_body)
    assert too_big.status_code == 413
    assert len(client.get("/incidents").json()) == 0


def test_clock_skew_future_timestamp_rejected_and_within_tolerance_accepted(
    tmp_path: Path, monkeypatch
) -> None:
    client, _ = _load_app(tmp_path, monkeypatch, TL_MAX_FUTURE_SKEW_SECONDS="300")
    now = datetime.now(timezone.utc)

    within_skew = _cowrie_line(
        session="s-skew-ok",
        timestamp=(now + timedelta(seconds=60)).isoformat(),
    )
    beyond_skew = _cowrie_line(
        session="s-skew-bad",
        timestamp=(now + timedelta(seconds=900)).isoformat(),
    )
    resp = client.post("/ingest/cowrie", content=f"{within_skew}\n{beyond_skew}\n")
    assert resp.status_code == 200
    body = resp.json()
    assert body["new_events"] == 1
    assert body["rejected_events"] == 1

    rejections = client.get("/ingest/rejections").json()
    assert rejections[0]["reason"] == "future_timestamp"
