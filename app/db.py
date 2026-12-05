"""SQLite database initialization, WAL configuration, indexes, and schema migrations."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Callable


def _migrate_v1(conn: sqlite3.Connection) -> None:
    """Create baseline tables, indexed event columns, and rejection tracking."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS raw_events(
            raw_ref TEXT PRIMARY KEY,
            line TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events(
            event_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL DEFAULT '',
            source_ip TEXT NOT NULL DEFAULT '',
            timestamp_utc TEXT NOT NULL DEFAULT '',
            body TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reviews(
            incident_id TEXT PRIMARY KEY,
            decision TEXT,
            note TEXT,
            ts TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS review_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS app_meta(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ingest_rejections(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            sensor_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            raw_ref TEXT,
            raw_preview TEXT NOT NULL
        );
        """
    )

    cols = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    added = False
    for col in ("session_id", "source_ip", "timestamp_utc"):
        if col not in cols:
            conn.execute(f"ALTER TABLE events ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
            added = True

    if added:
        rows = conn.execute("SELECT event_id, body FROM events").fetchall()
        for event_id, body in rows:
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                continue
            conn.execute(
                "UPDATE events SET session_id=?, source_ip=?, timestamp_utc=? WHERE event_id=?",
                (
                    str(parsed.get("session_id", "")),
                    str(parsed.get("source_ip", "")),
                    str(parsed.get("timestamp_utc", "")),
                    event_id,
                ),
            )

    conn.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_events_session_id ON events(session_id);
        CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
        CREATE INDEX IF NOT EXISTS idx_events_timestamp_utc ON events(timestamp_utc);
        CREATE INDEX IF NOT EXISTS idx_ingest_rejections_ts ON ingest_rejections(ts);
        CREATE INDEX IF NOT EXISTS idx_review_history_inc ON review_history(incident_id, id DESC);
        """
    )


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "wal_indexes_and_ingest_rejections", _migrate_v1),
]


def get_schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()
    return int(row[0]) if row else 0


def apply_migrations(conn: sqlite3.Connection) -> int:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_version(
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            description TEXT NOT NULL
        )
        """
    )
    current = get_schema_version(conn)
    for version, description, fn in MIGRATIONS:
        if version <= current:
            continue
        fn(conn)
        conn.execute(
            "INSERT INTO schema_version(version, description) VALUES(?, ?)",
            (version, description),
        )
        current = version
    conn.commit()
    return current


def init_db(db_path: str) -> sqlite3.Connection:
    """Open SQLite in WAL mode and apply pending schema migrations."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    apply_migrations(conn)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS review_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_review_history_inc ON review_history(incident_id, id DESC);
        CREATE TABLE IF NOT EXISTS app_meta(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )
    conn.commit()
    return conn
