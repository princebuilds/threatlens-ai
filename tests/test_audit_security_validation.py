"""Audit tests for TL_API_TOKEN auth, /healthz, error schema, validation, and concurrency."""

from __future__ import annotations

import importlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from tests.synthetic import dataset


def _client(tmp_path: Path, monkeypatch, token: str | None = None) -> tuple[TestClient, Path]:
    db_path = tmp_path / "audit.db"
    monkeypatch.setenv("TL_DB", str(db_path))
    monkeypatch.setenv("TL_ENRICH_DB", str(tmp_path / "audit_enrich.db"))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    if token is None:
        monkeypatch.delenv("TL_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("TL_API_TOKEN", token)

    import app.main as main_mod

    importlib.reload(main_mod)
    return TestClient(main_mod.app), db_path


def _assert_error_shape(resp, expected_status: int) -> dict:
    assert resp.status_code == expected_status
    text = resp.text
    assert "Traceback" not in text and 'File "' not in text
    data = resp.json()
    assert set(data.keys()) == {"error", "message", "request_id"}
    assert isinstance(data["error"], str) and data["error"]
    assert isinstance(data["message"], str) and data["message"]
    assert isinstance(data["request_id"], str) and data["request_id"]
    assert resp.headers.get("X-Request-ID") == data["request_id"]
    return data


def test_optional_bearer_token_and_healthz_exempt(tmp_path: Path, monkeypatch) -> None:
    secret = "audit-secret-token-xyz"
    client, _ = _client(tmp_path, monkeypatch, token=secret)

    # /healthz works with zero auth
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json() == {"ok": True}

    # Protected routes reject missing and wrong tokens with consistent 401 JSON
    protected = [
        ("GET", "/overview"),
        ("GET", "/incidents"),
        ("GET", "/incidents/INC-missing"),
        ("GET", "/incidents/INC-missing/timeline"),
        ("GET", "/incidents/INC-missing/stix"),
        ("POST", "/incidents/INC-missing/review"),
        ("GET", "/events/EVT-missing"),
        ("GET", "/ingest/rejections"),
        ("POST", "/ingest/cowrie"),
        ("POST", "/demo/load-synthetic"),
        ("GET", "/docs"),
    ]
    for method, path in protected:
        no_tok = client.request(method, path)
        err1 = _assert_error_shape(no_tok, 401)
        assert err1["error"] == "unauthorized"

        bad_tok = client.request(method, path, headers={"Authorization": "Bearer wrong"})
        _assert_error_shape(bad_tok, 401)

    # Valid Bearer token works
    headers = {"Authorization": f"Bearer {secret}"}
    ov = client.get("/overview", headers=headers)
    assert ov.status_code == 200
    assert ov.json()["token_protection_enabled"] is True
    assert client.post("/demo/load-synthetic", headers=headers).status_code == 200


def test_consistent_error_contract_and_input_validation_all_routes(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("TL_MAX_INGEST_BYTES", "512")
    client, _ = _client(tmp_path, monkeypatch)
    assert client.post("/demo/load-synthetic").status_code == 200
    inc_id = client.get("/incidents").json()[0]["id"]

    # Ingest invalid sensor_id, bad Content-Length, oversized body
    _assert_error_shape(
        client.post("/ingest/cowrie", params={"sensor_id": "bad\x00id"}, content=""), 422
    )
    _assert_error_shape(client.post("/demo/load-synthetic", params={"sensor_id": "   "}), 422)
    _assert_error_shape(
        client.post("/ingest/cowrie", content="{}", headers={"Content-Length": "abc"}), 400
    )
    _assert_error_shape(client.post("/ingest/cowrie", content="x" * 700), 413)

    # Rejections query limits
    _assert_error_shape(client.get("/ingest/rejections?limit=0"), 422)
    _assert_error_shape(client.get("/ingest/rejections?limit=501"), 422)
    _assert_error_shape(client.get("/ingest/rejections?limit=notanint"), 422)

    # Unknown / invalid IDs
    for path in (
        "/incidents/INC-doesnotexist",
        "/incidents/INC-doesnotexist/timeline",
        "/incidents/INC-doesnotexist/stix",
        "/events/EVT-doesnotexist",
    ):
        err = _assert_error_shape(client.get(path), 404)
        assert err["error"] == "not_found"

    _assert_error_shape(
        client.post("/incidents/INC-doesnotexist/review", json={"decision": "monitor"}), 404
    )
    _assert_error_shape(client.get("/incidents/bad%00id"), 422)
    _assert_error_shape(client.get("/events/bad%00id"), 422)

    # Review invalid payloads: malformed JSON, invalid decision, huge note, control chars
    _assert_error_shape(
        client.post(
            f"/incidents/{inc_id}/review",
            content="{broken-json",
            headers={"Content-Type": "application/json"},
        ),
        422,
    )
    _assert_error_shape(
        client.post(f"/incidents/{inc_id}/review", json={"decision": "ignore"}), 422
    )
    _assert_error_shape(
        client.post(f"/incidents/{inc_id}/review", json={"decision": "monitor", "note": "a" * 501}),
        422,
    )
    _assert_error_shape(
        client.post(
            f"/incidents/{inc_id}/review", json={"decision": "monitor", "note": "bad\x00note"}
        ),
        422,
    )


def test_concurrent_ingest_idempotency_wal_and_restart_persistence(
    tmp_path: Path, monkeypatch
) -> None:
    client, db_path = _client(tmp_path, monkeypatch)

    now = datetime.now(timezone.utc) - timedelta(seconds=30)

    def make_batch(prefix: str, count: int) -> str:
        lines = []
        for idx in range(count):
            lines.append(
                json.dumps(
                    {
                        "eventid": "cowrie.command.input",
                        "session": f"{prefix}-sess-{idx // 3}",
                        "src_ip": "192.0.2.44",
                        "timestamp": (now + timedelta(seconds=idx)).isoformat(),
                        "input": f"echo {prefix}-{idx}",
                    }
                )
            )
        return "\n".join(lines) + "\n"

    shared = dataset()
    batch_a = shared + "\n" + make_batch("t1", 12)
    batch_b = shared + "\n" + make_batch("t2", 12)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(client.post, "/ingest/cowrie", content=batch_a)
        f2 = pool.submit(client.post, "/ingest/cowrie", content=batch_b)
        r1, r2 = f1.result(), f2.result()

    assert r1.status_code == 200 and r2.status_code == 200
    expected_total = len(shared.splitlines()) + 24
    assert r1.json()["new_events"] + r2.json()["new_events"] == expected_total

    # Re-ingest idempotency
    again = client.post("/ingest/cowrie", content=batch_a)
    assert again.status_code == 200
    assert again.json()["new_events"] == 0

    # Escalate an incident, then simulate server restart via reload on same DB
    camp = next(i for i in client.get("/incidents").json() if i["type"] == "campaign")
    assert (
        client.post(
            f"/incidents/{camp['id']}/review",
            json={"decision": "escalate", "note": "persisted across restart"},
        ).status_code
        == 200
    )

    conn = sqlite3.connect(db_path)
    try:
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
    finally:
        conn.close()

    restarted_client, _ = _client(tmp_path, monkeypatch)
    assert restarted_client.get("/overview").json()["events_count"] == expected_total
    persisted = restarted_client.get(f"/incidents/{camp['id']}").json()
    assert persisted["review"] == "escalate"
