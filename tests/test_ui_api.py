"""Tests for Phase P6 backend support endpoints, security headers, and CORS."""

from __future__ import annotations

import importlib
from pathlib import Path

from fastapi.testclient import TestClient


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("TL_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("TL_ENRICH_DB", str(tmp_path / "e.db"))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("TL_CORS_ORIGINS", raising=False)

    import app.main as main_mod

    importlib.reload(main_mod)
    return TestClient(main_mod.app)


def test_overview_demo_load_and_timeline_strips_passwords(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)

    ov0 = client.get("/overview")
    assert ov0.status_code == 200
    d0 = ov0.json()
    assert d0["events_count"] == 0
    assert d0["p2_auth_enabled"] is False
    assert d0["llm_configured"] is False

    loaded = client.post("/demo/load-synthetic")
    assert loaded.status_code == 200
    assert loaded.json()["dataset_label"] == "SYNTHETIC"
    assert loaded.json()["new_events"] > 20

    ov1 = client.get("/overview").json()
    assert ov1["events_count"] > 20
    assert ov1["incidents_count"] >= 1
    assert "sensor-01" in ov1["sensor_ids"]

    incs = client.get("/incidents").json()
    camp = next(i for i in incs if i["type"] == "campaign")
    tl = client.get(f"/incidents/{camp['id']}/timeline")
    assert tl.status_code == 200
    events = tl.json()["events"]
    assert len(events) > 0
    for ev in events:
        assert "password" not in ev["fields"]


def test_security_headers_csp_and_locked_cors(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    resp = client.get("/overview")
    assert resp.status_code == 200
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"

    allowed = client.get("/overview", headers={"Origin": "http://localhost:5173"})
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

    blocked = client.get("/overview", headers={"Origin": "https://evil.example"})
    assert blocked.headers.get("access-control-allow-origin") is None


def test_overview_data_mode_and_review_history_persistence(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)

    ov0 = client.get("/overview").json()
    assert ov0["data_mode"] == "EMPTY"
    assert ov0["last_ingest_at"] is None
    assert ov0["llm_provider"] == "none"

    client.post("/demo/load-synthetic")
    ov1 = client.get("/overview").json()
    assert ov1["data_mode"] == "SYNTHETIC"
    assert ov1["last_ingest_at"] is not None

    incs = client.get("/incidents").json()
    inc_id = incs[0]["id"]
    assert incs[0]["review_history"] == []

    r1 = client.post(
        f"/incidents/{inc_id}/review", json={"decision": "monitor", "note": "First check"}
    )
    assert r1.status_code == 200
    r2 = client.post(
        f"/incidents/{inc_id}/review", json={"decision": "escalate", "note": "Confirmed payload"}
    )
    assert r2.status_code == 200

    inc_after = client.get(f"/incidents/{inc_id}").json()
    assert inc_after["review"] == "escalate"
    hist = inc_after["review_history"]
    assert len(hist) == 2
    assert hist[0]["decision"] == "escalate"
    assert hist[0]["note"] == "Confirmed payload"
    assert hist[0]["ts"]
    assert hist[1]["decision"] == "monitor"
