import json
import sqlite3
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import eta_live_session as sessions
from amx_processor import poll_window
from eta_engine import MetadataBatch, MetadataRecord, Store
from eta_live_store import PureLiveStore
from ui.main import app


@pytest.fixture
def context(tmp_path, monkeypatch):
    for name in ("ETA_PURE_LIVE_DB", "ETA_ENRICHMENT_DB_PATH", "ETA_CAPTURE_DB_PATH",
                 "ETA_LIVE_AFTER_UTC", "ETA_LIVE_SOURCE_CIDR", "ETA_LIVE_DESTINATION_IP"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ETA_DB_PATH", str(tmp_path / "metadata.sqlite"))
    monkeypatch.setenv("ETA_LIVE_SESSION_DB", str(tmp_path / "sessions.sqlite"))
    monkeypatch.setenv("ETA_READ_ONLY", "true")
    monkeypatch.delenv("ETA_API_TOKEN", raising=False)
    monkeypatch.setattr(sessions, "DESTINATION", "10.115.202.205")
    monkeypatch.setattr(sessions, "PORT", 443)
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    return client, tmp_path


HEADERS = {"x-eta-session-request": "1", "origin": "http://127.0.0.1:8001",
           "content-type": "application/json"}


def url(session_id, action=""):
    return f"/api/local/live-sessions/{session_id}" + (f"/{action}" if action else "")


def point(when, **changes):
    values = dict(record_id=str(uuid4()), src_ip=sessions.SOURCE, dst_ip=sessions.DESTINATION,
                  dst_port=443, protocol="TLS", tls_version="TLS 1.3", started_at=when,
                  ended_at=when + timedelta(seconds=1), tx_bytes=1, rx_bytes=2)
    values.update(changes)
    return MetadataRecord(**values)


def test_lab_scope_preserves_legacy_sessions_and_filters_per_session(context, monkeypatch):
    client, root = context
    old_id, lab_id = str(uuid4()), str(uuid4())
    path = root / "sessions.sqlite"
    sessions._initialize(path)
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                   (old_id, "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00"))
    assert client.get(url(old_id), headers=HEADERS).json()["scope"]["destination_port"] == 443
    monkeypatch.setattr(sessions, "DESTINATION", "10.0.1.254")
    monkeypatch.setattr(sessions, "PORT", 18080)
    lab = client.post(url(lab_id, "start"), headers=HEADERS).json()
    assert lab["scope"] == {"source_cidr": "10.0.1.87/32", "destination_ip": "10.0.1.254",
                            "destination_port": 18080, "nat": None}
    assert client.get(url(old_id), headers=HEADERS).json()["scope"]["destination_ip"] == "10.115.202.205"
    start = datetime.fromisoformat(lab["started_at"])
    candidate = point(start + timedelta(seconds=1), dst_port=18080)
    wrong = point(start + timedelta(seconds=1), dst_ip="10.115.202.205")
    monkeypatch.setattr(sessions, "DESTINATION", "10.115.202.205")
    monkeypatch.setattr(sessions, "PORT", 443)
    assert sessions.observe_unverified([(candidate, start.timestamp() + 2), (wrong, start.timestamp() + 2)],
                                       main_path=root / "metadata.sqlite") == 1
    assert client.get(url(lab_id), headers=HEADERS).json()["scope"] == lab["scope"]


def test_lifecycle_rejects_reuse_and_always_returns_unverified(context):
    client, root = context
    one, two = str(uuid4()), str(uuid4())
    assert client.get(url(one), headers=HEADERS).status_code == 404
    assert not (root / "sessions.sqlite").exists()
    response = client.post(url(one, "start"), headers=HEADERS)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["state"] == "active" and result["flows"] == []
    resumed = client.get("/api/local/active-live-session", headers=HEADERS)
    assert resumed.status_code == 200 and resumed.json()["session_id"] == one
    assert result["verification"] == "unverified" and result["reason"] == sessions.UNVERIFIED
    assert result["scope"] == {"source_cidr": "10.0.1.87/32", "destination_ip": "10.115.202.205",
                               "destination_port": 443, "nat": None}
    assert client.post(url(two, "start"), headers=HEADERS).status_code == 409
    assert client.post(url(two, "stop"), headers=HEADERS).status_code == 404
    stopped = client.post(url(one, "stop"), headers=HEADERS).json()
    assert stopped["state"] == "stopped" and stopped["flows"] == []
    assert client.post(url(one, "stop"), headers=HEADERS).json()["stopped_at"] == stopped["stopped_at"]
    assert client.post(url(one, "start"), headers=HEADERS).status_code == 409
    assert client.post(url(two, "start"), headers=HEADERS).status_code == 200
    assert client.get(f"/api/local/flows?live_session_id={one}").status_code == 409
    for offset in (0, 1, 200):
        response = client.get(f"/api/local/fingerprint-analysis?window_minutes=15&offset={offset}&live_session_id={two}")
        assert response.status_code == 200
        assert response.json()["session_id"] == two and response.json()["flow_records"] == []
    assert client.get("/api/local/live-sessions", headers=HEADERS).status_code == 404
    assert client.get(url("bad-id"), headers=HEADERS).status_code == 422


def test_local_csrf_guard_and_global_read_only(context, monkeypatch):
    client, root = context
    target = url(uuid4(), "start")
    for headers in ({}, {"origin": "http://127.0.0.1:8001"},
                    {"x-eta-session-request": "1", "origin": "https://evil.example"},
                    {**HEADERS, "sec-fetch-site": "same-site"},
                    {**HEADERS, "x-forwarded-for": "127.0.0.1"},
                    {**HEADERS, "host": "evil.example:8001"},
                    {**HEADERS, "host": "evil.example:8001", "origin": "http://evil.example:8001"}):
        assert client.post(target, headers=headers).status_code == 403
    assert client.post(target, headers={"x-eta-session-request": "1", "origin": "http://127.0.0.1:8001"}).status_code == 403
    assert client.post(target, headers={"x-eta-session-request": "1", "content-type": "application/json"}).status_code == 403
    assert client.get(url(uuid4())).status_code == 403
    remote = TestClient(app, base_url="http://127.0.0.1:8001", client=("192.0.2.1", 1234))
    assert remote.post(target, headers=HEADERS).status_code == 403
    assert client.post(target, headers=HEADERS).status_code == 200
    assert client.post("/api/chat", headers=HEADERS).status_code == 403
    assert client.post("/api/local/live-sessions/not-a-uuid/start", headers=HEADERS).status_code == 403
    monkeypatch.setenv("ETA_READ_ONLY", "false")
    monkeypatch.setenv("ETA_API_TOKEN", "secret")
    assert client.post("/api/chat", headers=HEADERS, json={}).status_code == 401


def test_main_application_shares_narrow_read_only_exception(context):
    from main import app as main_app
    client = TestClient(main_app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    session_id = str(uuid4())
    assert client.post(url(session_id, "start"), headers=HEADERS).status_code == 200
    assert client.post("/api/v2/hunts", headers=HEADERS).status_code == 403
    assert client.post(url(session_id, "stop"), headers=HEADERS).status_code == 200


def test_rejects_existing_store_and_hardlink_without_modification(context, monkeypatch):
    client, root = context
    protected = root / "metadata.sqlite"
    with sqlite3.connect(protected) as db:
        db.execute("CREATE TABLE original (value TEXT)")
        db.execute("INSERT INTO original VALUES ('preserve')")
    link = root / "hardlink.sqlite"
    link.hardlink_to(protected)
    before = protected.read_bytes()
    monkeypatch.setenv("ETA_LIVE_SESSION_DB", str(link))
    assert client.post(url(uuid4(), "start"), headers=HEADERS).status_code == 503
    assert protected.read_bytes() == before
    monkeypatch.setenv("ETA_DB_PATH", str(root / "different.sqlite"))
    assert client.post(url(uuid4(), "start"), headers=HEADERS).status_code == 503
    assert protected.read_bytes() == before


def test_unverified_candidates_are_bounded_and_isolated(context):
    client, root = context
    session_id = str(uuid4())
    result = client.post(url(session_id, "start"), headers=HEADERS).json()
    start = datetime.fromisoformat(result["started_at"])
    candidates = [point(start + timedelta(seconds=1)), point(start - timedelta(seconds=1)),
                  point(start + timedelta(seconds=1), src_ip="10.0.1.88"),
                  point(start + timedelta(seconds=1), dst_ip="10.0.1.254"),
                  point(start + timedelta(seconds=1), dst_port=8443)]
    seen = (start + timedelta(seconds=2)).timestamp()
    assert sessions.observe_unverified([(record, seen) for record in candidates], main_path=root / "metadata.sqlite") == 1
    assert sessions.observe_unverified([(record, seen) for record in candidates], main_path=root / "metadata.sqlite") == 0
    result = client.get(url(session_id), headers=HEADERS).json()
    assert result["record_count"] == 1 and result["verification"] == "unverified"
    with sqlite3.connect(root / "sessions.sqlite") as db:
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
        assert {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")} == {"sessions", "observations"}
    client.post(url(session_id, "stop"), headers=HEADERS)
    assert sessions.observe_unverified([(record, seen) for record in candidates], main_path=root / "metadata.sqlite") == 0


def test_legacy_live_views_do_not_expose_stored_unverified_records(context, monkeypatch):
    client, root = context
    store = Store(str(root / "metadata.sqlite"))
    now = datetime.now(timezone.utc)
    store.ingest(MetadataBatch(exporter_id="fixture", source_kind="live", counter_mode="delta",
                               records=[point(now - timedelta(seconds=5), ja3_hash="a" * 32)]))
    monkeypatch.setattr("ui.main.get_service", lambda: type("Service", (), {"store": store})())
    session_id = str(uuid4())
    assert client.post(url(session_id, "start"), headers=HEADERS).status_code == 200
    for path in ("/api/local/flows", "/api/local/flows?window_minutes=15",
                 "/api/local/fingerprint-analysis?window_minutes=15", "/api/local/pure-live"):
        assert client.get(path).status_code == 422
        separator = "&" if "?" in path else "?"
        data = client.get(f"{path}{separator}live_session_id={session_id}").json()
        assert data["status"] == "unverified" and data["reason"] == sessions.UNVERIFIED
        assert data.get("flows", data.get("flow_records")) == []
        assert data["session_id"] == session_id and data["record_count"] == 0
    assert client.get("/api/local/hosts/10.0.1.87").status_code == 422
    assert client.get(f"/api/local/hosts/10.0.1.87?live_session_id={session_id}").status_code == 404
    historical = client.get("/api/local/flows?scope=historical").json()
    assert historical["scope"] == "historical_unverified" and len(historical["flow_records"]) == 1


def test_processor_observes_shared_session_deduplicates_poll(context, monkeypatch, caplog):
    client, root = context
    session_id = str(uuid4())
    session = client.post(url(session_id, "start"), headers=HEADERS).json()
    start = datetime.fromisoformat(session["started_at"]) + timedelta(seconds=2)
    fmt = "%Y:%m:%d %H:%M:%S.%f"
    body = {"src_ip": sessions.SOURCE, "dst_ip": sessions.DESTINATION, "src_port": "1234",
            "dst_port": "443", "protocol": "6", "start_time": start.strftime(fmt),
            "end_time": (start + timedelta(seconds=1)).strftime(fmt), "src_bytes": "1",
            "dst_bytes": "2", "ssl_protocol_version": "TLS 1.3"}
    now = (start + timedelta(seconds=2)).timestamp()
    spool = Mock()
    spool.active_window.return_value = (now, [("key", "generation", 1, now - 1, json.dumps(body).encode())])
    monkeypatch.setattr("amx_processor.live_scope", lambda: None)
    monkeypatch.setattr("eta_engine.live_scope", lambda: None)
    store = Store(str(root / "metadata.sqlite"))
    with caplog.at_level("INFO", logger="amx-processor"):
        poll_window(spool, store, dispatch=Mock())
        poll_window(spool, store, dispatch=Mock())
        poll_window(spool, store, dispatch=Mock())  # Identical observations are not retagged.
    assert "collector provenance is unverified" in caplog.text
    result = client.get(url(session_id), headers=HEADERS).json()
    assert result["record_count"] == 1 and result["verification"] == "unverified"
    data = client.get(f"/api/local/flows?live_session_id={session_id}").json()
    assert len(data["flow_records"]) == 1 and data["flow_records"][0]["ja3_hash"] is None
    assert data["scope"] == "live" and data["source_scope"]["source_cidr"] == "10.0.1.87/32"
    assert data["flow_records"][0]["fields"]["ja3"]["reason_code"] == "not_in_source"
    assert data["warning"] == sessions.WARNING
    pure = client.get(f"/api/local/pure-live?live_session_id={session_id}").json()
    assert len(pure["flows"]) == 1 and pure["flows"][0]["record_id"] == data["flow_records"][0]["record_id"]


def test_existing_historical_and_projection_records_are_never_retagged(context):
    client, root = context
    old_main, old_projection, fresh = (point(datetime.now(timezone.utc) + timedelta(seconds=10)) for _ in range(3))
    store = Store(str(root / "metadata.sqlite"))
    store.ingest(MetadataBatch(exporter_id="unrelated", source_kind="live", counter_mode="delta", records=[old_main]))
    projection = PureLiveStore(root / "projection.sqlite")
    projection.ingest([old_projection])
    main_before = (root / "metadata.sqlite").read_bytes()
    projection_before = (root / "projection.sqlite").read_bytes()
    session_id = str(uuid4())
    start = datetime.fromisoformat(client.post(url(session_id, "start"), headers=HEADERS).json()["started_at"])
    seen = (start + timedelta(seconds=1)).timestamp()
    items = [(record, seen) for record in (old_main, old_projection, fresh)]
    assert sessions.observe_unverified(items, main_path=store.path, projection_path=projection.path) == 1
    page = client.get(f"/api/local/pure-live?live_session_id={session_id}").json()
    assert [item["record_id"] for item in page["flows"]] == [fresh.record_id]
    assert (root / "metadata.sqlite").read_bytes() == main_before
    assert (root / "projection.sqlite").read_bytes() == projection_before
    client.post(url(session_id, "stop"), headers=HEADERS)
    next_id = str(uuid4())
    next_start = datetime.fromisoformat(client.post(url(next_id, "start"), headers=HEADERS).json()["started_at"])
    assert sessions.observe_unverified([(fresh, (next_start + timedelta(seconds=1)).timestamp())],
                                       main_path=store.path, projection_path=projection.path) == 0
    assert client.get(f"/api/local/flows?live_session_id={session_id}").status_code == 409
    assert client.get(f"/api/local/pure-live?live_session_id={session_id}").status_code == 409


def test_strict_boundaries_pagination_and_capacity(context, monkeypatch):
    client, root = context
    session_id = str(uuid4())
    start = datetime.fromisoformat(client.post(url(session_id, "start"), headers=HEADERS).json()["started_at"])
    future = start + timedelta(seconds=10)
    seen = (start + timedelta(seconds=1)).timestamp()
    valid = [point(future) for _ in range(3)]
    candidates = [(point(start), seen), (point(future), start.timestamp()),
                  (point(future), float("nan")), (point(future), seen + 10),
                  (point(future, src_ip="10.0.1.88"), seen),
                  (point(future, dst_ip="10.0.1.254"), seen),
                  (point(future, dst_port=80), seen)] + [(item, seen) for item in valid]
    monkeypatch.setattr(sessions, "MAX_SESSION_RECORDS", 2)
    assert sessions.observe_unverified(candidates, main_path=root / "metadata.sqlite", snapshot_at=seen) == 2
    first = client.get(f"/api/local/flows?live_session_id={session_id}&limit=1&offset=0").json()
    second = client.get(f"/api/local/flows?live_session_id={session_id}&limit=1&offset=1").json()
    assert first["flow_records_truncated"] and not second["flow_records_truncated"]
    assert first["flow_records"][0]["record_id"] != second["flow_records"][0]["record_id"]
    assert first["record_count"] == second["record_count"] == 2
    assert client.get(f"/api/local/pure-live?live_session_id={session_id}&destination_port=8443").json()["flows"] == []
    assert client.get(f"/api/local/flows?live_session_id={session_id}&limit=201").status_code == 422
    assert client.get(f"/api/local/pure-live?live_session_id={session_id}&offset=10001").status_code == 422
    assert sessions.observe_unverified([(valid[2], seen)], main_path=root / "metadata.sqlite") == 0


def test_snapshot_cannot_write_into_replacement_session(context):
    client, root = context
    first, second = str(uuid4()), str(uuid4())
    client.post(url(first, "start"), headers=HEADERS)
    snapshot = sessions.active_session()
    client.post(url(first, "stop"), headers=HEADERS)
    start = datetime.fromisoformat(client.post(url(second, "start"), headers=HEADERS).json()["started_at"])
    candidate = point(start + timedelta(seconds=1))
    assert sessions.observe_unverified([(candidate, (start + timedelta(seconds=2)).timestamp())],
                                       main_path=root / "metadata.sqlite", expected_session_id=snapshot["session_id"]) == 0
    assert client.get(url(second), headers=HEADERS).json()["record_count"] == 0


@pytest.mark.parametrize("marker", [
    {"simulation": True}, {"is_simulated": True}, {"source_kind": "demo"},
    {"data_source": "mock"}, {"simulated_enrichment": {"is_simulated": True}},
])
def test_processor_rejects_simulation_markers(context, monkeypatch, marker):
    client, root = context
    session_id = str(uuid4())
    start = datetime.fromisoformat(client.post(url(session_id, "start"), headers=HEADERS).json()["started_at"])
    event = start + timedelta(seconds=1)
    fmt = "%Y:%m:%d %H:%M:%S.%f"
    body = {"src_ip": sessions.SOURCE, "dst_ip": sessions.DESTINATION, "src_port": "1234",
            "dst_port": "443", "protocol": "6", "start_time": event.strftime(fmt),
            "end_time": (event + timedelta(seconds=1)).strftime(fmt), "src_bytes": "1",
            "dst_bytes": "2", "ssl_protocol_version": "TLS 1.3", **marker}
    now = (event + timedelta(seconds=2)).timestamp()
    spool = Mock()
    spool.active_window.return_value = (now, [("key", "generation", 1, now - 1, json.dumps(body).encode())])
    monkeypatch.setattr("amx_processor.live_scope", lambda: None)
    monkeypatch.setattr("eta_engine.live_scope", lambda: None)
    poll_window(spool, Store(str(root / "metadata.sqlite")), dispatch=Mock())
    assert client.get(url(session_id), headers=HEADERS).json()["record_count"] == 0