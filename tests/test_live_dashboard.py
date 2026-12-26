import hashlib
import json
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from eta_engine import AnalysisLimitError, MetadataBatch, MetadataRecord, Store, fingerprint_record, utc_now
from eta_identity import InstanceMetadata, resolve_endpoint
from eta_live_store import PureLiveStore
from scripts.docker_inventory import docker_mappings, docker_observations, match_flows
from ui.main import app


@pytest.fixture
def setup_dashboard(tmp_path, monkeypatch):
    now = utc_now().replace(microsecond=0)
    store = Store(str(tmp_path / "isolated.sqlite3"))
    monkeypatch.setenv("ETA_READ_ONLY", "true")
    monkeypatch.setenv("ETA_API_TOKEN", "dashboard-secret")
    monkeypatch.setenv("ETA_INSTANCE_METADATA_FILE", str(tmp_path / "inventory.json"))
    (tmp_path / "inventory.json").write_text('{"version":1}')
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    return client, store, now


def add_flow(store, now, source_kind="live", **changes):
    record = MetadataRecord(
        record_id=str(uuid4()), src_ip="192.0.2.1", dst_ip="192.0.2.2",
        src_port=23456, dst_port=443, protocol="TLS 1.3", tls_version="TLS 1.3",
        started_at=now - timedelta(seconds=10), ended_at=now - timedelta(seconds=1),
        tx_bytes=100, rx_bytes=200, **changes,
    )
    store.ingest(MetadataBatch(exporter_id="test", source_kind=source_kind,
                               counter_mode="delta", records=[record]))


def test_pure_live_endpoint_is_read_only_scoped_and_preserves_nulls(setup_dashboard, tmp_path, monkeypatch):
    client, store, now = setup_dashboard
    path = tmp_path / "pure.sqlite3"
    monkeypatch.setenv("ETA_PURE_LIVE_DB", str(path))
    assert client.get("/api/local/pure-live").status_code == 422
    assert client.get("/api/local/pure-live/history").json()["status"] == "not_initialized"
    assert not path.exists()
    pure = PureLiveStore(path)
    pure.ingest([MetadataRecord(
        record_id=str(uuid4()), src_ip="192.0.2.1", dst_ip="192.0.2.2",
        src_port=1234, dst_port=18080, protocol="TLS 1.3", tls_version="TLS 1.3",
        started_at=now - timedelta(seconds=2), ended_at=now,
        tx_bytes=10, rx_bytes=20,
    )])
    assert client.get("/api/local/pure-live?destination_port=18080").status_code == 422
    response = client.get("/api/local/pure-live/history?destination_port=18080&limit=1")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["status"] == "available" and data["health"]["accepted"] == 1
    assert data["scope"] == "historical_unverified"
    assert "baseline_status" not in data["flows"][0]
    baseline = client.get(f"/api/local/baselines/{data['flows'][0]['record_id']}").json()
    assert baseline["scope"] == "baseline" and baseline["baseline"]["status"] == "INSUFFICIENT_HISTORY"
    assert data["flows"][0]["timing_std_dev"] is None
    assert data["flows"][0]["interval_mean"] is None
    assert not {"ja3_hash", "ja3s_hash", "tcp_rtt_ms"} & data["flows"][0].keys()
    assert client.get("/api/local/pure-live/history?destination_port=443").json()["flows"] == []
    assert client.get("/api/local/pure-live?limit=201").status_code == 422
    assert client.get("/api/local/pure-live", headers={"origin": "https://example.com"}).status_code == 403
    monkeypatch.setenv("ETA_DB_PATH", str(path))
    assert client.get("/api/local/pure-live/history").status_code == 503


def test_pure_live_panel_renders_missing_values_as_text():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
    script = html[html.index("        let pureLiveRevision = 0;"):html.index("        setInterval(() => {")]
    harness = """
        class Element {
            constructor() { this.children = []; this.textContent = ''; this.value = ''; }
            set innerHTML(value) { throw Error('untrusted HTML'); }
            appendChild(child) { this.children.push(child); }
            replaceChildren() { this.children = []; }
        }
        const elements = {}, document = {createElement: () => new Element()};
        const byId = id => elements[id] ||= new Element();
        const display = value => value == null ? 'Missing' : String(value);
        const setText = (id, value) => byId(id).textContent = value;
        const addCell = (row, value) => {const cell = new Element(); cell.textContent = display(value); row.appendChild(cell);};
        const apiFetch = async () => ({status: 'available', flows: [{
            src_ip: '<img src=x>', src_port: 1234, dst_ip: '192.0.2.2', dst_port: 18080,
            timing_std_dev: null, baseline_status: 'INSUFFICIENT_HISTORY', prior_record_count: 0
        }], health: null});
    """ + script + """
        loadPureLive().then(() => {
            const cells = byId('pure-live-table').children[0].children;
            if (cells[1].textContent !== '<img src=x>:1234') throw Error('source was not rendered as text');
            if (!cells[6].textContent.includes('Missing')) throw Error('missing timing was not preserved');
            if (!cells[7].textContent.includes('INSUFFICIENT_HISTORY')) throw Error('baseline status missing');
            if (!byId('pure-live-status').textContent.includes('health unavailable')) throw Error('missing health state');
        });
    """
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr + result.stdout


def test_read_only_dashboard_fetches_and_renders_projection_without_port():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
    fetch_code = html[html.index("        async function apiFetch("):html.index("        function showLiveHealth(")]
    panel_code = html[html.index("        let pureLiveRevision = 0;"):html.index("        setInterval(() => {")]
    harness = """
        class Element {
            constructor() { this.children = []; this.textContent = ''; this.value = ''; }
            appendChild(child) { this.children.push(child); }
            replaceChildren() { this.children = []; }
        }
        const elements = {}, document = {createElement: () => new Element()};
        const byId = id => elements[id] ||= new Element();
        const display = value => value == null ? 'Missing' : String(value);
        const setText = (id, value) => byId(id).textContent = display(value);
        const addCell = (row, value) => {const cell = new Element(); cell.textContent = display(value); row.appendChild(cell);};
        const readOnlyMode = true;
        class Headers { constructor() {} set() { throw Error('unexpected auth header'); } }
        let requested = '';
        const fetch = async (url, options) => {
            requested = url;
            if (options.credentials !== 'omit') throw Error('credentials unexpectedly included');
            return {ok: true, json: async () => ({status: 'available', truncated: false, health: null,
                flows: [{src_ip: '192.0.2.1', src_port: 1234, dst_ip: '192.0.2.2', dst_port: 443,
                         ended_at: 'observed', baseline_status: 'INSUFFICIENT_HISTORY'}]})};
        };
    """ + fetch_code + panel_code + """
        loadPureLive().then(async () => {
            if (requested !== '/api/local/pure-live?limit=100') throw Error('unexpected projection request');
            if (byId('pure-live-table').children.length !== 1) throw Error('flow not rendered');
            if (byId('pure-live-count').textContent !== '1' || byId('pure-live-sources').textContent !== '1') throw Error('wrong sample summary');
            try { await apiFetch('/api/local/pure-live?limit=100', {method: 'POST'}); throw Error('write allowed'); }
            catch (e) { if (!e.message.includes('refuses write')) throw e; }
        });
    """
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr + result.stdout


def test_read_only_targets_and_null_evidence_remain_visible_on_failed_poll(setup_dashboard):
    client, store, now = setup_dashboard
    add_flow(store, now)
    add_flow(store, now, "demo", ja3_hash="a" * 32)
    store.record_processor_health(False, 30, "ssh", failure_code="CONNECTIVITY_FAILED")
    data = client.get("/api/local/flows?limit=200&scope=historical").json()
    assert data["read_only"] is True
    assert {host["label"] for host in data["hosts"]} == {"192.0.2.1", "192.0.2.2"}
    assert all(host["locked_reason"] == "Read-only mode refuses write actions." for host in data["hosts"])
    assert data["poller_health"]["failure_code"] == "CONNECTIVITY_FAILED"
    assert len(data["flow_records"]) == 1
    assert data["flow_records"][0]["source_kind"] == "live"
    assert data["flow_records"][0]["ja3_hash"] is None
    assert data["flow_records"][0]["ja3s_hash"] is None
    assert data["flow_records"][0]["tcp_rtt_ms"] is None
    assert client.post("/api/chat", json={"message": "investigate"}).status_code == 403
    assert client.post("/api/precrypt", json={}).status_code == 403


def test_vm_mapping_and_legacy_enrichment_are_not_exposed_or_looked_up(setup_dashboard, tmp_path, monkeypatch):
    client, store, now = setup_dashboard
    add_flow(store, now, ja3_hash="a" * 32, ja3s_hash="b" * 32)
    with store.connect() as db:
        legacy = json.loads(db.execute("SELECT record_json FROM metadata").fetchone()[0])
        legacy.update(src_instance_status="resolved", src_instance_id="legacy-instance-id",
                      src_instance_name="legacy-instance-secret", src_instance_source="configured_mapping",
                      src_instance_mapping_id="legacy-mapping", src_instance_observed_at=now.isoformat(),
                      src_instance_observed_at_precision="timestamp", src_instance_valid_from=now.isoformat(),
                      src_instance_validity_precision="timestamp", dst_country="legacy-country-secret",
                      dst_asn=64500, dst_asn_name="legacy-network-secret")
        payload = json.dumps(legacy)
        db.execute("UPDATE metadata SET record_json=?, serialized_bytes=?", (payload, len(payload.encode())))
    container_id = "ab" * 32
    (tmp_path / "inventory.json").write_text(json.dumps({
        "version": 1,
        "configured_mappings": [{
            "mapping_id": "vm", "address": "192.0.2.1", "instance_id": str(uuid4()),
            "instance_name": "vm-hostname", "source": "configured_mapping",
            "observed_at": now.isoformat(), "valid_from": (now - timedelta(hours=1)).isoformat(),
            "container_id": container_id,
        }],
    }))
    identity_lookup = Mock(side_effect=AssertionError("identity lookup must not run"))
    geo_lookup = Mock(side_effect=AssertionError("GeoIP lookup must not run"))
    monkeypatch.setattr("eta_identity.load_instance_metadata", identity_lookup)
    monkeypatch.setattr("eta_geoip._reader", geo_lookup)
    monkeypatch.setattr("ui.main.utc_now", lambda: now)
    for path in ("/api/local/flows?limit=200&scope=historical", "/api/local/flows?window_minutes=15&scope=historical",
                 "/api/local/fingerprint-analysis?window_minutes=15&scope=historical"):
        response = client.get(path)
        assert response.status_code == 200
        flow = response.json()["flow_records"][0]
        assert not {"source_identity", "destination_identity", "identity_context", "dst_country", "dst_asn",
                    "dst_asn_name", "src_instance_name"} & flow.keys()
        assert flow["ja3_hash"] == "a" * 32 and flow["ja3s_hash"] == "b" * 32
        for secret in (container_id, "vm-hostname", "legacy-instance-id", "legacy-instance-secret",
                       "legacy-country-secret", "legacy-network-secret", "64500"):
            assert secret not in response.text
    identity_lookup.assert_not_called()
    geo_lookup.assert_not_called()


@pytest.mark.parametrize("source_resolved", [True, False])
def test_inventory_renders_telemetry_without_identity(source_resolved):
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
    script = html[html.index("        function addCell("):html.index("        async function decryptFlow(")]
    harness = """
        class Element {
            constructor(tag) { this.tag = tag; this.children = []; this.textContent = ''; this.dataset = {}; }
            set innerHTML(value) { throw Error('untrusted data must not be rendered as HTML'); }
            appendChild(child) { this.children.push(child); return child; }
            append(...children) { this.children.push(...children); }
            replaceChildren() { this.children = []; }
            addEventListener() {}
        }
        const elements = {};
        const document = {createElement: tag => new Element(tag)};
        const byId = id => elements[id] ||= new Element(id);
        const display = value => value == null ? 'Missing' : String(value);
        const displayMath = display;
        const evidenceText = field => display(field.value);
        const storedEvidenceText = () => '';
        const setText = () => {};
        const readOnlyMode = true;
    """ + script + """
        const id = 'ab'.repeat(32);
        const sourceResolved = SOURCE_RESOLVED;
        const identity = resolved => ({
            status: resolved ? 'resolved' : 'unresolved',
            container_id: id,
            name: 'docker-hostname-must-not-be-in-id-cell'
        });
        renderInventory([], null, [{
            src_ip: '192.0.2.1', dst_ip: '192.0.2.2', dst_port: 443,
            source_kind: 'live', protocol: 'TCP', application: '<img src=x onerror=alert(1)>',
            ja3_hash: 'a'.repeat(32), ja3s_hash: 'b'.repeat(32), tcp_rtt_ms: 0.33, ended_at: 'now',
            source_identity: identity(sourceResolved),
            destination_identity: identity(!sourceResolved)
        }], false, true);
        const cells = byId('inventory-table').children[0].children;
        if (cells.length !== 8) throw Error('wrong inventory column count');
        if (cells[0].textContent !== 'NOT EVALUATED · stored sample') throw Error('missing status');
        if (cells[1].children[0].textContent !== 'LIVE') throw Error('missing provenance');
        if (cells[2].textContent !== '192.0.2.1' || cells[3].textContent !== '192.0.2.2:443') throw Error('incorrect endpoints');
        if (cells[4].textContent !== '<img src=x onerror=alert(1)> / TCP' || cells[4].children.length) throw Error('application not rendered as text');
        if (cells[5].textContent !== `JA3: ${'a'.repeat(32)} · JA3S: ${'b'.repeat(32)} · TCP RTT: 0.33`) throw Error('missing fingerprints');
        if (cells[6].textContent !== 'now' || cells[7].textContent !== 'No analysis action') throw Error('incorrect time or action');
        const text = node => node.textContent + node.children.map(text).join('');
        if (text(byId('inventory-table')).includes(id) || text(byId('inventory-table')).includes('docker-hostname')) throw Error('identity leaked');
        renderInventory([], null, [], false, true);
        const empty = byId('inventory-table').children[0].children[0];
        if (empty.textContent !== 'No stored live metadata yet.' || empty.colSpan !== 8) throw Error('incorrect inventory empty state');
    """
    harness = harness.replace("SOURCE_RESOLVED", str(source_resolved).lower())
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr + result.stdout


def test_main_dashboard_instance_enforces_read_only(setup_dashboard):
    from main import app as dashboard_app

    client = TestClient(dashboard_app)
    for path in ("/api/v2/metadata", "/api/chat", "/api/precrypt"):
        assert client.post(path, json={}).status_code == 403


def test_default_mode_refuses_write_actions(setup_dashboard, monkeypatch):
    client, _, _ = setup_dashboard
    monkeypatch.delenv("ETA_READ_ONLY")
    for path in ("/api/chat", "/api/precrypt"):
        assert client.post(path, json={}).status_code == 403


def test_bounded_window_and_cap_reason(setup_dashboard, monkeypatch):
    client, store, now = setup_dashboard
    add_flow(store, now)
    add_flow(store, now - timedelta(hours=1))
    monkeypatch.setattr("ui.main.utc_now", lambda: now)
    response = client.get("/api/local/flows?window_minutes=15&scope=historical")
    assert response.status_code == 200
    assert len(response.json()["flow_records"]) == 1
    assert response.json()["summary"]["stored_records"] == 1
    monkeypatch.setattr("ui.main.analyze", Mock(side_effect=AnalysisLimitError(
        "More than 10000 records; no partial verdict produced.")))
    capped = client.get("/api/local/flows?window_minutes=15&scope=historical")
    assert capped.status_code == 413
    assert "10000" in capped.json()["detail"]
    assert "summary" not in capped.json()
    assert len(client.get("/api/local/flows?limit=200&scope=historical").json()["flow_records"]) == 2


@pytest.mark.parametrize("changes", [
    {"ja3_hash": None}, {"ja3s_hash": None}, {"ja3_hash": " "}, {"ja3s_hash": "N/A"},
    {"ja3_hash": "0" * 32},
])
def test_fingerprint_eligibility_accepts_one_valid_hash(setup_dashboard, changes):
    _, _, now = setup_dashboard
    data = {
        "record_id": "eligible", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
        "dst_port": 443, "protocol": "TLS_1_3", "started_at": now - timedelta(seconds=2),
        "ended_at": now - timedelta(seconds=1), "tx_bytes": 1, "rx_bytes": 1,
        "ja3_hash": " A" + "A" * 31 + " ", "ja3s_hash": " B" + "B" * 31 + " ",
    }
    normalized = fingerprint_record(data)
    assert normalized is not None
    assert (normalized.protocol, normalized.ja3_hash, normalized.ja3s_hash) == ("TLS 1.3", "a" * 32, "b" * 32)
    partial = fingerprint_record({**data, **changes})
    assert partial is not None
    assert sum(value is not None for value in (partial.ja3_hash, partial.ja3s_hash)) == 1


@pytest.mark.parametrize("protocol", [None, "  ", " uNkNoWn ", "n/a"])
def test_fingerprint_eligibility_preserves_hash_with_unknown_protocol(setup_dashboard, protocol):
    _, _, now = setup_dashboard
    data = {
        "record_id": "ineligible", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
        "dst_port": 443, "protocol": protocol, "started_at": now - timedelta(seconds=2),
        "ended_at": now - timedelta(seconds=1), "tx_bytes": 1, "rx_bytes": 1,
        "ja3_hash": None, "ja3s_hash": "B" * 32,
    }
    normalized = fingerprint_record(data)
    assert normalized is not None
    assert normalized.protocol == "UNKNOWN"
    assert normalized.ja3_hash is None and normalized.ja3s_hash == "b" * 32


def test_fingerprint_eligibility_rejects_when_both_hashes_are_missing(setup_dashboard):
    _, _, now = setup_dashboard
    data = {
        "record_id": "no-fingerprint", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
        "dst_port": 443, "protocol": "TLS", "started_at": now - timedelta(seconds=2),
        "ended_at": now - timedelta(seconds=1), "tx_bytes": 1, "rx_bytes": 1,
        "ja3_hash": None, "ja3s_hash": "N/A",
    }
    assert fingerprint_record(data) is None


def test_fingerprint_window_filters_before_pagination_and_scoring(setup_dashboard, monkeypatch):
    from ui import main as dashboard

    client, store, now = setup_dashboard
    monkeypatch.setattr(dashboard, "utc_now", lambda: now)

    def insert(record_id, protocol, ja3, ja3s, ended_at):
        record = MetadataRecord(
            record_id=record_id, src_ip="192.0.2.1", dst_ip="192.0.2.2", dst_port=443,
            protocol=protocol, started_at=ended_at - timedelta(seconds=1), ended_at=ended_at,
            tx_bytes=10, rx_bytes=20, ja3_hash=ja3, ja3s_hash=ja3s,
        )
        store.ingest(MetadataBatch(exporter_id="test", source_kind="live",
                                   counter_mode="delta", records=[record]))

    insert("good-1", "TLS_1_3", "A" * 32, "B" * 32, now - timedelta(seconds=4))
    insert("good-2", "TCP", "c" * 32, "d" * 32, now - timedelta(seconds=5))
    insert("no-ja3", "TLS", None, "b" * 32, now - timedelta(seconds=1))
    insert("no-ja3s", "TLS", "a" * 32, None, now - timedelta(seconds=2))
    insert("unknown", "unknown", "a" * 32, "b" * 32, now - timedelta(seconds=3))
    insert("historical-good", "TLS", "A" * 32, "B" * 32, now - timedelta(minutes=16))
    insert("historical-excluded", "TLS", "c" * 32, None, now - timedelta(minutes=17))
    with store.connect() as db:
        before = [tuple(row) for row in db.execute("SELECT evidence_id, record_json FROM metadata ORDER BY evidence_id")]

    original_analyze = dashboard.analyze
    calls = []

    def track_analysis(*args, **kwargs):
        result = original_analyze(*args, **kwargs)
        calls.append((kwargs, result))
        return result

    monkeypatch.setattr(dashboard, "analyze", track_analysis)
    first = client.get("/api/local/fingerprint-analysis?window_minutes=15&limit=1&scope=historical")
    assert first.status_code == 200
    assert first.headers["cache-control"] == "no-store"
    data = first.json()
    assert (data["eligible_count"], data["total_count"], data["excluded_count"]) == (5, 5, 0)
    assert len(data["flow_records"]) == 1 and data["flow_records_truncated"]
    assert data["flow_records"][0]["ja3_hash"] is None
    assert data["flow_records"][0]["ja3s_hash"] == "b" * 32
    assert len(data["findings"]) == 5
    kwargs, result = calls[0]
    assert kwargs["fingerprint_only"] is True
    assert {flow.record.record_id for flow in kwargs["current_flows"]} == {
        "good-1", "good-2", "no-ja3", "no-ja3s", "unknown",
    }
    assert {flow.record.record_id for flow in result.evidence} == {
        "good-1", "good-2", "no-ja3", "no-ja3s", "unknown",
    }
    assert next(flow.record.ja3_hash for flow in kwargs["current_flows"] if flow.record.record_id == "no-ja3") is None
    assert next(flow.record.ja3s_hash for flow in kwargs["current_flows"] if flow.record.record_id == "no-ja3s") is None
    assert result.baseline.record_count == 0
    assert result.baseline.status == "not_evaluated"
    assert result.baseline.ja3_hashes == []
    assert all(fact["behavioral_deviation_metrics"]["baseline_session_count"] == 0
               for fact in result.combined_facts)
    second = client.get("/api/local/fingerprint-analysis?window_minutes=15&limit=1&offset=1&scope=historical").json()
    assert second["flow_records"][0]["flow_id"] != data["flow_records"][0]["flow_id"]
    assert len(second["findings"]) == 5 and second["flow_records_truncated"]
    with store.connect() as db:
        after = [tuple(row) for row in db.execute("SELECT evidence_id, record_json FROM metadata ORDER BY evidence_id")]
    assert after == before
    general = client.get("/api/local/flows?window_minutes=15&scope=historical").json()
    assert len(general["flow_records"]) == 5


def test_fingerprint_empty_window_does_not_score(setup_dashboard, monkeypatch):
    client, store, now = setup_dashboard
    add_flow(store, now)
    score = Mock(side_effect=AssertionError("empty subset must not be scored"))
    monkeypatch.setattr("ui.main.utc_now", lambda: now)
    monkeypatch.setattr("ui.main.analyze", score)
    response = client.get("/api/local/fingerprint-analysis?window_minutes=15&scope=historical")
    assert response.status_code == 200
    assert (response.json()["eligible_count"], response.json()["total_count"]) == (0, 1)
    assert response.json()["flow_records"] == [] and response.json()["findings"] == []
    score.assert_not_called()
    assert client.get("/api/local/fingerprint-analysis").status_code == 422


def test_fingerprint_conflicting_session_is_not_scored(setup_dashboard, monkeypatch):
    client, store, now = setup_dashboard
    records = [
        MetadataRecord(
            record_id=f"session-{index}", src_ip="192.0.2.1", dst_ip="192.0.2.2",
            dst_port=443, protocol="TLS", started_at=now - timedelta(seconds=4 - index * 2),
            ended_at=now - timedelta(seconds=3 - index * 2), tx_bytes=10, rx_bytes=20,
            ja3_hash=value * 32, ja3s_hash="b" * 32,
        )
        for index, value in enumerate(("a", "c"))
    ]
    store.ingest(MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta",
                               amx_session_key="session", amx_generation="generation", records=records))
    monkeypatch.setattr("ui.main.utc_now", lambda: now)
    data = client.get("/api/local/fingerprint-analysis?window_minutes=15&scope=historical").json()
    assert data["eligible_count"] == 2
    assert len(data["flow_records"]) == 2
    assert len(data["findings"]) == 1
    assert data["findings"][0]["status"] == "NOT_EVALUATED"
    assert not any(value is True for value in data["findings"][0]["indicators"].values())


def test_fingerprint_cap_and_local_access_fail_closed(setup_dashboard, monkeypatch):
    client, store, now = setup_dashboard
    for _ in range(3):
        add_flow(store, now, ja3_hash="a" * 32, ja3s_hash="b" * 32)
    score = Mock(side_effect=AssertionError("partial window must not be scored"))
    monkeypatch.setattr("ui.main.utc_now", lambda: now)
    monkeypatch.setattr("ui.main.MAX_WINDOW_RECORDS", 2)
    monkeypatch.setattr("ui.main.analyze", score)
    response = client.get("/api/local/fingerprint-analysis?window_minutes=15&scope=historical")
    assert response.status_code == 413
    assert "eligible_count" not in response.json()
    score.assert_not_called()
    assert client.get("/api/local/fingerprint-analysis?window_minutes=15",
                      headers={"origin": "http://example.test"}).status_code == 403


def test_fingerprint_view_renders_eligible_rows_and_empty_state():
    runtime = shutil.which("node") or shutil.which("jsc")
    if not runtime:
        candidate = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
        runtime = str(candidate) if candidate.is_file() else None
    if not runtime:
        pytest.skip("JavaScript runtime not available")
    html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
    script = html[html.index("        function addCell("):html.index("        function renderInventory(")]
    harness = """
        class Element {
            constructor(tag) { this.tag = tag; this.children = []; this.textContent = ''; }
            set innerHTML(value) { throw Error('untrusted data must not be rendered as HTML'); }
            appendChild(child) { this.children.push(child); return child; }
            append(...children) { this.children.push(...children); }
            replaceChildren() { this.children = []; }
        }
        const elements = {};
        const document = {createElement: tag => new Element(tag)};
        const byId = id => elements[id] ||= new Element(id);
        const setText = (id, value) => { byId(id).textContent = String(value); };
        const display = value => value == null ? 'Missing' : String(value);
        const displayMath = display;
    """ + script + """
        const id = 'ab'.repeat(32);
        const flow = {flow_id:'one', src_ip:'192.0.2.1', dst_ip:'192.0.2.2', dst_port:443,
            protocol:'<img src=x onerror=alert(1)>', ja3_hash:'a'.repeat(32), ja3s_hash:'b'.repeat(32), tcp_rtt_ms:0.33, ended_at:'now',
            source_identity:{status:'resolved', container_id:id, name:'not-in-id-cell'},
            destination_identity:{status:'unresolved', name:'not-in-id-cell'}};
        renderFingerprintAnalysis({eligible_count:1,total_count:3,excluded_count:2,
            flow_records:[flow],flow_records_truncated:false,
            findings:[{evidence_id:'one', status:'EVALUATED', severity:'NONE', indicators:{ja3_anomaly:true}}]});
        if (!byId('fingerprint-count').textContent.includes('1 eligible of 3')) throw Error('incorrect count');
        if (!byId('fingerprint-count').textContent.includes('2 NOT EVALUATED')) throw Error('missing exclusion');
        if (byId('fingerprint-findings').textContent !== '1 session results · 1 evaluated · 1 with indicators') throw Error('incorrect finding totals');
        const cells = byId('fingerprint-table').children[0].children;
        if (cells.length !== 6) throw Error('wrong fingerprint column count');
        if (cells[0].textContent !== '192.0.2.1' || cells[1].textContent !== '192.0.2.2:443') throw Error('incorrect endpoints');
        if (cells[2].textContent !== flow.protocol || cells[2].children.length) throw Error('protocol not rendered as text');
        if (cells[3].textContent !== `JA3: ${flow.ja3_hash} · JA3S: ${flow.ja3s_hash} · TCP RTT: 0.33`) throw Error('incorrect fingerprint evidence');
        if (cells[4].textContent !== 'now' || cells[5].textContent !== 'EVALUATED / NONE · ja3_anomaly') throw Error('incorrect finding');
        if (cells.some(cell => cell.textContent.includes(id) || cell.textContent.includes('not-in-id-cell'))) throw Error('identity leaked');
        renderFingerprintAnalysis({eligible_count:1,total_count:1,excluded_count:0,
            flow_records:[{...flow, ja3_hash:null, ja3s_hash:flow.ja3s_hash}], findings:[],flow_records_truncated:true});
        const partial = byId('fingerprint-table').children[0].children;
        if (partial[3].textContent !== `JA3: Missing · JA3S: ${flow.ja3s_hash} · TCP RTT: 0.33`) throw Error('missing hash fabricated');
        if (partial[5].textContent !== 'No individual session result') throw Error('missing session result');
        if (!byId('fingerprint-findings').textContent.includes('showing first page')) throw Error('missing truncation warning');
        renderFingerprintAnalysis({eligible_count:0,total_count:1,excluded_count:1,
            flow_records:[],findings:[],flow_records_truncated:false});
        const empty = byId('fingerprint-table').children[0].children[0];
        if (empty.textContent !== 'No eligible flows' || empty.colSpan !== 6) throw Error('missing empty state');
    """
    result = subprocess.run([runtime, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr + result.stdout


def test_fleet_cap_returns_no_partial_totals(setup_dashboard):
    client, store, now = setup_dashboard
    mocked_db = Mock()
    mocked_db.execute.return_value.fetchone.return_value = [1001]
    mocked_db.execute.return_value.fetchall.return_value = [(f"192.0.2.{i}",) for i in range(1001)]
    from unittest.mock import patch
    with patch("ui.main.live_health", return_value=(None, {})), \
            patch.object(store, "connect") as connect:
        connect.return_value.__enter__.return_value = mocked_db
        response = client.get("/api/local/flows?window_minutes=15&scope=historical")
    assert response.status_code == 413
    assert "1000 source hosts" in response.json()["detail"]
    assert "hosts" not in response.json()


def test_docker_inventory_cannot_establish_scope_or_published_binding():
    now = utc_now()
    container = {"Id": "container-real-id", "Name": "/observed-name", "NetworkSettings": {
        "Networks": {"bridge": {"IPAddress": "172.18.0.2"}},
        "Ports": {"443/tcp": [{"HostIp": "192.0.2.10", "HostPort": "8443"},
                              {"HostIp": "0.0.0.0", "HostPort": "9443"}]},
    }, "State": {"Status": "running", "StartedAt": (now - timedelta(hours=1)).isoformat(),
                 "FinishedAt": "0001-01-01T00:00:00Z"}}
    mappings = docker_mappings([container], now, now + timedelta(seconds=1))
    metadata = InstanceMetadata(version=1, configured_mappings=mappings)
    assert mappings == []
    end = now + timedelta(seconds=1)
    assert resolve_endpoint("172.18.0.2", now, end, metadata)["instance_status"] == "unresolved"
    assert resolve_endpoint("192.0.2.10", now, end, metadata, port=8443,
                            transport="tcp")["instance_status"] == "unresolved"
    legacy = InstanceMetadata.model_validate({"version": 1, "configured_mappings": [{
        "mapping_id": "old-docker", "address": "192.0.2.10",
        "instance_id": "11111111-1111-4111-8111-111111111111", "instance_name": "old",
        "source": "docker-inspect", "observed_at": now.isoformat(),
        "valid_from": now.isoformat(), "valid_to": end.isoformat(), "port": 8443, "transport": "tcp",
        "container_id": "container-real-id", "container_started_at": (now - timedelta(hours=1)).isoformat(),
    }]})
    assert resolve_endpoint("192.0.2.10", now, end, legacy, port=8443,
                            transport="tcp")["instance_status"] == "unresolved"


def test_docker_observations_do_not_create_unscoped_flow_evidence():
    now = utc_now()
    start, end = now - timedelta(seconds=2), now - timedelta(seconds=1)
    container = {
        "Id": "real-container-id", "Name": "/observed",
        "State": {"Status": "running", "StartedAt": (now - timedelta(hours=1)).isoformat(),
                  "FinishedAt": "0001-01-01T00:00:00Z"},
        "NetworkSettings": {"Networks": {"net": {"IPAddress": "192.0.2.1"}},
                            "Ports": {"443/tcp": [{"HostIp": "192.0.2.10", "HostPort": "8443"}]}},
    }
    stopped = {**container, "Id": "stopped-id", "State": {
        **container["State"], "Status": "exited", "FinishedAt": start.isoformat(),
    }}
    observations = docker_observations([container, stopped], start, end)
    assert [item.state for item in observations] == ["running", "exited"]
    mappings = docker_mappings([container, stopped], start, end)
    assert mappings == []
    metadata = InstanceMetadata(version=1, configured_mappings=mappings)
    flow = {
        "flow_id": "flow-1", "source_kind": "live", "is_simulated": False,
        "src_ip": "192.0.2.1", "src_port": 1234,
        "dst_ip": "192.0.2.10", "dst_port": 8443, "protocol": "TCP",
        "started_at": start.isoformat(),
        "ended_at": end.isoformat(),
    }
    evidence = match_flows(metadata, {"flow_records": [flow]})
    assert evidence == []
    assert match_flows(metadata, {"flow_records": [{**flow, "ended_at": start.isoformat()}]}) == []
    with pytest.raises(ValueError, match="unique"):
        match_flows(metadata, {"flow_records": [flow, flow]})


def test_docker_legacy_time_range_does_not_claim_observation():
    now = utc_now()
    metadata = InstanceMetadata.model_validate({"version": 1, "configured_mappings": [{
        "mapping_id": "old", "address": "192.0.2.1",
        "instance_id": "11111111-1111-4111-8111-111111111111", "instance_name": "old",
        "source": "docker-inspect", "observed_at": now.isoformat(),
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_to": (now + timedelta(hours=1)).isoformat(),
    }]})
    assert resolve_endpoint("192.0.2.1", now, now, metadata)["instance_status"] == "unresolved"


def inventory_fixture(alias="a"):
    identifiers, lines = [], []
    for number in range(1, 51):
        identifier = f"{number:064x}"
        name = f"eta-{alias}-{number:02d}"
        network = {"test-net": {"NetworkID": "network-id", "EndpointID": f"endpoint-{number}",
                                "IPAddress": f"192.0.2.{number}", "GlobalIPv6Address": "",
                                "DriverOpts": {"secret": "DO-NOT-STORE"}}}
        ports = {"443/tcp": [{"HostIp": "192.0.2.100", "HostPort": "8443"}]} if number == 1 else {}
        values = [f"/{name}", name, "true", "running", "2026-01-01T00:00:00Z", network, ports]
        identifiers.append(identifier)
        lines.append("\t".join([identifier, *(json.dumps(value) for value in values)]))
    return identifiers, lines


def test_docker_inventory_cli_uses_read_only_commands(tmp_path, monkeypatch):
    import os
    import sys
    from scripts import docker_inventory

    identifiers, lines = inventory_fixture()
    output = tmp_path / "docker.json"
    command = Mock(side_effect=["\n".join(identifiers), "\n".join(lines), "\n".join(identifiers)])
    monkeypatch.setattr(docker_inventory, "verify_local_docker", lambda name: ["docker", "--host", "local"])
    monkeypatch.setattr(docker_inventory.subprocess, "check_output", command)
    monkeypatch.setattr(sys, "argv", ["docker_inventory.py", "--output", str(output),
                                     "--instance-alias", "a", "--expected-hostname", "host-a"])
    docker_inventory.main()
    assert command.call_args_list[0].args[0] == ["docker", "--host", "local", "ps", "-a", "--no-trunc",
                                                   "--filter", "label=eta.inventory=true", "--format", "{{.ID}}"]
    assert command.call_args_list[1].args[0][:5] == ["docker", "--host", "local", "inspect", "-f"]
    metadata = InstanceMetadata.model_validate_json(output.read_text())
    assert len(metadata.docker_observations) == 50
    first = metadata.docker_observations[0]
    assert (first.container_id, first.name, first.hostname, first.instance_alias) == (
        identifiers[0], "eta-a-01", "eta-a-01", "a")
    assert first.host_hostname == "host-a"
    assert first.networks[0].network_id == "network-id"
    assert first.published[0].container_port == 443
    assert not metadata.configured_mappings
    assert "DO-NOT-STORE" not in output.read_text()
    assert os.stat(output).st_mode & 0o777 == 0o600
    before = output.read_bytes()
    with pytest.raises(FileExistsError):
        docker_inventory.main()
    assert output.read_bytes() == before


@pytest.mark.parametrize("failure", ["remote_env", "remote_context", "wrong_daemon", "wrong_host"])
def test_docker_context_must_target_expected_local_host(monkeypatch, failure):
    from scripts import docker_inventory

    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setattr(docker_inventory.sys, "platform", "linux")
    monkeypatch.setattr(docker_inventory.socket, "gethostname", lambda: "host-a")
    monkeypatch.setattr(docker_inventory, "local_socket_available", lambda: True)
    if failure == "remote_env":
        monkeypatch.setenv("DOCKER_HOST", "ssh://remote")
    endpoint = '"ssh://remote"' if failure == "remote_context" else '"unix:///var/run/docker.sock"'
    daemon = "host-b" if failure == "wrong_daemon" else "host-a"
    command = Mock(side_effect=["default", endpoint, daemon])
    monkeypatch.setattr(docker_inventory.subprocess, "check_output", command)
    with pytest.raises(ValueError):
        docker_inventory.verify_local_docker("host-b" if failure == "wrong_host" else "host-a")


def test_docker_context_accepts_verified_local_socket(monkeypatch):
    from scripts import docker_inventory

    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setattr(docker_inventory.sys, "platform", "linux")
    monkeypatch.setattr(docker_inventory.socket, "gethostname", lambda: "host-a")
    monkeypatch.setattr(docker_inventory, "local_socket_available", lambda: True)
    monkeypatch.setattr(docker_inventory.subprocess, "check_output",
                        Mock(side_effect=["default", '"unix:///var/run/docker.sock"', "host-a"]))
    assert docker_inventory.verify_local_docker("host-a") == ["docker", "--host", "unix:///var/run/docker.sock"]


@pytest.mark.parametrize("failure", ["count", "wrong_id", "hostname", "label", "stopped", "changed"])
def test_docker_inventory_cli_refuses_incomplete_or_mismatched_evidence(tmp_path, monkeypatch, failure):
    import sys
    from scripts import docker_inventory

    identifiers, lines = inventory_fixture()
    if failure == "count":
        identifiers.pop()
    elif failure == "wrong_id":
        lines[0] = lines[0].replace(identifiers[0], "f" * 64, 1)
    elif failure == "hostname":
        lines[0] = lines[0].replace('"eta-a-01"', '"wrong-host"', 1)
    elif failure == "label":
        lines[0] = lines[0].replace('"true"', '"false"', 1)
    else:
        lines[0] = lines[0].replace('"running"', '"exited"', 1)
    output = tmp_path / "output.json"
    monkeypatch.setattr(docker_inventory, "verify_local_docker", lambda name: ["docker", "--host", "local"])
    after = identifiers[:-1] if failure == "changed" else identifiers
    monkeypatch.setattr(docker_inventory.subprocess, "check_output",
                        Mock(side_effect=["\n".join(identifiers), "\n".join(lines), "\n".join(after)]))
    monkeypatch.setattr(sys, "argv", ["docker_inventory.py", "--output", str(output),
                                     "--instance-alias", "a", "--expected-hostname", "host-a"])
    with pytest.raises(ValueError):
        docker_inventory.main()
    assert not output.exists()


def test_docker_inventory_merges_and_matches_offline_without_scope(tmp_path, monkeypatch):
    import sys
    from scripts import docker_inventory

    now = utc_now()
    start, end = now - timedelta(seconds=2), now - timedelta(seconds=1)
    inventories = []
    for alias in ("a", "b"):
        container = {
            "Id": f"container-{alias}", "Name": f"/eta-{alias}-01", "Hostname": f"eta-{alias}-01",
            "State": {"Status": "running", "StartedAt": (now - timedelta(hours=1)).isoformat()},
            "NetworkSettings": {"Networks": {"net": {"IPAddress": "192.0.2.1",
                                                           "NetworkID": f"network-{alias}",
                                                           "EndpointID": f"endpoint-{alias}"}}, "Ports": {}},
        }
        inventory = tmp_path / f"{alias}.json"
        inventory.write_text(InstanceMetadata(version=1, docker_observations=docker_observations(
            [container], start, end, alias)).model_dump_json())
        inventories.append(inventory)
    flows = tmp_path / "flows.json"
    flows.write_text(json.dumps({"flow_records": [{
        "flow_id": "flow-1", "source_kind": "live", "is_simulated": False,
        "src_ip": "192.0.2.1", "src_port": 80,
        "dst_ip": "198.51.100.1", "dst_port": 443, "protocol": "TCP",
        "started_at": start.isoformat(),
        "ended_at": end.isoformat(),
    }]}))
    command = Mock(side_effect=AssertionError("Docker must not run during offline matching"))
    monkeypatch.setattr(docker_inventory.subprocess, "check_output", command)
    output = tmp_path / "output.json"
    monkeypatch.setattr(sys, "argv", [
        "docker_inventory.py", "--inventory-input", str(inventories[0]), "--inventory-input", str(inventories[1]),
        "--flows", str(flows), "--output", str(output),
    ])
    docker_inventory.main()
    merged = InstanceMetadata.model_validate_json(output.read_text())
    assert len(merged.docker_observations) == 2
    assert merged.docker_flow_evidence == []
    command.assert_not_called()


@pytest.mark.parametrize("scenario", ["duplicate_ip", "published", "shared_nat", "stale", "restart"])
def test_unscoped_or_stale_docker_observations_never_label_flow(setup_dashboard, scenario, monkeypatch, tmp_path):
    client, store, now = setup_dashboard
    add_flow(store, now)
    with store.connect() as db:
        before = db.execute("SELECT record_json FROM metadata").fetchone()[0]
    start, end = now - timedelta(seconds=10), now - timedelta(seconds=1)
    if scenario == "stale":
        start, end = start - timedelta(minutes=5), end - timedelta(minutes=5)
    observations = []
    for alias in ("a", "b") if scenario == "duplicate_ip" else ("a",):
        state_start = now - timedelta(hours=1)
        if scenario == "restart":
            state_start = now
        ports = {"443/tcp": [{"HostIp": "192.0.2.1", "HostPort": "23456"}]} if scenario == "published" else {}
        container = {
            "Id": f"container-{alias}", "Name": f"/eta-{alias}-01", "Hostname": f"eta-{alias}-01",
            "State": {"Status": "running", "StartedAt": state_start.isoformat()},
            "NetworkSettings": {"Networks": {"net": {"IPAddress": "192.0.2.1" if scenario != "shared_nat"
                                                       else "172.20.0.2",
                                                       "NetworkID": f"net-{alias}", "EndpointID": f"ep-{alias}"}},
                                "Ports": ports},
        }
        observations.extend(docker_observations([container], start, end, alias, f"host-{alias}"))
    path = tmp_path / "docker.json"
    path.write_text(InstanceMetadata(version=1, docker_observations=observations).model_dump_json())
    monkeypatch.setenv("ETA_INSTANCE_METADATA_FILE", str(path))
    data = client.get("/api/local/flows?limit=200&scope=historical").json()
    assert "source_identity" not in data["flow_records"][0]
    assert "destination_identity" not in data["flow_records"][0]
    for alias in ("a", "b"):
        assert f"container-{alias}" not in json.dumps(data)
        assert f"eta-{alias}-01" not in json.dumps(data)
        assert f"host-{alias}" not in json.dumps(data)
    assert data["hosts"][0]["label"] == "192.0.2.1"
    assert data["flow_records"][0]["ja3_hash"] is None
    assert data["hosts"][0]["detection_status"] == "NOT EVALUATED"
    with store.connect() as db:
        assert db.execute("SELECT record_json FROM metadata").fetchone()[0] == before


@pytest.mark.parametrize("protocol", ["6", "TCP", "17", "TLS 1.3"])
def test_published_port_without_verified_scope_remains_unresolved(setup_dashboard, protocol):
    client, store, now = setup_dashboard
    metadata = docker_mappings([{"Id": "id", "Name": "/published-identity-secret", "NetworkSettings": {
        "Networks": {}, "Ports": {"443/tcp": [{"HostIp": "192.0.2.2", "HostPort": "443"}]},
    }, "State": {"Status": "running", "StartedAt": (now - timedelta(hours=1)).isoformat(),
                 "FinishedAt": "0001-01-01T00:00:00Z"}}],
        now - timedelta(seconds=10), now - timedelta(seconds=1))
    import os
    from pathlib import Path
    Path(os.environ["ETA_INSTANCE_METADATA_FILE"]).write_text(
        InstanceMetadata(version=1, configured_mappings=metadata).model_dump_json()
    )
    store.ingest(MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta",
                               records=[MetadataRecord(
                                   record_id=protocol, src_ip="192.0.2.1", dst_ip="192.0.2.2",
                                   src_port=1234, dst_port=443, protocol=protocol, tls_version="TLS 1.3",
                                   started_at=now - timedelta(seconds=10), ended_at=now - timedelta(seconds=1),
                                   tx_bytes=1, rx_bytes=1,
                               )]))
    flow = client.get("/api/local/flows?scope=historical").json()["flow_records"][0]
    assert "destination_identity" not in flow and "source_identity" not in flow
    assert "published-identity-secret" not in json.dumps(flow)


@pytest.fixture
def live_request(setup_dashboard, monkeypatch):
    client, store, now = setup_dashboard
    monkeypatch.setenv("ETA_READ_ONLY", "false")
    for key, value in {
        "ETA_PRECRYPT_LIVE_TOKEN": "dedicated-secret", "FM_HOST": "fm.example.test",
        "FM_USERNAME": "fixture", "FM_PASSWORD": "fm-secret", "FM_CA_CERT_PATH": "/fixture/ca",
        "CAPTURE_INTERFACE": "owner-interface",
        "FM_TARGET_INVENTORY_PATH": "/owner-verified-inventory",
    }.items():
        monkeypatch.setenv(key, value)
    report_id = str(uuid4())
    report = {
        "id": report_id, "ip_address": "192.0.2.1", "source_kind": "live", "origin": "dashboard",
        "owner": hashlib.sha256(b"dashboard-secret").hexdigest(), "result": {"stage": 1},
        "window_start": (now - timedelta(minutes=15)).isoformat(), "window_end": now.isoformat(),
    }
    monkeypatch.setattr(store, "report", lambda *args, **kwargs: report)
    service = Mock()
    service.confirm_target.return_value = True
    service.capture_live_plaintext.return_value = {
        "simulation": False, "attribution_verified": False, "source": "experimental_vxlan_capture",
        "pid": 123, "process_name": "unknown_parsed", "plaintext": "PRIVATE TEST CAPTURE",
    }
    monkeypatch.setattr("ui.main.GigamonLivePrecryption", lambda: service)
    captures = Mock()
    captures.save.return_value = str(uuid4())
    monkeypatch.setattr("ui.main.get_capture_store", lambda: captures)
    body = {
        "ip_address": report["ip_address"], "auth_token": "dedicated-secret", "report_id": report_id,
        "as_of": now.isoformat(), "time_window_minutes": 15,
        "confirmation": {"confirmed": True, "ip_address": report["ip_address"], "report_id": report_id},
    }
    return client, body, service, report, captures


def post_live(client, body):
    return client.post("/api/precrypt", json=body, headers={"Authorization": "Bearer dashboard-secret"})


@pytest.mark.parametrize("missing", ["ETA_PRECRYPT_LIVE_TOKEN", "FM_HOST", "FM_USERNAME",
                                   "FM_PASSWORD", "FM_CA_CERT_PATH", "CAPTURE_INTERFACE",
                                   "FM_TARGET_INVENTORY_PATH"])
def test_live_missing_settings_never_deploy(live_request, monkeypatch, missing):
    client, body, service, _, _ = live_request
    monkeypatch.delenv(missing)
    assert post_live(client, body).status_code == 503
    service.deploy_ebpf_profile.assert_not_called()


@pytest.mark.parametrize("change", ["missing", "false", "ip", "report", "window", "source", "origin", "target"])
def test_live_confirmation_and_binding(live_request, change):
    client, body, service, report, _ = live_request
    if change == "missing":
        body.pop("confirmation")
    elif change == "false":
        body["confirmation"]["confirmed"] = False
    elif change == "ip":
        body["confirmation"]["ip_address"] = "192.0.2.9"
    elif change == "report":
        body["confirmation"]["report_id"] = str(uuid4())
    elif change == "window":
        body["time_window_minutes"] = 5
    elif change == "source":
        report["source_kind"] = "demo"
    elif change == "origin":
        report["origin"] = "processor"
    else:
        report["ip_address"] = "192.0.2.9"
    assert post_live(client, body).status_code == 409
    service.deploy_ebpf_profile.assert_not_called()


def test_live_token_ro_refusal_and_sanitized_audit(live_request, monkeypatch, caplog):
    client, body, service, _, _ = live_request
    caplog.set_level("INFO", logger="eta-hunter")
    body["auth_token"] = "dashboard-secret"
    assert post_live(client, body).status_code == 403
    monkeypatch.setenv("ETA_READ_ONLY", "true")
    body["auth_token"] = "dedicated-secret"
    assert post_live(client, body).status_code == 403
    service.deploy_ebpf_profile.assert_not_called()
    assert "precryption_audit" in caplog.text
    for secret in ("dashboard-secret", "dedicated-secret", "fm-secret", "PRIVATE TEST CAPTURE"):
        assert secret not in caplog.text


def test_confirmation_before_deploy_and_private_capture(live_request, caplog):
    client, body, service, _, captures = live_request
    caplog.set_level("INFO", logger="eta-hunter")
    response = post_live(client, body)
    assert response.status_code == 200
    assert response.json()["simulation"] is False
    assert response.json()["stages"] == [
        "fm_authenticated", "target_confirmed", "deployment_request_accepted", "capture_received",
    ]
    calls = [call[0] for call in service.method_calls]
    assert calls.index("confirm_target") < calls.index("deploy_ebpf_profile")
    assert captures.save.call_args.args[1]["source_kind"] == "live"
    assert "PRIVATE TEST CAPTURE" not in caplog.text


def test_unconfirmed_target_and_validation_never_deploy(live_request):
    client, body, service, _, _ = live_request
    service.confirm_target.return_value = False
    response = post_live(client, body)
    assert response.status_code == 502
    service.deploy_ebpf_profile.assert_not_called()
    body["auth_token"] = {"secret": "must-not-echo"}
    response = post_live(client, body)
    assert response.status_code == 422
    assert "must-not-echo" not in response.text


def test_simulated_capture_never_stored_as_live(live_request):
    client, body, service, _, captures = live_request
    service.capture_live_plaintext.return_value["simulation"] = True
    response = post_live(client, body)
    assert response.status_code == 200
    assert response.json()["stages"] == ["simulation_complete"]
    assert captures.save.call_args.args[1]["source_kind"] == "demo"


def test_read_time_inventory_does_not_rewrite_raw_records(setup_dashboard, monkeypatch, tmp_path):
    client, store, now = setup_dashboard
    add_flow(store, now)
    with store.connect() as db:
        before = db.execute("SELECT record_json FROM metadata").fetchone()[0]
    mappings = docker_mappings([{
        "Id": "observed", "Name": "/real-observed-name",
        "NetworkSettings": {"Networks": {"net": {"IPAddress": "192.0.2.1"}}, "Ports": {}},
        "State": {"Status": "running", "StartedAt": (now - timedelta(hours=1)).isoformat(),
                  "FinishedAt": "0001-01-01T00:00:00Z"},
    }], now - timedelta(seconds=10), now - timedelta(seconds=1))
    path = tmp_path / "fresh-inventory.json"
    path.write_text(InstanceMetadata(version=1, configured_mappings=mappings).model_dump_json())
    monkeypatch.setenv("ETA_INSTANCE_METADATA_FILE", str(path))
    data = client.get("/api/local/flows?limit=200&scope=historical").json()
    assert "source_identity" not in data["flow_records"][0]
    assert "destination_identity" not in data["flow_records"][0]
    assert data["hosts"][0]["label"] == "192.0.2.1"
    assert "real-observed-name" not in json.dumps(data)
    with store.connect() as db:
        assert db.execute("SELECT record_json FROM metadata").fetchone()[0] == before
