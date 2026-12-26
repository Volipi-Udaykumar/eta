from datetime import datetime, timedelta, timezone

from eta_engine import MetadataBatch, MetadataRecord, Store, StoredFlow, analyze
from eta_service import HunterService, InvestigationRequest

HOST = "192.0.2.50"
DESTINATION = "198.51.100.20"
BEFORE = datetime.now(timezone.utc) - timedelta(minutes=2)


def record(record_id, when, *, protocol="HTTPS", dst_port=443):
    return MetadataRecord(
        record_id=record_id,
        src_ip=HOST,
        dst_ip=DESTINATION,
        dst_port=dst_port,
        protocol=protocol,
        tls_version="TLS 1.3",
        started_at=when,
        ended_at=when + timedelta(seconds=1),
        tx_bytes=100,
        rx_bytes=200,
        ja3_hash="a" * 32,
        ja3s_hash="b" * 32,
    )


def trusted_batch(records, session="verified-session", exporter="amx-assumed:verified"):
    return MetadataBatch(
        exporter_id=exporter,
        source_kind="live",
        amx_session_key=session,
        amx_generation="generation-1",
        counter_mode="delta",
        records=records,
    )


def current_flow():
    current = record("current", BEFORE)
    return StoredFlow(
        evidence_id="current-flow",
        exporter_id="amx-assumed:current-run",
        source_kind="live",
        amx_session_key="current-session",
        amx_generation="generation-1",
        trusted_amx=True,
        record=current,
        serialized_bytes=len(current.model_dump_json().encode()),
    )


def ingest_trusted_history(store, count, start):
    batches = []
    for batch_start in range(0, count, 1000):
        records = [
            record(f"history-{index}", start + timedelta(seconds=index * 10))
            for index in range(batch_start, min(batch_start + 1000, count))
        ]
        batches.append(trusted_batch(
            records, f"session-{batch_start}", f"amx-assumed:history-{batch_start}",
        ))
    store.ingest_many(batches, trusted_amx=True)


def test_api_live_claim_and_legacy_rows_do_not_become_trusted(tmp_path):
    store = Store(str(tmp_path / "metadata.sqlite"))
    legacy = record("legacy", BEFORE - timedelta(days=2))
    store.ingest(MetadataBatch(
        exporter_id="amx-assumed:claimed",
        source_kind="live",
        amx_session_key="caller-controlled",
        amx_generation="generation-1",
        counter_mode="delta",
        records=[legacy],
    ))

    assert store.flows(
        HOST, "live", BEFORE - timedelta(days=30), BEFORE, trusted_only=True,
    ) == []
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM trusted_amx_records").fetchone()[0] == 0


def test_live_baseline_is_scoped_and_counts_exact_10000_before_scoring(tmp_path):
    store = Store(str(tmp_path / "metadata.sqlite"))
    history_start = BEFORE - timedelta(days=2)
    ingest_trusted_history(store, 10_000, history_start)
    # Trusted records outside the selected protocol/port are excluded from the complete count.
    store.ingest_many([
        trusted_batch([record("other-port", history_start, dst_port=8443)], "other-port", "amx-assumed:other-port"),
        trusted_batch([record("other-protocol", history_start, protocol="TLS")],
                      "other-protocol", "amx-assumed:other-protocol"),
        trusted_batch([record("current-run-old", history_start)],
                      "current-run", "amx-assumed:current-run"),
    ], trusted_amx=True)
    other_host = record("other-host", history_start).model_copy(update={"src_ip": "192.0.2.51"})
    store.ingest_many([trusted_batch([other_host], "other-host", "amx-assumed:other-host")], trusted_amx=True)
    # Legacy records with caller-declared live provenance are never eligible.
    store.ingest(MetadataBatch(
        exporter_id="amx-assumed:legacy",
        source_kind="live",
        amx_session_key="legacy",
        amx_generation="generation-1",
        counter_mode="delta",
        records=[record("legacy-live", history_start)],
    ))

    result = analyze(
        store, HOST, "live", BEFORE, BEFORE + timedelta(minutes=1),
        current_flows=[current_flow()], baseline_before=BEFORE,
    )
    fact = result.combined_facts[0]
    metrics = fact["behavioral_deviation_metrics"]
    assert metrics["baseline_raw_record_count"] == 10_000
    assert metrics["baseline_protocol"] == "HTTPS"
    assert metrics["baseline_destination_port"] == 443
    assert metrics["baseline_lookback_seconds"] == 30 * 24 * 60 * 60
    assert metrics["baseline_status"] == "READY"
    assert fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
    assert fact["severity"] == "NONE"


def test_live_baseline_10001_in_scope_records_is_not_evaluated(tmp_path):
    store = Store(str(tmp_path / "metadata.sqlite"))
    history_start = BEFORE - timedelta(days=2)
    ingest_trusted_history(store, 10_001, history_start)

    result = analyze(
        store, HOST, "live", BEFORE, BEFORE + timedelta(minutes=1),
        current_flows=[current_flow()], baseline_before=BEFORE,
    )
    fact = result.combined_facts[0]
    metrics = fact["behavioral_deviation_metrics"]
    assert result.status == "NOT_EVALUATED"
    assert result.baseline.status == "not_evaluated"
    assert metrics["baseline_status"] == "NOT_EVALUATED"
    assert metrics["baseline_reason_code"] == "scoped_history_limit_exceeded"
    assert metrics["baseline_raw_record_count"] == 10_001
    assert fact["detection_status"] == "NOT_EVALUATED"
    assert fact["severity"] == "NONE"
    assert all(value is None for value in fact["flags"].values())


def test_investigation_returns_not_evaluated_without_llm_call(tmp_path, monkeypatch):
    store = Store(str(tmp_path / "metadata.sqlite"))
    point = record("untrusted-current", BEFORE)
    store.ingest(MetadataBatch(
        exporter_id="amx-assumed:caller-claim",
        source_kind="live",
        amx_session_key="caller-session",
        amx_generation="generation-1",
        counter_mode="delta",
        records=[point],
    ))
    service = HunterService(store.path)
    monkeypatch.setattr("eta_service.assess_behavior", lambda _: (_ for _ in ()).throw(
        AssertionError("LLM behavior assessment must not run for NOT_EVALUATED"),
    ))
    report = service.investigate(InvestigationRequest(
        ip_address=HOST,
        source_kind="live",
        as_of=BEFORE + timedelta(minutes=1),
        window_minutes=1,
        use_llm=True,
    ))
    assert report.analysis.status == "NOT_EVALUATED"
    assert report.is_threat is None
    assert report.behavior_analysis is None
    assert report.behavior_status == "skipped_no_data"
