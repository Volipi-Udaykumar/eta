from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import pytest

from eta_engine import MetadataRecord, StoredFlow, analyze, corroborated_severity


START = datetime(2025, 1, 1, 12, 10, tzinfo=timezone.utc)
HOST = "172.20.0.3"


def flow(name, source, when, size, *, kind="live", **updates):
    values = {
        "record_id": name, "src_ip": source, "dst_ip": "10.0.0.2", "dst_port": 443,
        "protocol": "HTTPS", "tls_version": "TLS 1.3", "started_at": when,
        "ended_at": when + timedelta(seconds=1), "tx_bytes": size, "rx_bytes": 0,
        "ja3_hash": "a" * 32, "ja3s_hash": "b" * 32,
    }
    values.update(updates)
    return StoredFlow(evidence_id=name, exporter_id="collector", source_kind=kind,
                      record=MetadataRecord(**values), serialized_bytes=1)


def history(*, kind="live"):
    return [
        flow("h1", "172.20.0.4", START - timedelta(minutes=6), 100, kind=kind),
        flow("h2", "172.20.0.5", START - timedelta(minutes=1), 110, kind=kind),
        flow("h3", "172.20.0.5", START - timedelta(minutes=1, seconds=-2), 120, kind=kind),
    ]


def run_analysis(records, *, kind="live", current_flows=None):
    # A query-shaped in-memory fake avoids databases and external services entirely.
    store = Mock()
    store.flows.side_effect = lambda ip, source, start, end, **kwargs: [
        item for item in records
        if item.source_kind == source and item.record.src_ip == ip and start <= item.record.ended_at < end
    ]
    store.peer_flows.side_effect = lambda ip, source, start, end, **kwargs: [
        item for item in records
        if item.source_kind == source and item.record.src_ip != ip
        and start <= item.record.ended_at < end
    ]
    with patch.dict("os.environ", {"ETA_BASELINE_MODE": "lab", "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/24",
                                   "ETA_LIVE_DESTINATION_IP": "10.0.0.2", "ETA_LIVE_DEMO_RESOLVERS": "0",
                                   "ETA_LIVE_BIDIRECTIONAL": "0", "ETA_LIVE_NAT_HOST_FLOW": "0",
                                   "ETA_LIVE_DOCKER_HOST_IP": "10.0.1.87"}):
        result = analyze(store, HOST, kind, START, START + timedelta(minutes=1), current_flows=current_flows)
    return result, store


def test_normal_and_anomalous_without_enrichment():
    normal = flow("normal", HOST, START, 110)
    anomaly = flow("anomaly", HOST, START, 1000, ja3_hash="c" * 32)
    for current, expected in ((normal, "NONE"), (anomaly, "MEDIUM")):
        result, _ = run_analysis(history() + [current])
        fact = result.combined_facts[0]
        assert fact["evidence_confidence_score"] > 0.8
        assert fact["severity"] == expected
        assert fact["flags"]["new_destination_asn"] is None
        assert "dst_asn" not in fact and "dst_country" not in fact
        assert not any("GeoIP" in reason or "ASN" in reason for reason in fact["abstention_reasons"])
        assert not any("cap confidence" in limitation for limitation in result.limitations)
    assert result.status == "suspicious"
    assert len(result.signals) == 1


def test_legacy_record_serialization_omits_retired_fields():
    record = flow("legacy", HOST, START, 100, dst_asn=64500, dst_country="US").record
    serialized = record.model_dump(mode="json")
    assert "dst_asn" not in serialized
    assert "dst_country" not in serialized
    assert not any(key.startswith(("src_instance_", "dst_instance_")) for key in serialized)
    assert serialized["src_ip"] == HOST and serialized["record_id"] == "legacy"


def test_independent_fingerprint_and_behavior_required():
    for size, fingerprint in ((1000, "a" * 32), (110, "c" * 32)):
        result, _ = run_analysis(history() + [flow("current", HOST, START, size, ja3_hash=fingerprint)])
        assert result.combined_facts[0]["severity"] == "NONE"
        assert result.signals == []


def test_high_requires_all_three_actual_indicators():
    current = [flow(f"current-{i}", HOST, START + timedelta(seconds=i), 1000,
                    ja3_hash="c" * 32) for i in range(10)]
    result, _ = run_analysis(history() + current)
    for fact in result.combined_facts:
        assert fact["flags"]["extreme_behavioral_deviation"] is True
        assert fact["flags"]["timing_irregularity"] is True
        assert fact["flags"]["ja3_anomaly"] is True
        assert fact["severity"] == "HIGH"
    flags = {"extreme_behavioral_deviation": True, "timing_irregularity": False,
             "ja3_anomaly": True, "new_destination_asn": True, "invented": True}
    assert corroborated_severity(0.9, flags) == "MEDIUM"
    assert corroborated_severity(0.8, {**flags, "timing_irregularity": True}) == "NONE"
    assert corroborated_severity(0.800001, flags) == "MEDIUM"


def test_missing_or_unusable_evidence_abstains():
    cases = [
        [flow("current", HOST, START, 1000, ja3_hash="c" * 32)],
        history() + [flow("current", HOST, START, 1000, ja3_hash=None, ja3s_hash=None)],
        [item.model_copy(update={"record": item.record.model_copy(update={"ja3_hash": None, "ja3s_hash": None})})
         for item in history()] + [flow("current", HOST, START, 1000, ja3_hash="c" * 32)],
        [flow(f"same-{i}", f"172.20.0.{i + 4}", START - timedelta(minutes=minutes), 100)
         for i, minutes in enumerate((6, 3, 1))] + [flow("current", HOST, START, 1000, ja3_hash="c" * 32)],
    ]
    for records in cases:
        result, _ = run_analysis(records)
        fact = result.combined_facts[0]
        assert fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
        assert fact["evidence_confidence_score"] < 0.4
        assert all(value is None for value in fact["flags"].values())
        assert fact["severity"] == "NONE"
        assert fact["abstention_reason_codes"]
        assert result.signals == []


@pytest.mark.parametrize("updates,expected", [
    ({"ja3_hash": None, "ja3s_hash": None}, "ABSTAIN_INSUFFICIENT_DATA"),
    ({"ja3_hash": "c" * 32}, "MEDIUM"),
])
def test_decisions_remain_compatible_with_coverage_consumer(updates, expected):
    from eta_prediction import CoverageNarrative, assess_window

    result, _ = run_analysis(history() + [flow("current", HOST, START, 1000, **updates)])
    chain = Mock()
    chain.invoke.return_value = CoverageNarrative(explanation="Review available evidence.")
    with patch("eta_prediction.retrieve_evidence_playbooks", return_value=[]), \
            patch("eta_prediction.local_chain", return_value=chain):
        assessment = assess_window(result.combined_facts)
    assert expected in assessment["reply"]


def test_missing_one_fingerprint_never_becomes_novelty():
    result, _ = run_analysis(history() + [flow("current", HOST, START, 1000, ja3_hash=None)])
    fact = result.combined_facts[0]
    assert fact["evidence_confidence_score"] == 0.816
    assert fact["flags"]["ja3_anomaly"] is False
    assert fact["severity"] == "NONE"
    assert "JA3 unavailable" in fact["abstention_reasons"]


@pytest.mark.parametrize("updates,code", [
    ({"tls_version": None, "ja3s_hash": None}, "unobserved_encryption"),
    ({"application": "Unknown tcp"}, "classification_unknown"),
])
def test_existing_safety_gates_remain(updates, code):
    current = flow("current", HOST, START, 1000, ja3_hash="c" * 32, **updates)
    result, _ = run_analysis(history() + [current])
    fact = result.combined_facts[0]
    assert fact["evidence_confidence_score"] < 0.4
    assert fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
    assert code in fact["abstention_reason_codes"]
    assert fact["severity"] == "NONE"


def test_short_baseline_and_overlapping_sessions_still_abstain():
    short = [flow("h1", "172.20.0.4", START - timedelta(minutes=6), 100),
             flow("h2", "172.20.0.5", START - timedelta(seconds=61), 110)]
    current = flow("current", HOST, START, 1000, ja3_hash="c" * 32)
    result, _ = run_analysis(short + [current])
    fact = result.combined_facts[0]
    assert fact["behavioral_deviation_metrics"]["baseline_span_seconds"] == 299
    assert fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
    assert "insufficient_historical_span" in fact["abstention_reason_codes"]
    first = current.model_copy(update={"amx_session_key": "one", "amx_generation": "gen"})
    second = first.model_copy(update={"evidence_id": "overlap"})
    result, _ = run_analysis(history(), current_flows=[first, second])
    fact = result.combined_facts[0]
    assert fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
    assert "overlapping_session_intervals" in fact["abstention_reason_codes"]


def test_no_geoip_or_identity_lookup_and_live_source_isolation():
    demo = history(kind="demo")
    current = flow("current", HOST, START, 1000, ja3_hash="c" * 32, dst_asn=64500, dst_country="US")
    with patch("eta_geoip.lookup_endpoint", side_effect=AssertionError("unexpected GeoIP lookup")), \
            patch("eta_identity.resolve_endpoint", side_effect=AssertionError("unexpected identity lookup")), \
            patch("eta_identity.resolve_flow_identities", side_effect=AssertionError("unexpected identity lookup")), \
            patch("eta_identity.load_instance_metadata", side_effect=AssertionError("unexpected identity lookup")), \
            patch("eta_identity.load_mock_identity_fixture", side_effect=AssertionError("unexpected identity lookup")):
        result, store = run_analysis(demo + [current])
    assert result.status == "ABSTAIN_INSUFFICIENT_DATA"
    assert result.combined_facts[0]["behavioral_deviation_metrics"]["baseline_session_count"] == 0
    assert "dst_asn" not in result.combined_facts[0]
    assert "dst_country" not in result.combined_facts[0]
    assert all(call.args[1] == "live" for call in store.flows.call_args_list + store.peer_flows.call_args_list)
    demo_current = flow("demo-current", HOST, START, 1000, kind="demo", ja3_hash="c" * 32)
    result, _ = run_analysis(history() + [demo_current], kind="demo")
    assert result.status == "ABSTAIN_INSUFFICIENT_DATA"
    with pytest.raises(ValueError, match="source"):
        run_analysis(history() + [current], current_flows=[flow("demo", HOST, START, 1000, kind="demo")])