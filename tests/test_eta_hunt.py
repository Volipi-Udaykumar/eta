"""Offline observation tests: real SQLite rows, no collector, service or model.

All timestamps are fixed historical UTC values. Demo means synthetic metadata,
not a live verdict; the live fixtures below only exercise fail-closed provenance
and the engine's actual session normalization.
"""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
import socket
from unittest.mock import Mock

import pytest

from eta_engine import (
    COVERAGE_INDICATORS, PLAYBOOKS, AnalysisLimitError, MetadataBatch,
    MetadataRecord, Store, _session_flows, analyze, corroborated_severity,
)
from eta_hunt import BENIGN, DETECTORS, HuntConfig, evaluate, observe, periodic


START = datetime(2025, 1, 10, 12, tzinfo=timezone.utc)
END = START + timedelta(hours=2)
HOST = "192.0.2.10"
DESTINATION = "198.51.100.20"


@pytest.fixture(autouse=True)
def offline_environment(monkeypatch):
    # Do not inherit a running demo's thresholds, scope, or tracing settings.
    for name in tuple(os.environ):
        if name.startswith(("ETA_", "LANGCHAIN_", "LANGSMITH_")):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "false")

    def no_network(*args, **kwargs):
        pytest.fail("Hunt tests must not connect to a network or local service")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", no_network)


@pytest.fixture
def config():
    return HuntConfig(
        min_history=3, min_gaps=2, rolling_min_samples=2,
        destination_ips=3, destination_ports=3,
        dns_unique_labels=3, dga_domains=3,
    )


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "hunt.sqlite3"))


def record(name, when, *, seconds=10, **changes):
    values = {
        "record_id": name, "src_ip": HOST, "dst_ip": DESTINATION,
        "dst_port": 443, "protocol": "HTTPS", "application": "HTTPS",
        "started_at": when, "ended_at": when + timedelta(seconds=seconds),
        "tx_bytes": 200, "rx_bytes": 20, "tls_version": "TLS 1.3",
        "ja3_hash": "a" * 32, "ja3s_hash": "b" * 32,
        "tls_certificate_issuer": "Fixture CA",
    }
    values.update(changes)
    return MetadataRecord.model_validate(values)


def dns_record(name, when, query="www.example.test", code="0", **changes):
    return record(
        name, when, protocol="UDP", application="DNS", dst_port=53,
        tls_version=None, ja3_hash=None, ja3s_hash=None,
        tls_certificate_issuer=None, dns_query_name=query,
        dns_reply_code=code, **changes,
    )


def ingest(store, records, *, exporter="history", kind="demo", session=None,
           generation="generation-1", trusted=False):
    batch = MetadataBatch(
        exporter_id=exporter, source_kind=kind, counter_mode="delta",
        amx_session_key=session,
        amx_generation=generation if session is not None else None,
        records=records,
    )
    return store.ingest_many([batch], trusted_amx=trusted)


def history_records(**changes):
    return [record(f"history-{i}", START - timedelta(hours=4 - i),
                   tx_bytes=size, **changes)
            for i, size in enumerate((100, 200, 300))]


def read_rows(store, *, host=HOST, kind="demo"):
    left = START - timedelta(hours=168)
    return (
        store.flows(host, kind, START, END, include_context=True),
        store.flows(host, kind, left, START, include_context=True),
    )


def run_rows(store, config, **kwargs):
    current, history = read_rows(store, **kwargs)
    return evaluate(current, history, START, END, config)


def findings(results, name):
    selected = [item for item in results if item["detector"] == name]
    assert selected, f"Missing detector {name}"
    return selected


def one(results, name):
    selected = findings(results, name)
    assert len(selected) == 1
    return selected[0]


def seed_detector(store, detector, suspicious):
    history = history_records()
    current = [record("current", START + timedelta(seconds=60))]
    if detector in {"c2_beaconing", "multi_stage"}:
        history = [record(f"history-{i}", START - timedelta(minutes=20)
                          + timedelta(seconds=60 * i), tx_bytes=size)
                   for i, size in enumerate((100, 200, 300))]
        offsets = (0, 60, 120, 180) if suspicious else (0, 60, 180, 300)
        current = [record(f"current-{i}", START + timedelta(seconds=offset),
                          tx_bytes=2_000_000 if detector == "multi_stage" and i == 3 else 200)
                   for i, offset in enumerate(offsets)]
    elif detector == "data_exfiltration":
        current = [record("upload", START, tx_bytes=2_000_000 if suspicious else 200)]
    elif detector == "low_slow_exfiltration":
        # Complete occupied 5/60-minute buckets, with nonzero MAD; never invent
        # empty windows or prorate counters from sessions crossing a boundary.
        current = [record("rolling", END - timedelta(minutes=2),
                          tx_bytes=2_000_000 if suspicious else 200)]
    elif detector == "tls_fingerprint":
        current = [record("tls", START, ja3_hash=("c" if suspicious else "a") * 32,
                          tls_certificate_issuer="Updated CA" if suspicious else "Fixture CA")]
    elif detector == "network_discovery":
        current = [record(f"peer-{i}", START + timedelta(seconds=i * 20),
                          dst_ip=f"198.51.100.{20 + i}", dst_port=443 + i)
                   for i in range(3 if suspicious else 1)]
    elif detector == "encrypted_tunnel":
        current = [record("tunnel", START, seconds=1900 if suspicious else 10,
                          tx_bytes=2_000_000, rx_bytes=1)]
    elif detector == "unusual_application_port":
        current = [record("port", START, dst_port=8443 if suspicious else 443)]
    elif detector in {"dns_tunneling", "dga"}:
        history += [dns_record(f"dns-history-{i}", START - timedelta(minutes=30 - i))
                    for i in range(3)]
        # 36 different symbols give > 3.5 bits of label entropy, within DNS limits.
        label = "abcdefghijklmnopqrstuvwxyz0123456789"
        current = [dns_record(f"dns-{i}", START + timedelta(seconds=20 * i),
                              query=f"{label}{i}.example.test" if detector == "dns_tunneling"
                              else f"{label}{i}.test", code="NXDOMAIN" if i % 2 else "3")
                   for i in range(3)] if suspicious else [dns_record("dns-normal", START)]
    ingest(store, history)
    ingest(store, current, exporter="current")


@pytest.mark.parametrize("detector", DETECTORS)
@pytest.mark.parametrize("suspicious", [True, False], ids=["suspicious", "normal"])
def test_each_detector_has_measured_suspicious_and_normal_cases(store, config, detector, suspicious):
    seed_detector(store, detector, suspicious)
    results = findings(run_rows(store, config), detector)
    statuses = {item["status"] for item in results}
    assert "NOT_EVALUATED" not in statuses
    assert ("SUSPICIOUS_INDICATOR" in statuses) is suspicious
    if not suspicious:
        assert statuses == {"NO_INDICATOR"}
    for item in results:
        assert item["mode"] == "observation"
        assert item["reason"] == "evaluated"
        assert item["model_version"] == "eta-hunt-v1"
        assert item["observed"] is not None
        assert item["supporting_evidence_ids"]["current"]
        assert item["historical_baseline"]["session_count"] >= config.min_history
        assert item["evidence_confidence"]["kind"] == "coverage_not_probability"
        assert item["evidence_confidence"]["verified_live_provenance"] is False
        assert item["possible_benign_explanations"] == BENIGN[detector]
        assert item["investigation_steps"] and item["limitations"]
        assert "severity" not in item
        assert item["historical_baseline"]["window_end"] == START.isoformat()
        assert item["historical_baseline"]["window_start"] == (
            START - timedelta(hours=config.lookback_hours)).isoformat()
    if suspicious:
        item = next(item for item in results if item["status"] == "SUSPICIOUS_INDICATOR")
        measured = item["observed"]
        if detector == "c2_beaconing":
            assert measured["gap_count"] == 3 and measured["gap_cv"] == 0
            assert measured["historical_periodicity"]["gap_count"] == 2
            assert measured["relative_gap_change"] == 0
        elif detector == "data_exfiltration":
            assert measured["tx_rate"] == 200_000
            assert measured["tx_comparison"]["median"] == 200
            assert measured["tx_comparison"]["mad"] == 100
            assert measured["tx_comparison"]["robust_z"] == pytest.approx(
                0.6744897501960817 * (2_000_000 - 200) / 100)
        elif detector == "low_slow_exfiltration":
            assert set(measured) == {"5", "60"}
            assert all(value["sample_count"] == 3 and value["value"] == 2_000_000
                       and value["robust_z"] > config.robust_z for value in measured.values())
        elif detector == "multi_stage":
            current, _ = read_rows(store)
            assert measured["transfer_evidence_ids"] == [
                flow.evidence_id for flow in current if flow.record.tx_bytes == 2_000_000]
        elif detector == "tls_fingerprint":
            assert measured["novel_pairs"] == [("c" * 32, "b" * 32)]
            assert measured["issuer_changes"] == ["Updated CA"]
        elif detector == "network_discovery":
            assert measured["distinct_ip_count"] == 3
            assert measured["distinct_port_count"] == 3
            assert measured["historical_distinct_ip_count"] == 1
            assert measured["historical_distinct_port_count"] == 1
        elif detector == "encrypted_tunnel":
            assert measured["duration_seconds"] == 1900
            assert measured["directional_share"] == pytest.approx(2_000_000 / 2_000_001)
        elif detector == "unusual_application_port":
            assert measured["novel_services"] == [("HTTPS", 8443, "HTTPS")]
        elif detector == "dns_tunneling":
            assert measured["unique_label_count"] == 3
            assert measured["max_label_length"] == 37
            assert measured["max_label_entropy"] > config.dns_entropy
        elif detector == "dga":
            assert measured["distinct_registrable_domains"] == 3
            assert measured["nxdomain_share"] == 1


@pytest.mark.parametrize("detector,benign", [
    ("c2_beaconing", "Health checks"),
    ("data_exfiltration", "Backups"),
    ("tls_fingerprint", "Software updates"),
])
def test_benign_explanations_do_not_override_mathematics(store, config, detector, benign):
    seed_detector(store, detector, True)
    before = run_rows(store, config)
    # Change only exported descriptive metadata in real stored rows. Nothing
    # here establishes authorization or permits suppression of an indicator.
    with store.connect() as db:
        db.execute("UPDATE metadata SET record_json=json_set(record_json, '$.http_user_agent', ?) "
                   "WHERE exporter_id='current'", (benign,))
    after = run_rows(store, config)
    assert after == before
    flagged = [item for item in findings(after, detector)
               if item["status"] == "SUSPICIOUS_INDICATOR"]
    assert flagged
    assert all(benign in item["possible_benign_explanations"] for item in flagged)


@pytest.mark.parametrize("detector,changes,reason", [
    ("tls_fingerprint", {"ja3_hash": None, "ja3s_hash": None,
                         "tls_certificate_issuer": None}, "missing_comparable_tls_metadata"),
    ("unusual_application_port", {"application": None}, "missing_application_metadata"),
    ("data_exfiltration", {"duration_unavailable": True}, "duration_unavailable"),
    ("encrypted_tunnel", {"duration_unavailable": True}, "duration_unavailable"),
])
def test_missing_features_are_unavailable_not_negative(store, config, detector, changes, reason):
    ingest(store, history_records(**changes))
    ingest(store, [record("missing", START, **changes)], exporter="current")
    item = one(run_rows(store, config), detector)
    assert item["status"] == "NOT_EVALUATED"
    assert item["reason"] == reason
    assert reason in item["limitations"]
    if changes.get("duration_unavailable"):
        current, _ = read_rows(store)
        assert current[0].record.duration is None
        assert current[0].record.tx_rate is None


def test_insufficient_service_and_host_baselines(store, config):
    ingest(store, history_records()[:2])
    ingest(store, [record("current", START)], exporter="current")
    results = run_rows(store, config)
    for name in ("c2_beaconing", "low_slow_exfiltration", "multi_stage",
                 "tls_fingerprint", "encrypted_tunnel"):
        assert one(results, name)["reason"] == "insufficient_service_history"
    for name in ("network_discovery", "unusual_application_port"):
        assert one(results, name)["reason"] == "insufficient_host_history"
    transfer = one(results, "data_exfiltration")
    assert transfer["status"] == "NOT_EVALUATED"
    assert transfer["reason"] == "insufficient_history_or_missing_feature"
    assert transfer["observed"]["tx_comparison"]["sample_count"] == 2
    assert all(item["status"] == "NOT_EVALUATED" for item in results)


def test_zero_mad_never_invents_a_z_score(store, config):
    ingest(store, [point.model_copy(update={"tx_bytes": 100}) for point in history_records()])
    ingest(store, [record("large", START, tx_bytes=2_000_000)], exporter="current")
    results = run_rows(store, config)
    item = one(results, "data_exfiltration")
    assert (item["status"], item["reason"]) == ("NOT_EVALUATED", "zero_mad")
    comparison = item["observed"]["tx_comparison"]
    assert comparison["median"] == 100 and comparison["mad"] == 0
    assert comparison["robust_z"] is None
    rolling = one(results, "low_slow_exfiltration")
    assert rolling["status"] == "NOT_EVALUATED"
    assert all(value["robust_z"] is None for value in rolling["observed"].values())


def test_familiar_tls_does_not_hide_abnormal_transfer(store, config):
    seed_detector(store, "data_exfiltration", True)
    observations = run_rows(store, config)
    assert one(observations, "tls_fingerprint")["status"] == "NO_INDICATOR"
    assert one(observations, "data_exfiltration")["status"] == "SUSPICIOUS_INDICATOR"


def test_independent_ja3_novelty_when_ja3s_is_missing(store, config):
    ingest(store, history_records(ja3s_hash=None, tls_certificate_issuer=None))
    ingest(store, [record("new-ja3", START, ja3_hash="c" * 32, ja3s_hash=None,
                          tls_certificate_issuer=None)], exporter="current")
    finding = one(run_rows(store, config), "tls_fingerprint")
    assert finding["status"] == "SUSPICIOUS_INDICATOR"
    assert finding["observed"]["novel_ja3"] == ["c" * 32]
    assert finding["observed"]["novel_pairs"] is None


def test_deterministic_output_and_explicit_finding_budget(store, config):
    seed_detector(store, "multi_stage", True)
    current, history = read_rows(store)
    expected = evaluate(current, history, START, END, config)
    assert evaluate(list(reversed(current)), list(reversed(history)), START, END, config) == expected
    bounded = evaluate(current, history, START, END, replace(config, max_findings=1))
    assert len(bounded) == len(DETECTORS)
    assert all(f["status"] == "NOT_EVALUATED" and f["reason"] == "finding_budget_exceeded" for f in bounded)


def test_invalid_optin_config_does_not_change_python_verdict(store, monkeypatch):
    ingest(store, [record("current", START)], exporter="current")
    original = analyze(store, HOST, "demo", START, END)
    monkeypatch.setenv("ETA_HUNT_OBSERVATION", "1")
    monkeypatch.setenv("ETA_HUNT_MIN_HISTORY", "not-an-integer")
    actual = analyze(store, HOST, "demo", START, END)
    assert (actual.status, actual.severity, actual.combined_facts) == (original.status, original.severity, original.combined_facts)
    assert all(f["reason"] == "invalid_hunt_configuration_or_metadata" for f in actual.hunt_observations)


def test_distinct_starts_and_complete_rolling_windows_are_required(store, config):
    ingest(store, history_records())
    ingest(store, [record(f"same-start-{i}", START, seconds=400, tx_bytes=2_000_000)
                   for i in range(3)], exporter="current")
    current, history = read_rows(store)
    results = evaluate(current, history, START, END, config)
    beacon = one(results, "c2_beaconing")
    assert beacon["reason"] == "insufficient_distinct_start_gaps"
    assert beacon["observed"]["distinct_starts"] == 1
    assert beacon["observed"]["gap_count"] == 0
    # These sessions cross the requested window, so every lane is gated even
    # though their byte counters would otherwise look abnormal.
    results = evaluate(current, history, START, START + timedelta(minutes=5), config)
    assert all(item["status"] == "NOT_EVALUATED" for item in results)
    assert all(item["reason"] == "current_window_crossing_or_future_record" for item in results)


def test_short_current_window_cannot_claim_a_complete_hour(store, config):
    ingest(store, history_records())
    ingest(store, [record("short", START + timedelta(minutes=1), tx_bytes=2_000_000)],
           exporter="current")
    current, history = read_rows(store)
    item = one(evaluate(current, history, START, START + timedelta(minutes=10), config),
               "low_slow_exfiltration")
    assert item["status"] == "NOT_EVALUATED"
    assert item["observed"]["60"]["value"] is None
    assert item["observed"]["60"]["robust_z"] is None


@pytest.mark.parametrize("query,code,reason", [
    (None, "0", "missing_query_or_unsupported_public_suffix"),
    ("www.example.invalidsuffix", "0", "missing_query_or_unsupported_public_suffix"),
    ("www.example.test", None, "missing_dns_reply_codes"),
])
def test_missing_dns_metadata_fails_closed(store, config, query, code, reason):
    ingest(store, [dns_record(f"prior-{i}", START - timedelta(minutes=20 - i)) for i in range(3)])
    ingest(store, [dns_record("query", START, query=query, code=code)], exporter="current")
    results = run_rows(store, config)
    assert one(results, "dga")["status"] == "NOT_EVALUATED"
    assert one(results, "dga")["reason"] == reason
    if code is None:
        assert one(results, "dns_tunneling")["status"] == "NO_INDICATOR"
    else:
        assert one(results, "dns_tunneling")["status"] == "NOT_EVALUATED"


def test_dns_is_a_separate_unencrypted_context_lane(store, config):
    seed_detector(store, "dga", True)
    current, history = read_rows(store)
    assert all(flow.record.is_dns and not flow.record.encrypted for flow in current)
    assert store.flows(HOST, "demo", START, END) == []
    results = evaluate(current, history, START, END, config)
    assert one(results, "dga")["status"] == "SUSPICIOUS_INDICATOR"
    for name in ("dns_tunneling", "dga"):
        item = one(results, name)
        assert item["scope"]["context"] == "dns_only_not_encrypted_verdict"
        assert item["evidence_confidence"]["current_sessions"] == 3
    assert not any(item["detector"] in {"c2_beaconing", "encrypted_tunnel", "data_exfiltration"}
                   for item in results)
    assert one(results, "network_discovery")["observed"]["distinct_ip_count"] == 0


def test_dns_queries_survive_same_session_updates(store, config):
    seed_detector(store, "dga", True)
    current, history = read_rows(store)
    current = [f.model_copy(update={"amx_session_key": "dns-session", "amx_generation": "generation",
                                    "source_kind": "live"}) for f in current]
    history = [f.model_copy(update={"source_kind": "live"}) for f in history]
    finding = one(evaluate(current, history, START, END, config), "dga")
    assert finding["status"] == "NOT_EVALUATED"
    assert finding["observed"]["distinct_registrable_domains"] == 3
    assert len(finding["supporting_evidence_ids"]["current"]) == 3


def test_sqlite_and_evaluator_deduplicate_without_inflating_session_counts(store, config):
    seed_detector(store, "c2_beaconing", True)
    current, history = read_rows(store)
    duplicate = ingest(store, [flow.record for flow in current], exporter="current")
    assert duplicate["accepted"] == 0 and duplicate["duplicates"] == 4
    expected = evaluate(current, history, START, END, config)
    actual = evaluate(current * 2, history * 2 + current, START, END, config)
    assert actual == expected
    beacon = one(actual, "c2_beaconing")
    assert beacon["evidence_confidence"]["current_sessions"] == 4
    assert beacon["historical_baseline"]["session_count"] == 3
    assert len(beacon["supporting_evidence_ids"]["historical"]) == 3


def test_conflicting_duplicate_evidence_gates_every_detector(store, config):
    seed_detector(store, "c2_beaconing", True)
    current, history = read_rows(store)
    conflict = current[0].model_copy(update={
        "record": current[0].record.model_copy(update={"tx_bytes": 999}),
    })
    results = evaluate([*current, conflict], history, START, END, config)
    assert results
    assert all(item["status"] == "NOT_EVALUATED" for item in results)
    assert all(item["reason"] == "conflicting_duplicate_evidence" for item in results)


def test_history_excludes_current_exporter_simulation_and_window_boundaries(store, config):
    ingest(store, history_records())
    ingest(store, [record("old-current-exporter", START - timedelta(hours=1)),
                   record("current", START)], exporter="current")
    ingest(store, [record("simulated-identity", START - timedelta(minutes=10),
                         simulated_enrichment={"provenance": "fixture"}),
                   record("too-old", START - timedelta(hours=169)),
                   record("at-boundary", START - timedelta(seconds=10), seconds=10)])
    current, _ = read_rows(store)
    current = [flow for flow in current if flow.exporter_id == "current"]
    # Deliberately offer a wider SQL history read; evaluate must independently
    # enforce its own lookback, current IDs/exporters and half-open boundaries.
    offered = store.flows(HOST, "demo", START - timedelta(hours=170),
                          START + timedelta(seconds=1), include_context=True)
    # The existing store intentionally strips retired simulated enrichment.
    # Supply the marker in memory to exercise the evaluator's exclusion rather
    # than asserting that SQLite retains a field its producer discards.
    offered = [f.model_copy(update={"record": f.record.model_copy(update={
        "simulated_enrichment": {"provenance": "fixture"},
    })}) if f.record.record_id == "simulated-identity" else f for f in offered]
    results = evaluate(current, offered + current, START, END, config)
    expected = {flow.evidence_id for flow in store.flows(
        HOST, "demo", START - timedelta(hours=5), START - timedelta(hours=1))}
    item = one(results, "data_exfiltration")
    assert set(item["supporting_evidence_ids"]["historical"]) == expected
    assert item["historical_baseline"]["session_count"] == 3


def test_ipv6_service_addresses_are_canonical_and_do_not_need_peer_history(store, config):
    host = "2001:db8::10"
    expanded = "2001:0db8:0000:0000:0000:0000:0000:0020"
    ingest(store, history_records(src_ip=host, dst_ip=expanded))
    ingest(store, [record("v6", START, src_ip=host, dst_ip="2001:db8::20", tx_bytes=2_000_000)],
           exporter="current")
    item = one(run_rows(store, config, host=host), "data_exfiltration")
    assert item["status"] == "SUSPICIOUS_INDICATOR"
    assert item["scope"]["destination_ip"] == "2001:db8::20"
    assert item["historical_baseline"]["session_count"] == 3


def test_unverified_encryption_gates_service_detectors(store, config):
    ingest(store, history_records())
    ingest(store, [record("label-only", START, tx_bytes=2_000_000,
                         tls_version=None, ja3s_hash=None, tls_certificate_issuer=None)],
           exporter="current")
    current, history = read_rows(store)
    assert current[0].record.eta_eligible and not current[0].record.encrypted
    results = evaluate(current, history, START, END, config)
    for name in ("c2_beaconing", "data_exfiltration", "low_slow_exfiltration",
                 "multi_stage", "tls_fingerprint", "encrypted_tunnel"):
        item = one(results, name)
        assert item["status"] == "NOT_EVALUATED"
        assert item["reason"] == "unverified_encryption"


def test_zero_byte_counters_do_not_divide_by_zero_or_claim_an_indicator(store, config):
    ingest(store, history_records())
    ingest(store, [record("zero", START, tx_bytes=0, rx_bytes=0)], exporter="current")
    results = run_rows(store, config)
    transfer = one(results, "data_exfiltration")
    assert transfer["status"] == "NO_INDICATOR"
    assert transfer["observed"]["outbound_share"] is None
    assert transfer["observed"]["tx_rate"] == 0
    tunnel = one(results, "encrypted_tunnel")
    assert tunnel["status"] == "NO_INDICATOR"
    assert tunnel["observed"]["directional_share"] is None


@pytest.mark.parametrize("status", ["NOT_EVALUATED", "ABSTAIN_INSUFFICIENT_DATA", "no_data"])
def test_existing_python_status_gates_sample_observations(store, config, status):
    seed_detector(store, "data_exfiltration", True)
    current, _ = read_rows(store)
    results = observe(store, HOST, "demo", START, END, current, status, config)
    assert results
    assert all(item["status"] == "NOT_EVALUATED" for item in results)
    assert all(item["reason"] == f"existing_python_{status}" for item in results)
    assert one(results, "data_exfiltration")["observed"]["tx_comparison"]["robust_z"] > config.robust_z
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM hunt_processed").fetchone()[0] == 0


def test_trusted_live_sessions_are_collapsed_and_never_evaluated(store, config):
    for i, point in enumerate(history_records()):
        ingest(store, [point], exporter=f"amx-assumed:history-{i}", kind="live",
               session=f"history-{i}", trusted=True)
    # Same session/generation under a different exporter must not train history.
    ingest(store, [record("same-session-old", START - timedelta(minutes=5))],
           exporter="amx-assumed:old-alias", kind="live", session="active", trusted=True)
    intervals = [record(f"delta-{i}", START + timedelta(seconds=10 * i),
                        tx_bytes=1_000_000, rx_bytes=1) for i in range(2)]
    ingest(store, intervals, exporter="amx-assumed:current", kind="live",
           session="active", trusted=True)
    current, history = read_rows(store, kind="live")
    assert len(current) == 2 and all(flow.trusted_amx for flow in current)
    normalized = _session_flows(current, preserve_invalid=True)
    assert len(normalized) == 1
    assert normalized[0].record.tx_bytes == 2_000_000
    results = evaluate(current, history, START, END, config)
    assert all(item["status"] == "NOT_EVALUATED" for item in results)
    assert all(item["reason"] == "collector_missing_replay_resistant_provenance" for item in results)
    transfer = one(results, "data_exfiltration")
    assert transfer["observed"]["tx_bytes"] == 2_000_000
    assert transfer["evidence_confidence"]["current_sessions"] == 1
    assert transfer["historical_baseline"]["session_count"] == 3
    via_store = observe(store, HOST, "live", START, END, current, "suspicious", config)
    assert via_store == results


def test_overlapping_session_intervals_keep_real_engine_session_error(store, config):
    ingest(store, [record("delta-a", START, seconds=20),
                   record("delta-b", START + timedelta(seconds=10), seconds=20)],
           exporter="amx-assumed:current", kind="live", session="active", trusted=True)
    current, history = read_rows(store, kind="live")
    normalized = _session_flows(current, preserve_invalid=True)
    assert len(normalized) == 1
    assert normalized[0].session_error == "overlapping_session_intervals"
    # Live provenance has precedence, but interval invalidity is still retained
    # by the same normalization path used in analysis, not a fake test adapter.
    results = evaluate(current, history, START, END, config)
    assert all(item["status"] == "NOT_EVALUATED" for item in results)
    assert all(item["reason"] == "collector_missing_replay_resistant_provenance" for item in results)


def test_raw_record_budget_returns_all_ten_unavailable_detectors(store, config):
    seed_detector(store, "data_exfiltration", True)
    current, history = read_rows(store)
    results = evaluate(current, history, START, END, replace(config, max_records=2))
    assert [item["detector"] for item in results] == list(DETECTORS)
    assert all(item["status"] == "NOT_EVALUATED" for item in results)
    assert all(item["reason"] == "raw_record_limit_exceeded" for item in results)
    assert all(item["supporting_evidence_ids"] == {"current": [], "historical": []} for item in results)


def test_history_read_failure_returns_no_partial_observations(store, config, monkeypatch):
    seed_detector(store, "data_exfiltration", True)
    current, _ = read_rows(store)

    def unavailable(*args, **kwargs):
        raise AnalysisLimitError("Synthetic SQLite read budget exhausted")

    monkeypatch.setattr(store, "flows", unavailable)
    results = observe(store, HOST, "demo", START, END, current, "suspicious", config)
    assert [item["detector"] for item in results] == list(DETECTORS)
    assert all(item["reason"] == "history_limit_or_deadline_exceeded" for item in results)
    assert all(item["status"] == "NOT_EVALUATED" for item in results)


@pytest.mark.parametrize("opt_in", [None, "0", "true", "1"])
def test_analyze_opt_in_preserves_all_protected_python_outputs(store, monkeypatch, opt_in):
    # Mature host history keeps integration out of peer/lab cold-start fallback.
    ingest(store, [record(f"mature-{i}", START - timedelta(days=3 - i), tx_bytes=size)
                   for i, size in enumerate((100, 200, 300))])
    ingest(store, [record("current", START, tx_bytes=2_000_000, ja3_hash="c" * 32)],
           exporter="current")
    ingest(store, [dns_record("dns", START + timedelta(seconds=20))], exporter="dns-current")
    for key, value in {"MIN_HISTORY": 3, "MIN_GAPS": 2, "ROLLING_MIN_SAMPLES": 2}.items():
        monkeypatch.setenv(f"ETA_HUNT_{key}", str(value))
    default = analyze(store, HOST, "demo", START, END)
    assert default.hunt_observations == []
    assert default.combined_facts and default.status == "suspicious"
    assert default.severity == "MEDIUM"
    if opt_in is not None:
        monkeypatch.setenv("ETA_HUNT_OBSERVATION", opt_in)
    actual = analyze(store, HOST, "demo", START, END)
    assert bool(actual.hunt_observations) is (opt_in == "1")
    assert actual.model_dump(exclude={"hunt_observations"}) == default.model_dump(exclude={"hunt_observations"})
    assert actual.combined_facts == default.combined_facts
    assert all(set(fact["flags"]) == set(COVERAGE_INDICATORS) for fact in actual.combined_facts)
    if opt_in == "1":
        assert {item["detector"] for item in actual.hunt_observations} == set(DETECTORS)
        assert one(actual.hunt_observations, "data_exfiltration")["status"] == "SUSPICIOUS_INDICATOR"
        assert one(actual.hunt_observations, "dga")["evidence_confidence"]["current_sessions"] == 1
        fingerprint = analyze(store, HOST, "demo", START, END, fingerprint_only=True)
        assert fingerprint.hunt_observations == []
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0


def test_analyze_explicit_current_flows_remain_authoritative_but_include_dns(store, monkeypatch):
    ingest(store, [record(f"mature-{i}", START - timedelta(days=3 - i), tx_bytes=size)
             for i, size in enumerate((100, 200, 300))])
    ingest(store, [record("selected", START, tx_bytes=2_000_000, ja3_hash="c" * 32)],
        exporter="selected")
    ingest(store, [record("not-selected", START + timedelta(seconds=40), tx_bytes=9_000_000)],
        exporter="not-selected")
    ingest(store, [dns_record("dns", START + timedelta(seconds=20))], exporter="dns-current")
    current, _ = read_rows(store)
    selected = [flow for flow in current if flow.exporter_id == "selected"]
    before = deepcopy(selected)
    default = analyze(store, HOST, "demo", START, END, current_flows=selected)
    monkeypatch.setenv("ETA_HUNT_OBSERVATION", "1")
    monkeypatch.setenv("ETA_HUNT_MIN_HISTORY", "3")
    monkeypatch.setenv("ETA_HUNT_MIN_GAPS", "2")
    monkeypatch.setenv("ETA_HUNT_ROLLING_MIN_SAMPLES", "2")
    actual = analyze(store, HOST, "demo", START, END, current_flows=selected)
    assert actual.model_dump(exclude={"hunt_observations"}) == default.model_dump(exclude={"hunt_observations"})
    assert actual.total_records == 1
    transfer = one(actual.hunt_observations, "data_exfiltration")
    assert transfer["supporting_evidence_ids"]["current"] == [selected[0].evidence_id]
    assert transfer["observed"]["tx_bytes"] == 2_000_000
    dns = one(actual.hunt_observations, "dga")
    assert dns["evidence_confidence"]["current_sessions"] == 1
    assert selected == before


def test_assess_window_never_passes_top_level_hunt_fields_to_model(monkeypatch):
    from eta_prediction import CoverageNarrative, assess_window

    flags = {name: False for name in COVERAGE_INDICATORS}
    flags.update(extreme_behavioral_deviation=True, ja3_anomaly=True)
    fact = {
        "source_kind": "demo", "evidence_confidence_score": 0.9,
        "flags": flags, "detection_status": "EVALUATED",
        "severity": corroborated_severity(0.9, flags), "abstention_reasons": [],
        "unavailable_checks": [], "encryption_status": "verified",
        "destination_ip": DESTINATION, "destination_port": 443,
        "application": "HTTPS", "protocol": "HTTPS",
        "behavioral_deviation_metrics": {"baseline_mode": "rolling_host"},
        "hunt_observations": [{"detector": "HUNT_SECRET_DETECTOR", "observed": "HUNT_SECRET_VALUE"}],
        "hunt_status": "HUNT_SECRET_STATUS", "hunt_threshold": "HUNT_SECRET_THRESHOLD",
    }
    before = deepcopy(fact)
    chain = Mock()
    chain.invoke.return_value = CoverageNarrative(explanation="Simulated metadata warrants review.")
    local = Mock(return_value=chain)
    retrieval = Mock(return_value=PLAYBOOKS[:1])
    monkeypatch.setattr("eta_prediction.local_chain", local)
    monkeypatch.setattr("eta_prediction.retrieve_evidence_playbooks", retrieval)
    result = assess_window([fact])
    local.assert_called_once_with()
    retrieval.assert_called_once()
    chain.invoke.assert_called_once()
    raw = chain.invoke.call_args.args[0]["context"]
    payload = json.loads(raw)
    assert "HUNT_SECRET" not in raw and "hunt_" not in raw
    assert "HUNT_SECRET" not in retrieval.call_args.args[0]
    assert payload["source_kind"] == ["demo"]
    assert payload["observations"][0]["severity"] == fact["severity"]
    assert payload["observations"][0]["flags"]["ja3_anomaly"] is True
    assert result["assessment"]["explanation"] == "Simulated metadata warrants review."
    assert fact == before


def starts_at(seconds):
    return [Mock(record=Mock(started_at=START + timedelta(seconds=value))) for value in seconds]


def test_one_outage_in_history_does_not_hide_regular_timing():
    times = [60 * i for i in range(100)] + [6000 + 21600 + 60 * i for i in range(30)]
    strict = periodic(starts_at(times), 20)
    allowed = periodic(starts_at(times), 20, breaks=3)
    assert strict["gap_cv"] > 1 and strict["pauses_left_out"] == 0
    assert allowed["gap_cv"] == 0 and allowed["mean_gap_seconds"] == 60
    assert allowed["pauses_left_out"] == 1 and allowed["longest_pause_seconds"] == 21660


def test_repeated_pauses_and_irregular_timing_stay_irregular():
    bursts = [3600 * hour + 60 * i for hour in range(6) for i in range(10)]
    assert periodic(starts_at(bursts), 20, breaks=3)["pauses_left_out"] == 0
    assert periodic(starts_at(bursts), 20, breaks=3)["gap_cv"] > 0.05
    uneven = [60 * i + 25 * (i % 3) for i in range(60)] + [90000 + 60 * i + 25 * (i % 3) for i in range(60)]
    assert periodic(starts_at(uneven), 20, breaks=3)["gap_cv"] > 0.05
