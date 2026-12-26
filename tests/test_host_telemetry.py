import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
import requests
from fastapi.testclient import TestClient

from eta_ai_attribution import ai_assessment
from eta_engine import MetadataBatch, MetadataRecord, Store, utc_now
from eta_telemetry import EnrichmentStore, FMObservation, derived_fields, field_evidence, hunt_fields, match_observation
from fm_precryption_service import GigamonLivePrecryption
from ui.main import app


@pytest.fixture
def record():
    now = utc_now().replace(microsecond=0)
    return MetadataRecord(
        record_id="observed", src_ip="192.0.2.1", dst_ip="192.0.2.2",
        src_port=23456, dst_port=443, protocol="TCP", application="Unknown tcp",
        started_at=now - timedelta(seconds=10), ended_at=now - timedelta(seconds=1),
        tx_bytes=100, rx_bytes=200,
    )


def observation(record, **changes):
    return {**record.model_dump(mode="json"), **changes}


@pytest.fixture
def ai_mapping(tmp_path, monkeypatch, record):
    path = tmp_path / "mapping.json"
    data = {
        "version": "test-v1", "owner_approved": True,
        "valid_from": (record.started_at - timedelta(days=1)).isoformat(),
        "valid_until": (record.ended_at + timedelta(days=1)).isoformat(),
        "services": [
            {"domain": "approved.example.test", "service": "Test AI", "approval": "approved"},
            {"domain": "unapproved.example.test", "service": "Other AI", "approval": "unapproved"},
        ],
    }
    path.write_text(json.dumps(data))
    monkeypatch.setenv("ETA_OWNER_MAPPING_FILE", str(path))
    monkeypatch.delenv("ETA_AI_BASELINES_FILE", raising=False)
    return path, data


@pytest.mark.parametrize(("domain", "service", "approval"), [
    ("APPROVED.example.test.", "Test AI", "approved"),
    ("unapproved.example.test", "Other AI", "unapproved"),
])
def test_ai_exact_sni_mapping_and_approval_are_separate(record, ai_mapping, domain, service, approval):
    selected = record.model_copy(update={"tls_server_name": domain})
    result = ai_assessment(selected, "evidence-1", record.src_ip, {"start": "bounded"}, complete=True)
    assert result["ai_service"]["value"] == service
    assert result["service_approval"]["value"] == approval
    assert result["ai_service"]["provenance"]["source"] == "stored_metadata.tls_server_name"
    assert result["ai_service"]["provenance"]["evidence_ids"] == ["evidence-1"]
    assert result["ai_service"]["provenance"]["mapping_version"] == "test-v1"
    assert result["investigation"]["reason_code"] == "approved_baseline_unavailable"
    assert result["confirmed_malicious"]["value"] is None


@pytest.mark.parametrize(("changes", "target", "complete", "expected"), [
    ({"tls_server_name": None, "dns_query_name": "approved.example.test"}, "source", True, "not_in_source"),
    ({"tls_server_name": "not-ai.example.test"}, "source", True, "no_exact_mapping"),
    ({"tls_server_name": "approved.example.test", "dns_query_name": "other.example.test"},
     "source", True, "conflicting_names"),
    ({"tls_server_name": "approved.example.test"}, "destination", True, "not_outgoing"),
    ({"tls_server_name": "approved.example.test"}, "source", False, "window_incomplete"),
])
def test_ai_unknown_for_shared_ip_missing_conflict_or_incomplete(record, ai_mapping, changes, target, complete, expected):
    result = ai_assessment(record.model_copy(update=changes), "evidence-1",
                           record.src_ip if target == "source" else record.dst_ip, {}, complete=complete)
    assert result["ai_service"]["value"] is None
    assert result["ai_service"]["reason_code"] == expected


def test_ai_expired_conflicting_enrichment_and_invalid_mapping(record, ai_mapping):
    path, data = ai_mapping
    selected = record.model_copy(update={"tls_server_name": "approved.example.test"})
    assert ai_assessment(selected, "evidence-1", record.src_ip, {}, complete=True,
                         now=record.ended_at + timedelta(days=2))["ai_service"]["reason_code"] == "mapping_stale"
    enrichment = {"observation": {"tls_server_name": "other.example.test"}}
    assert ai_assessment(selected, "evidence-1", record.src_ip, {}, complete=True,
                         enrichment=enrichment)["ai_service"]["reason_code"] == "conflicting_names"
    data["services"].append(data["services"][0])
    path.write_text(json.dumps(data))
    assert ai_assessment(selected, "evidence-1", record.src_ip, {}, complete=True)["ai_service"]["reason_code"] == "invalid_mapping"
    path.write_text('{"owner_approved":true,"owner_approved":false}')
    assert ai_assessment(selected, "evidence-1", record.src_ip, {}, complete=True)["ai_service"]["reason_code"] == "invalid_mapping"


def test_ai_assessment_does_not_expose_unrelated_http_fields(record, ai_mapping, caplog):
    selected = record.model_copy(update={"tls_server_name": "approved.example.test",
                                         "http_uri": "/SENSITIVE-SYNTHETIC",
                                         "http_user_agent": "SENSITIVE-SYNTHETIC"})
    result = ai_assessment(selected, "evidence-1", record.src_ip, {}, complete=True)
    assert "SENSITIVE-SYNTHETIC" not in json.dumps(result)
    assert "SENSITIVE-SYNTHETIC" not in caplog.text


@pytest.fixture
def ai_baseline(tmp_path, monkeypatch, record, ai_mapping):
    path = tmp_path / "baseline.json"
    entry = {
        "source": "siem", "source_export_id": "test-export",
        "flow_evidence_id": "evidence-1", "host_id": "test-host", "domain": "approved.example.test",
        "observation_start": record.started_at.isoformat(), "observation_end": record.ended_at.isoformat(),
        "baseline_start": (record.started_at - timedelta(hours=2)).isoformat(),
        "baseline_end": (record.started_at - timedelta(hours=1)).isoformat(),
        "valid_until": (record.ended_at + timedelta(days=1)).isoformat(),
        "baseline_evidence_ids": ["baseline-1", "baseline-2"],
        "sample_count": 2, "minimum_samples": 2, "mean_tx_bytes_per_second": 1.0,
        "threshold_multiple": 3.0, "ready": True, "delta_counter_semantics_verified": True,
    }
    data = {"version": "test-baseline-v1", "owner_approved": True, "entries": [entry]}
    path.write_text(json.dumps(data))
    monkeypatch.setenv("ETA_AI_BASELINES_FILE", str(path))
    return path, data


def test_ai_upload_anomaly_uses_approved_baseline_and_exact_evidence(record, ai_baseline):
    selected = record.model_copy(update={"tls_server_name": "approved.example.test"})
    window = {"start": (record.started_at - timedelta(minutes=5)).isoformat()}
    result = ai_assessment(selected, "evidence-1", record.src_ip, window, complete=True,
                           identity={"status": "resolved", "id": "test-host"})
    assert result["investigation"]["value"] == "needs_investigation"
    measure = result["investigation"]["measurement"]
    assert measure["tx_bytes_per_second"] == record.tx_bytes / 9
    assert measure["baseline_evidence_ids"] == ["baseline-1", "baseline-2"]
    assert measure["baseline_source"] == "siem"
    assert result["confirmed_malicious"]["value"] is None


@pytest.mark.parametrize(("change", "identity", "expected"), [
    ({"host_id": "other-host"}, {"status": "resolved", "id": "test-host"}, "no_matching_baseline"),
    ({"flow_evidence_id": "other-flow"}, {"status": "resolved", "id": "test-host"}, "no_matching_baseline"),
    ({"observation_end_shift": True}, {"status": "resolved", "id": "test-host"}, "no_matching_baseline"),
    ({}, {"status": "unresolved", "id": None}, "host_identity_unverified"),
    ({"ready": False}, {"status": "resolved", "id": "test-host"}, "baseline_not_ready"),
    ({"delta_counter_semantics_verified": False}, {"status": "resolved", "id": "test-host"}, "baseline_not_ready"),
])
def test_ai_upload_rejects_wrong_host_window_and_unready_evidence(record, ai_baseline, change, identity, expected):
    path, data = ai_baseline
    change = dict(change)
    if change.pop("observation_end_shift", False):
        change["observation_end"] = (record.ended_at + timedelta(seconds=1)).isoformat()
    data["entries"][0].update(change)
    path.write_text(json.dumps(data))
    selected = record.model_copy(update={"tls_server_name": "approved.example.test"})
    window = {"start": (record.started_at - timedelta(minutes=5)).isoformat()}
    result = ai_assessment(selected, "evidence-1", record.src_ip, window, complete=True, identity=identity)
    assert result["investigation"]["value"] is None
    assert result["investigation"]["reason_code"] == expected


def test_ai_upload_below_threshold_does_not_mean_safe(record, ai_baseline):
    path, data = ai_baseline
    data["entries"][0]["threshold_multiple"] = 100.0
    path.write_text(json.dumps(data))
    selected = record.model_copy(update={"tls_server_name": "approved.example.test"})
    window = {"start": (record.started_at - timedelta(minutes=5)).isoformat()}
    result = ai_assessment(selected, "evidence-1", record.src_ip, window, complete=True,
                           identity={"status": "resolved", "id": "test-host"})
    assert result["investigation"]["value"] is None
    assert result["investigation"]["reason_code"] == "no_supported_anomaly"


def test_ai_upload_stale_or_unapproved_export_abstains(record, ai_baseline, ai_mapping):
    path, data = ai_baseline
    mapping_path, mapping = ai_mapping
    mapping["valid_until"] = (record.ended_at + timedelta(days=3)).isoformat()
    mapping_path.write_text(json.dumps(mapping))
    selected = record.model_copy(update={"tls_server_name": "approved.example.test"})
    window = {"start": (record.started_at - timedelta(minutes=5)).isoformat()}
    identity = {"status": "resolved", "id": "test-host"}
    result = ai_assessment(selected, "evidence-1", record.src_ip, window, complete=True, identity=identity,
                           now=record.ended_at + timedelta(days=1, seconds=1))
    assert result["investigation"]["reason_code"] == "baseline_stale"
    data["owner_approved"] = False
    path.write_text(json.dumps(data))
    result = ai_assessment(selected, "evidence-1", record.src_ip, window, complete=True, identity=identity)
    assert result["investigation"]["reason_code"] == "invalid_baseline"
    assert result["investigation"]["value"] is None


@pytest.mark.parametrize("protocol", ["UDP", "QUIC", "ICMP", "SCTP", "17", "ESP"])
def test_non_tcp_applicability_and_null_reasons(record, protocol):
    fields = field_evidence(record.model_copy(update={"protocol": protocol}), "flow")
    for name in ("ja3", "ja3s", "tcp_rtt_ms"):
        assert fields[name]["value"] is None
        assert fields[name]["reason_code"] == "not_applicable"
    assert all(field["reason_code"] for field in fields.values() if field["value"] is None)


def test_observed_ja3_hashes_remain_visible_for_non_tcp_labeled_flows(record):
    point = record.model_copy(update={
        "protocol": "QUIC", "ja3_hash": "a" * 32, "ja3s_hash": "b" * 32,
    })
    fields = field_evidence(point, "flow")

    assert fields["ja3"]["value"] == "a" * 32
    assert fields["ja3"]["reason_code"] is None
    assert fields["ja3s"]["value"] == "b" * 32
    assert fields["ja3s"]["reason_code"] is None
    assert fields["tcp_rtt_ms"]["reason_code"] == "not_applicable"


@pytest.mark.parametrize("protocol", ["TCP", "DNS"])
def test_missing_handshake_evidence_is_not_assumed_and_real_zero_is_retained(record, protocol):
    fields = field_evidence(record.model_copy(update={"tx_bytes": 0, "protocol": protocol}), "flow")
    for name in ("ja3", "ja3s", "cipher", "tls_version", "tcp_rtt_ms"):
        assert fields[name]["value"] is None
        expected_reason = "not_in_source" if name in {"ja3", "ja3s"} else "not_evaluated"
        assert fields[name]["reason_code"] == expected_reason
    assert fields["tx_bytes"]["value"] == 0
    assert fields["tx_bytes"]["reason_code"] is None
    assert fields["dns_name"]["reason_code"] == "not_in_source"


@pytest.mark.parametrize("change", [
    {"src_ip": "192.0.2.9"}, {"dst_ip": "192.0.2.9"}, {"src_port": 9999},
    {"dst_port": 80}, {"protocol": "UDP"}, {"time_delta": 3},
])
def test_enrichment_never_crosses_tuple_or_time(record, change):
    change = dict(change)
    delta = change.pop("time_delta", 0)
    row = observation(record, ja3_hash="a" * 32, **change)
    row["started_at"] = (record.started_at + timedelta(seconds=delta)).isoformat()
    matched, reason = match_observation(record, [row])
    assert matched is None
    assert reason == "no_exact_match"
    assert field_evidence(record, "flow")["ja3"]["value"] is None


def test_exact_join_tolerance_ambiguity_and_cache_isolation(record, tmp_path):
    row = observation(record, ja3_hash="a" * 32)
    row["started_at"] = (record.started_at + timedelta(seconds=2)).isoformat()
    matched, reason = match_observation(record, [row])
    assert reason is None
    assert matched.ja3_hash == "a" * 32
    assert match_observation(record, [row, row])[1] == "ambiguous_match"
    cache = EnrichmentStore(tmp_path / "enrichment.sqlite3")
    provenance = {"source": "fm_get", "endpoint": "/flows", "config_profile": "environment",
                  "fetched_at": utc_now().isoformat()}
    cache.save("flow", "test", matched, provenance)
    assert cache.read("flow", record, "live", utc_now()) == (None, None)
    cache.save("flow", "live", matched, provenance)
    stored, reason = cache.read("flow", record, "live", utc_now())
    assert field_evidence(record, "flow", enrichment=stored)["ja3"]["provenance"] == provenance
    stale, reason = cache.read("flow", record, "live", utc_now() + timedelta(minutes=6))
    fields = field_evidence(record, "flow", enrichment=stale)
    assert reason == "stale"
    assert fields["ja3"]["value"] is None
    assert fields["ja3"]["reason_code"] == "stale"


def test_fm_precedence_keeps_distinct_stored_value_visible(record):
    stored = record.model_copy(update={"ja3_hash": "b" * 32, "tcp_rtt_ms": 3.0})
    enrichment = {"observation": observation(stored, ja3_hash="a" * 32, tcp_rtt_ms=0),
                  "provenance": {"source": "fm_get"}}
    fields = field_evidence(stored, "flow", enrichment=enrichment)
    assert fields["ja3"]["value"] == "a" * 32
    assert fields["ja3"]["stored_value"] == "b" * 32
    assert fields["ja3"]["stored_provenance"] == {"source": "stored_metadata", "flow_id": "flow"}
    assert fields["tcp_rtt_ms"]["value"] == 0
    assert fields["tcp_rtt_ms"]["stored_value"] == 3.0


def test_stored_application_id_is_included_with_provenance(record):
    observed = record.model_copy(update={"application_id": "123"})
    field = field_evidence(observed, "flow")["application_id"]
    assert field["value"] == "123"
    assert field["provenance"] == {"source": "stored_metadata", "flow_id": "flow"}
    missing = field_evidence(record, "flow")["application_id"]
    assert missing["value"] is None
    assert missing["reason_code"] == "not_in_source"


def test_stored_enriched_tls_and_dns_fields_are_visible(record):
    observed = record.model_copy(update={
        "ja4_hash": "observed-fingerprint", "cipher_suite_list": "cipher-list",
        "tls_certificate_subject": "subject", "tls_certificate_issuer": "issuer",
        "tls_validity_not_before": "before", "tls_validity_not_after": "after",
        "dns_reply_code": "NOERROR", "dns_ttl": "300",
    })
    fields = field_evidence(observed, "flow")
    for name in ("ja4", "cipher_suite_list", "tls_certificate_subject", "tls_certificate_issuer",
                 "tls_validity_not_before", "tls_validity_not_after", "dns_reply_code", "dns_ttl"):
        assert fields[name]["value"] is not None
        assert fields[name]["provenance"] == {"source": "stored_metadata", "flow_id": "flow"}


def test_http_status_and_geo_enrichment_preserve_source_and_missing_reasons(record):
    observed = record.model_copy(update={
        "http_response_code": "429", "dst_ip_asn": 64500,
        "dst_ip_geoip_source": "DB-IP Lite (offline)", "dst_ip_country_status": "not_found",
    })
    fields = field_evidence(observed, "flow")
    assert fields["http_response_code"]["value"] == "429"
    assert fields["dst_ip_asn"]["provenance"]["enrichment_source"] == "DB-IP Lite (offline)"
    assert fields["dst_ip_country"]["reason_code"] == "not_found"
    invalid = field_evidence(observed.model_copy(update={"http_response_code": "not-a-status"}), "flow")
    assert invalid["http_response_code"]["value"] is None
    assert invalid["http_response_code"]["reason_code"] == "invalid_source"


def test_derived_fields_have_real_inputs_formulas_and_target_direction(record):
    window = {"start": record.started_at.isoformat(), "end": record.ended_at.isoformat()}
    fields = derived_fields([record], record.src_ip, window, complete=True)
    assert fields["tx_byte_total"]["value"] == 100
    assert fields["tx_rx_ratio"]["value"] == 0.5
    assert fields["unique_peers"]["value"] == 1
    assert fields["mean_record_duration_seconds"]["value"] == 9
    assert all(field["formula"] and field["window"] == window for field in fields.values())
    assert fields["ja3_frequency"]["value"] is None
    assert fields["ja3_frequency"]["input_count"] == 0
    assert fields["ja3_frequency"]["reason_code"] == "not_computed"
    reverse = derived_fields([record], record.dst_ip, window, complete=True)
    assert reverse["tx_byte_total"]["value"] == 200
    assert reverse["tx_rx_ratio"]["value"] == 2
    assert field_evidence(record, "flow", target_ip=record.dst_ip)["tx_bytes"]["value"] == 200
    assert all(field["value"] is None for field in derived_fields([], record.src_ip, window, complete=True).values())
    assert all(field["reason_code"] == "not_evaluated"
               for field in derived_fields([record], record.src_ip, window, complete=False).values())
    assert all(field["value"] is None
               for field in derived_fields([record], "192.0.2.9", window, complete=True).values())


def test_window_dns_count_and_zero_receive_ratio_are_not_verdicts(record):
    observed = record.model_copy(update={"dns_query_name": "example.test", "rx_bytes": 0})
    result = derived_fields([observed, observed], record.src_ip, {}, complete=True)
    assert result["unique_dns_names"]["value"] == 1
    assert result["unique_dns_names"]["input_count"] == 2
    assert result["tx_rx_ratio"]["value"] is None
    assert result["tx_rx_ratio"]["reason_code"] == "zero_denominator"
    sample = derived_fields([observed], record.src_ip, {}, complete=False)
    assert sample["unique_dns_names"]["value"] is None
    assert sample["tx_rx_ratio"]["reason_code"] == "not_evaluated"


def test_hunt_fields_use_outgoing_pair_and_report_coverage(record):
    observed = record.model_copy(update={"ja3_hash": "a" * 32, "rx_bytes": 0})
    missing = record.model_copy(update={"ja3_hash": None, "rx_bytes": 20})
    udp = record.model_copy(update={"protocol": "UDP", "ja3_hash": "b" * 32})
    unknown = record.model_copy(update={"protocol": "TLS 1.3", "ja3_hash": None})
    other = record.model_copy(update={"dst_ip": "192.0.2.3", "dst_port": 8443})
    incoming = record.model_copy(update={"src_ip": record.dst_ip, "dst_ip": record.src_ip})
    window = {"start": "start", "end": "end"}
    result = hunt_fields([observed, missing, udp, unknown, other, incoming], record.src_ip,
                         observed, window, complete=True)
    assert result["fanout_unique_dst"]["value"] == 2
    assert result["fanout_unique_dst_ports"]["value"] == 2
    assert result["zero_response_flows"]["value"] == 1
    assert result["zero_response_flows"]["coverage"] == {
        "available_records": 2, "total_records": 4,
        "reason_counts": {"not_applicable": 1, "transport_unknown": 1},
    }
    fingerprint = result["pair_distinct_ja3"]
    assert fingerprint["value"] == 1
    assert fingerprint["coverage"] == {
        "available_records": 1, "total_records": 4,
        "reason_counts": {"not_in_source": 2, "not_applicable": 1},
    }
    assert all(field["formula"] and field["window"] == window and "input_count" in field
               for field in result.values())
    assert result["pair_distinct_ja3s"]["value"] is None


def test_hunt_fields_never_report_partial_or_unobserved_counts(record):
    result = hunt_fields([record], record.src_ip, record, {}, complete=False)
    assert all(field["value"] is None and field["reason_code"] == "not_evaluated"
               and field["coverage"]["total_records"] is None for field in result.values())
    udp = record.model_copy(update={"protocol": "UDP", "rx_bytes": 0})
    result = hunt_fields([udp], udp.src_ip, udp, {}, complete=True)
    assert result["zero_response_flows"]["value"] is None
    assert result["zero_response_flows"]["coverage"]["reason_counts"] == {"not_applicable": 1}
    incoming = hunt_fields([record], record.dst_ip, record, {}, complete=True)
    assert incoming["zero_response_flows"]["reason_code"] == "not_applicable"


def test_timing_uses_exported_inputs_and_abstains_on_numeric_overflow(record):
    measured = record.model_copy(update={"timing_std_dev": 1, "interval_mean": 2, "interval_samples": 2})
    result = derived_fields([measured], record.src_ip, {}, complete=True)["latest_timing_cv"]
    assert result["value"] == 0.5
    assert result["input_count"] == 2
    huge = measured.model_copy(update={"timing_std_dev": 1e308, "interval_mean": 1e-308})
    result = derived_fields([huge], record.src_ip, {}, complete=True)["latest_timing_cv"]
    assert result["value"] is None
    assert result["reason_code"] == "not_computed"


@pytest.fixture
def fm_config(tmp_path, monkeypatch):
    ca = tmp_path / "ca.pem"
    ca.write_text("test-only")
    for name, value in {
        "FM_HOST": "fm.example.test", "FM_USERNAME": "readonly-user", "FM_PASSWORD": "fm-secret",
        "FM_CA_CERT_PATH": str(ca), "FM_METADATA_PATH": "/api/flows",
        "FM_READONLY_HEALTH_PATH": "/api/health",
    }.items():
        monkeypatch.setenv(name, value)
    return ca


def test_fm_reads_are_get_only_verified_and_sanitized(record, fm_config, caplog):
    with patch("fm_precryption_service.requests.Session") as factory:
        session = factory.return_value
        session.get.return_value = Mock(status_code=200)
        session.get.return_value.json.return_value = {"flows": [observation(record, ja3_hash="a" * 32)]}
        service = GigamonLivePrecryption()
        result = service.read_metadata(observation(record), {"start": record.started_at.isoformat()})
        assert session.get.call_count == 2
        session.post.assert_not_called()
        assert session.get.call_args.kwargs["verify"] == str(fm_config.resolve())
        assert session.get.call_args.kwargs["allow_redirects"] is False
        assert result["provenance"]["config_profile"] == "environment"
        assert all(state["status"] == "working" for state in result["health"].values())
        service.close()
    assert "fm-secret" not in caplog.text


@pytest.mark.parametrize("failure,error", [
    (requests.Timeout("SECRET"), "timeout"),
    (requests.exceptions.SSLError("SECRET"), "tls_or_ca"),
    (requests.ConnectionError("SECRET"), "network"),
])
def test_fm_error_classes_never_echo_exception(fm_config, failure, error):
    with patch("fm_precryption_service.requests.Session") as factory:
        factory.return_value.get.side_effect = failure
        service = GigamonLivePrecryption()
        result = service.read_metadata({}, {})
        assert result["reason"] == error
        assert "SECRET" not in json.dumps(result)
        service.close()


def test_fm_auth_no_data_and_unconfigured_contract(fm_config, monkeypatch):
    with patch("fm_precryption_service.requests.Session") as factory:
        session = factory.return_value
        session.get.return_value = Mock(status_code=401)
        service = GigamonLivePrecryption()
        assert service.read_metadata({}, {})["reason"] == "auth"
        session.get.return_value.status_code = 200
        session.get.return_value.json.return_value = {"flows": []}
        assert service.read_metadata({}, {})["reason"] == "no_data"
        monkeypatch.setenv("FM_METADATA_PATH", "/maps/precryption")
        session.get.reset_mock()
        assert service.read_metadata({}, {})["reason"] == "no_data"
        session.get.assert_not_called()
        service.close()


def test_missing_fm_settings_report_not_configured_without_network(monkeypatch):
    for name in ("FM_HOST", "FM_USERNAME", "FM_PASSWORD", "FM_CA_CERT_PATH",
                 "FM_READONLY_HEALTH_PATH", "FM_METADATA_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FM_HOST", "fm.example.test")
    with patch("fm_precryption_service.requests.Session") as factory:
        service = GigamonLivePrecryption()
        result = service.read_metadata({}, {})
        assert result["reason"] == "not_configured"
        assert result["health"]["FM_HOST"]["status"] == "not_checked"
        assert result["health"]["FM_PASSWORD"]["error_class"] == "not_configured"
        assert result["health"]["FM_METADATA_PATH"]["error_class"] == "not_configured"
        factory.return_value.get.assert_not_called()
        factory.return_value.post.assert_not_called()
        service.close()


def test_readonly_host_endpoint_enriches_without_raw_writes(record, tmp_path, monkeypatch):
    record = record.model_copy(update={"application_id": "123"})
    store = Store(str(tmp_path / "raw.sqlite3"))
    store.ingest(MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta", records=[record]))
    store.ingest(MetadataBatch(exporter_id="test", source_kind="demo", counter_mode="delta", records=[record]))
    monkeypatch.setenv("ETA_READ_ONLY", "true")
    monkeypatch.setenv("ETA_INSTANCE_METADATA_FILE", str(tmp_path / "absent-inventory.json"))
    monkeypatch.setenv("ETA_ENRICHMENT_DB_PATH", str(tmp_path / "separate.sqlite3"))
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    monkeypatch.setattr("ui.main.get_enrichment_store", lambda: EnrichmentStore(tmp_path / "separate.sqlite3"))
    service = Mock()
    service.read_metadata.return_value = {
        "rows": [observation(record, ja3_hash="a" * 32, tcp_rtt_ms=1.5)],
        "health": {"FM_HOST": {"status": "working", "error_class": None}}, "reason": None,
        "provenance": {"source": "fm_get", "endpoint": "/flows", "config_profile": "environment",
                       "fetched_at": utc_now().isoformat()},
    }
    monkeypatch.setattr("ui.main.GigamonLivePrecryption", lambda: service)
    with store.connect() as db:
        before = [row[0] for row in db.execute("SELECT record_json FROM metadata")]
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    response = client.get("/api/local/hosts/192.0.2.1?scope=historical")
    assert response.status_code == 200
    data = response.json()
    assert data["source_kind"] == "live"
    assert data["record_count"] == 1
    assert data["fields"]["ja3"]["value"] == "a" * 32
    assert data["fields"]["tcp_rtt_ms"]["value"] == 1.5
    assert data["fields"]["application_id"]["value"] == "123"
    assert data["hunt_fields"]["fanout_unique_dst"]["value"] == 1
    assert data["ai_assessment"]["ai_service"]["reason_code"] == "mapping_unavailable"
    assert data["ai_assessment"]["malicious_ai_traffic"]["reason_code"] == "not_evaluated"
    flow = client.get("/api/local/flows?limit=1&scope=historical").json()["flow_records"][0]
    assert flow["fields"]["application_id"]["value"] == "123"
    assert data["fields"]["instance_name"]["reason_code"] == "mapping_unavailable"
    assert "tls_version" in data["missing_fields"]
    assert all(field["reason_code"] for field in data["fields"].values() if field["value"] is None)
    service.authenticate.assert_not_called()
    service.deploy_ebpf_profile.assert_not_called()
    service.capture_live_plaintext.assert_not_called()
    assert client.get("/api/local/hosts/192.0.2.1?sample=true&scope=historical").json()["derived"]["stored_flow_count"]["value"] is None
    with store.connect() as db:
        assert [row[0] for row in db.execute("SELECT record_json FROM metadata")] == before


def test_host_api_exposes_selected_ai_mapping_without_modifying_store(record, ai_mapping, tmp_path, monkeypatch):
    selected = record.model_copy(update={"tls_server_name": "approved.example.test"})
    store = Store(str(tmp_path / "raw.sqlite3"))
    store.ingest(MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta", records=[selected]))
    monkeypatch.setenv("ETA_READ_ONLY", "true")
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    monkeypatch.setattr("ui.main.get_enrichment_store", lambda: EnrichmentStore(tmp_path / "enrichment.sqlite3"))
    service = Mock()
    service.read_metadata.return_value = {"rows": [], "health": {}, "reason": "not_configured"}
    monkeypatch.setattr("ui.main.GigamonLivePrecryption", lambda: service)
    with store.connect() as db:
        before = [row[0] for row in db.execute("SELECT record_json FROM metadata")]
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    body = client.get("/api/local/hosts/192.0.2.1?scope=historical").json()
    assert body["ai_assessment"]["ai_service"]["value"] == "Test AI"
    assert body["ai_assessment"]["ai_service"]["provenance"]["evidence_ids"] == [body["selected_flow_id"]]
    assert body["ai_assessment"]["service_approval"]["value"] == "approved"
    assert body["ai_assessment"]["investigation"]["value"] is None
    with store.connect() as db:
        assert [row[0] for row in db.execute("SELECT record_json FROM metadata")] == before


@pytest.mark.parametrize("stale", [False, True])
def test_flow_table_reads_exact_cached_enrichment_without_fetching(record, tmp_path, monkeypatch, stale):
    store = Store(str(tmp_path / "raw.sqlite3"))
    other = record.model_copy(update={"record_id": "other", "src_ip": "192.0.2.9"})
    store.ingest(MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta",
                               records=[record, other]))
    monkeypatch.setenv("ETA_READ_ONLY", "true")
    monkeypatch.setenv("ETA_ENRICHMENT_DB_PATH", str(tmp_path / "enrichment.sqlite3"))
    monkeypatch.setenv("ETA_INSTANCE_METADATA_FILE", str(tmp_path / "absent-inventory.json"))
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    with store.connect() as db:
        rows = db.execute("SELECT evidence_id, record_json FROM metadata").fetchall()
        before = [row["record_json"] for row in rows]
    ids = {MetadataRecord.model_validate_json(row["record_json"]).record_id: row["evidence_id"] for row in rows}
    cache = EnrichmentStore(tmp_path / "enrichment.sqlite3")
    match = FMObservation.model_validate(observation(record, ja3_hash="a" * 32, tcp_rtt_ms=0))
    provenance = {"source": "fm_get", "endpoint": "/flows", "config_profile": "environment",
                  "fetched_at": (utc_now() - timedelta(minutes=6 if stale else 0)).isoformat()}
    cache.save(ids["observed"], "live", match, provenance)
    cache.save(ids["other"], "live", match, provenance)
    service = Mock()
    monkeypatch.setattr("ui.main.GigamonLivePrecryption", service)
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))

    for path in ("/api/local/flows?limit=200&scope=historical", "/api/local/flows?window_minutes=15&scope=historical"):
        response = client.get(path)
        assert response.status_code == 200
        flows = {flow["flow_id"]: flow for flow in response.json()["flow_records"]}
        exact = flows[ids["observed"]]
        assert exact["ja3_hash"] == (None if stale else "a" * 32)
        assert exact["tcp_rtt_ms"] == (None if stale else 0)
        assert exact["fields"]["ja3"]["reason_code"] == ("stale" if stale else None)
        if not stale:
            assert exact["fields"]["ja3"]["provenance"] == provenance
        assert flows[ids["other"]]["ja3_hash"] is None
    service.assert_not_called()
    with store.connect() as db:
        assert [row["record_json"] for row in db.execute("SELECT record_json FROM metadata")] == before


def test_flow_selection_exposes_older_fields_without_copying_them(record, tmp_path, monkeypatch):
    store = Store(str(tmp_path / "raw.sqlite3"))
    older = record.model_copy(update={
        "record_id": "older", "started_at": record.started_at - timedelta(minutes=1),
        "ended_at": record.ended_at - timedelta(minutes=1), "ja3_hash": "b" * 32,
    })
    store.ingest(MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta",
                               records=[older, record]))
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    monkeypatch.setattr("ui.main.get_enrichment_store", lambda: EnrichmentStore(tmp_path / "separate.sqlite3"))
    service = Mock()
    service.read_metadata.return_value = {"rows": [], "provenance": None, "health": {}, "reason": "no_data"}
    monkeypatch.setattr("ui.main.GigamonLivePrecryption", lambda: service)
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    latest = client.get("/api/local/hosts/192.0.2.1?scope=historical").json()
    assert latest["fields"]["ja3"]["value"] is None
    earlier = next(flow for flow in latest["flow_inventory"] if "ja3" in flow["available_fields"])
    selected = client.get("/api/local/hosts/192.0.2.1", params={"flow_id": earlier["flow_id"], "scope": "historical"}).json()
    assert selected["fields"]["ja3"]["value"] == "b" * 32
    assert selected["fields"]["ja3"]["provenance"]["flow_id"] == earlier["flow_id"]
    assert client.get("/api/local/hosts/192.0.2.9", params={"flow_id": earlier["flow_id"], "scope": "historical"}).status_code == 404


@pytest.mark.parametrize("count", [10000, 10001])
def test_host_record_cap_does_not_return_partial_fields(record, tmp_path, monkeypatch, count):
    store = Store(str(tmp_path / "raw.sqlite3"))
    with store.connect() as db:
        db.executemany("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            (str(index), "test", "live", record.src_ip, record.ended_at.isoformat(),
             utc_now().isoformat(), record.model_dump_json(), 1) for index in range(count)
        ))
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    service = Mock()
    service.read_metadata.return_value = {"rows": [], "provenance": None, "health": {}, "reason": "no_data"}
    factory = Mock(return_value=service)
    monkeypatch.setattr("ui.main.GigamonLivePrecryption", factory)
    monkeypatch.setattr("ui.main.get_enrichment_store", lambda: EnrichmentStore(tmp_path / "separate.sqlite3"))
    client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
    response = client.get("/api/local/hosts/192.0.2.1?scope=historical")
    if count == 10001:
        assert response.status_code == 413
        assert "10000" in response.json()["detail"]
        assert "derived" not in response.json()
        factory.assert_not_called()
    else:
        assert response.status_code == 200
        assert response.json()["derived"]["stored_flow_count"]["value"] == 10000


@pytest.mark.parametrize("source", [{"source_kind": "test"}, {"data_source": "demo"}, {"is_simulated": True}])
def test_test_or_simulated_fm_rows_never_become_live(record, tmp_path, source):
    candidate = FMObservation.model_validate(observation(record, ja3_hash="a" * 32, **source))
    assert match_observation(record, [candidate.model_dump()])[0] is None
    with pytest.raises(ValueError, match="cannot be stored as live"):
        EnrichmentStore(tmp_path / "enrichment.sqlite3").save("flow", "live", candidate, {})


@pytest.mark.parametrize("source", [
    {"source_kind": "live", "data_source": "test"},
    {"simulation": False, "is_simulated": True},
])
def test_conflicting_source_markers_are_not_live_evidence(record, source):
    assert match_observation(record, [observation(record, ja3_hash="a" * 32, **source)])[0] is None


def test_enrichment_cannot_share_raw_database(record, tmp_path, monkeypatch):
    from ui.main import get_enrichment_store
    store = Store(str(tmp_path / "raw.sqlite3"))
    monkeypatch.setenv("ETA_ENRICHMENT_DB_PATH", store.path)
    monkeypatch.setattr("ui.main.get_service", lambda: SimpleNamespace(store=store))
    get_enrichment_store.cache_clear()
    with pytest.raises(ValueError, match="must be separate"):
        get_enrichment_store()
    with store.connect() as db:
        assert db.execute("SELECT name FROM sqlite_master WHERE name='enrichment'").fetchone() is None
    get_enrichment_store.cache_clear()
