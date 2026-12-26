"""Synthetic, offline tests for window indicators and their engine boundary."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import sys
from types import ModuleType
from unittest.mock import Mock

import pytest

import eta_engine
from eta_engine import AnalysisLimitError, MetadataRecord, StoredFlow, analyze
from eta_window_indicators import (
    FixtureRecord,
    FixtureWindow,
    NAMES,
    WindowConfig,
    evaluate_synthetic_windows,
)


START = datetime(2024, 1, 1, tzinfo=timezone.utc)
STEP = timedelta(minutes=1)
SCOPE = ("deployment-a", "workload-a", "TLS", "app-a")
CONFIG = WindowConfig(internal_cidrs=("10.0.0.0/8",))


def make_window(index, count, *, byte_value=100, destinations=None, scope=SCOPE):
    start = START + index * STEP
    destinations = destinations or ("10.0.0.1",)
    records = tuple(
        FixtureRecord(
            evidence_id=f"{index}:{i}",
            session_id=f"session:{index}:{i}",
            timestamp=start + timedelta(seconds=1),
            bytes_observed=byte_value,
            destination=destinations[i % len(destinations)],
        )
        for i in range(count)
    )
    return FixtureWindow(start, start + STEP, scope, True, records)


def baseline():
    # Median 4, MAD 1; multiple feature values also exercise the forest.
    return [make_window(i, 2 + i % 5, byte_value=100 + 10 * (i % 3),
                        destinations=tuple(f"10.0.0.{j + 1}" for j in range(1 + i % 3)))
            for i in range(20)]


def evaluate(history, current, *, config=CONFIG, as_of=None):
    return evaluate_synthetic_windows(history, current, as_of or current.end, config)


def assert_unavailable(results, reason):
    assert set(results) == set(NAMES)
    for result in results.values():
        assert result["status"] == "NOT_EVALUATED"
        assert result["reason"] == reason
        assert result["observed"] is None
        assert result["supporting_records"] == {"baseline": [], "current": []}


@pytest.fixture
def fake_forest(monkeypatch):
    """Keep unrelated checks fast and independent of an installed sklearn."""
    calls = []
    sklearn = ModuleType("sklearn")
    sklearn.__version__ = "test"
    ensemble = ModuleType("sklearn.ensemble")

    class Forest:
        def __init__(self, **kwargs):
            self.call = {"options": kwargs}
            calls.append(self.call)

        def fit(self, features):
            self.call["fit"] = list(features)
            return self

        def score_samples(self, features):
            self.call["score"] = list(features)
            return [-0.5]

    ensemble.IsolationForest = Forest
    sklearn.ensemble = ensemble
    monkeypatch.setitem(sys.modules, "sklearn", sklearn)
    monkeypatch.setitem(sys.modules, "sklearn.ensemble", ensemble)
    return calls


@pytest.mark.parametrize("count,status", [
    (20, "SUSPICIOUS_INDICATOR"),
    (4, "NO_INDICATOR"),
    (0, "NO_INDICATOR"),
])
def test_volume_burst_ordinary_and_quiet_have_nonzero_mad(count, status, fake_forest):
    result = evaluate(baseline(), make_window(20, count))["volume_spike"]
    assert result["status"] == status
    assert result["observed"]["baseline_median"] == 4
    assert result["observed"]["baseline_mad"] == 1
    assert result["observed"]["flow_count"] == count
    assert result["observed"]["robust_z"] == pytest.approx(0.6744897501960817 * (count - 4))


def test_isolation_forest_trains_only_on_historical_features(fake_forest):
    history = baseline()
    current = make_window(20, 7, byte_value=1000,
                          destinations=("10.0.0.1", "10.0.0.99"))
    result = evaluate(history, current)["rare_behavior"]
    call = fake_forest[0]
    assert call["options"] == {"n_estimators": CONFIG.forest_trees, "random_state": CONFIG.forest_seed,
                               "n_jobs": 1, "contamination": "auto"}
    expected_history = [(len(w.records), sum(r.bytes_observed for r in w.records),
                         len({r.destination for r in w.records})) for w in history]
    assert call["fit"] == expected_history
    assert call["score"] == [(7, 7000, 2)]
    assert len(call["fit"]) == len(history)
    assert result["observed"] == {"flow_count": 7, "bytes": 7000, "peer_count": 2,
                                  "score_samples": -0.5}
    assert result["status"] == "NO_INDICATOR"
    assert result["model_version"] == "sklearn-isolation-forest-test"


def test_rare_indicator_uses_configured_score_threshold(fake_forest):
    config = replace(CONFIG, rare_score_threshold=-0.4)
    result = evaluate(baseline(), make_window(20, 4), config=config)["rare_behavior"]
    assert result["observed"]["score_samples"] == -0.5
    assert result["status"] == "SUSPICIOUS_INDICATOR"
    assert result["threshold"]["score_samples_below"] == -0.4


def test_real_isolation_forest_rare_combination_and_repeatability():
    pytest.importorskip("sklearn.ensemble")
    history = baseline()
    ordinary = make_window(20, 4, byte_value=110,
                           destinations=("10.0.0.1", "10.0.0.2"))
    unusual = make_window(20, 30, byte_value=100_000,
                          destinations=tuple(f"10.1.0.{i}" for i in range(1, 31)))
    normal_result = evaluate(history, ordinary)["rare_behavior"]
    rare_result = evaluate(history, unusual)["rare_behavior"]
    repeated = evaluate(history, unusual)["rare_behavior"]
    assert rare_result == repeated
    assert rare_result["observed"]["score_samples"] < normal_result["observed"]["score_samples"]
    for result in (normal_result, rare_result):
        score = result["observed"]["score_samples"]
        assert result["status"] == ("SUSPICIOUS_INDICATOR" if score < CONFIG.rare_score_threshold
                                    else "NO_INDICATOR")
        assert result["threshold"]["seed"] == CONFIG.forest_seed


@pytest.mark.parametrize("destinations,expected", [
    (("10.0.0.1", "10.0.0.2"), []),
    (("8.8.8.8", "203.0.113.1"), []),
    (("10.0.0.1", "10.9.9.9", "8.8.8.8", "10.9.9.9"), ["10.9.9.9"]),
])
def test_new_known_internal_and_external_peers(destinations, expected, fake_forest):
    result = evaluate(baseline(), make_window(20, len(destinations), destinations=destinations))[
        "new_internal_peers"]
    assert result["observed"] == {"new_internal_peers": expected, "new_peer_count": len(expected)}
    assert result["status"] == ("SUSPICIOUS_INDICATOR" if expected else "NO_INDICATOR")
    assert result["reason"] == "investigation_signal_not_lateral_movement"


@pytest.mark.parametrize("field", ["bytes_observed", "destination"])
def test_missing_features_only_disable_dependent_indicators(field, fake_forest):
    current = make_window(20, 4)
    record = replace(current.records[0], **{field: None})
    current = replace(current, records=(record, *current.records[1:]))
    result = evaluate(baseline(), current)
    assert result["volume_spike"]["status"] == "NO_INDICATOR"
    assert result["rare_behavior"]["status"] == "NOT_EVALUATED"
    assert result["rare_behavior"]["reason"] == "missing_or_invalid_features"
    assert not fake_forest
    if field == "destination":
        assert result["new_internal_peers"]["status"] == "NOT_EVALUATED"
        assert result["new_internal_peers"]["reason"] == "internal_cidrs_or_destinations_unavailable"
    else:
        assert result["new_internal_peers"]["status"] == "NO_INDICATOR"


def test_identical_duplicates_are_counted_once_but_conflicts_reject(fake_forest):
    history = baseline()
    current = make_window(20, 4)
    duplicate = current.records[0]
    clean = evaluate(history, current)
    repeated = evaluate(history, replace(current, records=(*current.records, duplicate)))
    assert repeated == clean
    assert repeated["volume_spike"]["observed"]["flow_count"] == 4
    assert repeated["volume_spike"]["supporting_records"]["current"] == sorted(
        r.evidence_id for r in current.records)
    conflicting = replace(duplicate, bytes_observed=duplicate.bytes_observed + 1)
    assert_unavailable(evaluate(history, replace(current, records=(*current.records, conflicting))),
                       "conflicting_duplicate_record")
    other_window = replace(history[0].records[0], evidence_id=duplicate.evidence_id)
    history[0] = replace(history[0], records=(*history[0].records, other_window))
    assert_unavailable(evaluate(history, current), "conflicting_duplicate_record")


@pytest.mark.parametrize("offset", [timedelta(microseconds=-1), STEP, STEP + timedelta(seconds=1)])
@pytest.mark.parametrize("is_current", [False, True])
def test_late_and_out_of_window_records_are_rejected(offset, is_current, fake_forest):
    history = baseline()
    current = make_window(20, 4)
    target = current if is_current else history[0]
    altered = replace(target.records[0], timestamp=target.start + offset)
    target = replace(target, records=(altered, *target.records[1:]))
    if is_current:
        current = target
    else:
        history[0] = target
    assert_unavailable(evaluate(history, current), "invalid_or_late_record")


@pytest.mark.parametrize("target", ["history", "current"])
def test_window_completeness_is_required(target, fake_forest):
    history = baseline()
    current = make_window(20, 4)
    if target == "history":
        history[0] = replace(history[0], complete=False)
    else:
        current = replace(current, complete=False)
    assert_unavailable(evaluate(history, current), "incomplete_or_mismatched_windows")


def test_zero_mad_abstains_instead_of_reporting_no_spike(fake_forest):
    history = [make_window(i, 4) for i in range(20)]
    result = evaluate(history, make_window(20, 20))
    volume = result["volume_spike"]
    assert volume["status"] == "NOT_EVALUATED"
    assert volume["reason"] == "zero_mad"
    assert volume["observed"] == {"flow_count": 20, "baseline_median": 4,
                                  "baseline_mad": 0, "robust_z": None}
    assert result["new_internal_peers"]["status"] == "NO_INDICATOR"


def test_future_windows_and_current_session_cannot_leak_into_baseline(fake_forest):
    history = baseline()
    current = make_window(20, 4)
    assert_unavailable(evaluate(history, current, as_of=current.end - timedelta(microseconds=1)),
                       "current_window_incomplete_or_future")
    # A future baseline window, even if it is otherwise valid, cannot precede current.
    assert_unavailable(evaluate(history[:-1] + [make_window(21, 4)], current),
                       "noncontiguous_or_overlapping_history")
    collision = replace(current.records[0], session_id=history[0].records[0].session_id)
    current = replace(current, records=(collision, *current.records[1:]))
    assert_unavailable(evaluate(history, current), "current_session_in_baseline")
    assert not fake_forest


@pytest.mark.parametrize("index", range(4), ids=["deployment", "workload", "protocol", "application"])
def test_scope_mismatch_cannot_contaminate_history(index, fake_forest):
    history = baseline()
    altered_scope = list(SCOPE)
    altered_scope[index] += "-other"
    history[5] = replace(history[5], scope=tuple(altered_scope))
    assert_unavailable(evaluate(history, make_window(20, 4)), "scope_or_workload_identity_unavailable")
    assert not fake_forest


@pytest.mark.parametrize("scope", [("", *SCOPE[1:]), (SCOPE[0], " ", *SCOPE[2:]), SCOPE[:3]])
def test_missing_scope_identity_is_unavailable(scope, fake_forest):
    assert_unavailable(evaluate(baseline(), replace(make_window(20, 4), scope=scope)),
                       "scope_or_workload_identity_unavailable")


@pytest.mark.parametrize("raw_count", [10_000, 10_001])
def test_raw_history_limit_is_applied_before_deduplication(raw_count, fake_forest):
    history = baseline()
    other_count = sum(len(w.records) for w in history[1:])
    duplicate = history[0].records[0]
    history[0] = replace(history[0], records=(duplicate,) * (raw_count - other_count))
    assert sum(len(w.records) for w in history) == raw_count
    result = evaluate(history, make_window(20, 4))
    if raw_count == 10_001:
        assert_unavailable(result, "scoped_history_or_current_limit_exceeded")
        assert not fake_forest
    else:
        assert result["volume_spike"]["status"] == "NO_INDICATOR"
        assert result["volume_spike"]["sample_count"] == 20
        assert len(result["volume_spike"]["supporting_records"]["baseline"]) == other_count + 1
        assert len(fake_forest[0]["fit"]) == 20


def test_distinct_10000_record_history_is_not_truncated(fake_forest):
    history = [make_window(i, 500) for i in range(20)]
    current = make_window(20, 4)
    result = evaluate(history, current)
    assert result["volume_spike"]["reason"] == "zero_mad"
    assert len(result["volume_spike"]["supporting_records"]["baseline"]) == 10_000
    assert len(fake_forest[0]["fit"]) == 20
    extra = replace(history[0].records[0], evidence_id="extra")
    history[0] = replace(history[0], records=(*history[0].records, extra))
    assert_unavailable(evaluate(history, current), "scoped_history_or_current_limit_exceeded")


def test_configured_record_limit_and_naive_time_fail_closed(fake_forest):
    history = baseline()
    current = make_window(20, 4)
    config = replace(CONFIG, max_records=10)
    assert_unavailable(evaluate(history, current, config=config), "scoped_history_or_current_limit_exceeded")
    history[0] = replace(history[0], start=history[0].start.replace(tzinfo=None))
    assert_unavailable(evaluate(history, current), "timestamp_timezone_missing")


@pytest.mark.parametrize("limit_error,expected_status", [
    (False, "ABSTAIN_INSUFFICIENT_DATA"),
    (True, "NOT_EVALUATED"),
])
def test_engine_trusted_live_flows_remain_unavailable_and_protocol_scoped(
        monkeypatch, limit_error, expected_status):
    monkeypatch.setattr(eta_engine, "live_scope", lambda: None)
    monkeypatch.setenv("ETA_BASELINE_MODE", "hybrid")
    host = "192.0.2.10"
    flows = []
    for protocol in ("HTTPS", "TLS"):
        record = MetadataRecord(
            record_id=protocol, src_ip=host, dst_ip="198.51.100.10", dst_port=443,
            protocol=protocol, application="example", tls_version="TLS 1.3",
            started_at=START, ended_at=START + timedelta(seconds=1), tx_bytes=100, rx_bytes=50,
        )
        flows.append(StoredFlow(
            evidence_id=f"evidence-{protocol}", exporter_id=f"amx-assumed:{protocol}",
            source_kind="live", record=record, serialized_bytes=1, trusted_amx=True,
            amx_session_key=f"session-{protocol}", amx_generation="generation-1",
        ))

    def query(*args, **kwargs):
        if limit_error and kwargs.get("trusted_only"):
            raise AnalysisLimitError("synthetic baseline limit")
        return []

    store = Mock()
    store.flows.side_effect = query
    result = analyze(store, host, "live", START, START + STEP, current_flows=flows)
    assert result.status == expected_status
    assert result.severity == "NONE"
    assert result.total_records == 2
    assert all(flow.trusted_amx for flow in result.evidence)
    by_protocol = {entry["protocol"]: entry for entry in result.protocol_window_indicators}
    assert set(by_protocol) == {"HTTPS", "TLS"}
    assert len(result.protocol_window_indicators) == 2
    for protocol, entry in by_protocol.items():
        assert entry["source_ip"] == host
        assert entry["application"] == "example"
        assert set(entry["indicators"]) == set(NAMES)
        for indicator in entry["indicators"].values():
            assert indicator["status"] == "NOT_EVALUATED"
            assert indicator["reason"] == "collector_missing_replay_resistant_provenance"
            assert indicator["observed"] is None
            assert indicator["supporting_records"] == {
                "baseline": [], "current": [f"evidence-{protocol}"],
            }