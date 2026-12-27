"""Suffix list, live measurement and read-only publication of hunt findings."""
from datetime import timedelta
from types import SimpleNamespace

import pytest

import eta_public_suffix
from eta_hunt import DETECTORS, MAX_PUBLISHED_EVIDENCE, evaluate, summarize
from eta_public_suffix import SuffixListError, load_suffix_list
from test_eta_hunt import (  # noqa: F401 - shared fixtures
    END, HOST, START, config, dns_record, findings, history_records, ingest, offline_environment,
    one, read_rows, record, run_rows, seed_detector, store,
)

PROVENANCE = "collector_missing_replay_resistant_provenance"


@pytest.mark.parametrize("name,expected", [
    ("WwW.example.COM", "example.com"), ("a.b.example.co.uk.", "example.co.uk"),
    ("shop.example.co.in", "example.co.in"), ("example.xyz", "example.xyz"),
    ("a.b.test.ck", "b.test.ck"), ("www.www.ck", "www.ck"), ("test.ck", None),
    ("user.github.io", "user.github.io"), ("github.io", None), ("com", None),
    ("www.食狮.公司.cn", "xn--85x722f.xn--55qx5d.cn"),
    ("www.xn--85x722f.xn--55qx5d.cn", "xn--85x722f.xn--55qx5d.cn"),
    ("host.internal-only", None), (".example.com", None), ("a..com", None),
])
def test_registrable_domains(name, expected):
    assert load_suffix_list().registrable_domain(name) == expected


def test_hosting_suffix_apex_uses_registry_rule():
    assert load_suffix_list().registrable_domain("github.io", private=False) == "github.io"


@pytest.mark.parametrize("content", [
    None, b"", b"com\n", b"// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n", b"\xff"])
def test_unusable_suffix_list_abstains_without_affecting_other_detectors(
        store, config, tmp_path, monkeypatch, content):  # noqa: F811
    path = tmp_path / "list.dat"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setenv("ETA_HUNT_PSL_PATH", str(path))
    with pytest.raises(SuffixListError):
        load_suffix_list()
    seed_detector(store, "dga", True)
    results = run_rows(store, config)
    for name in ("dga", "dns_tunneling"):
        assert one(results, name)["status"] == "NOT_EVALUATED"
        assert one(results, name)["reason"] == "public_suffix_list_unavailable"
        assert one(results, name)["threshold_exceeded"] is None
    assert one(results, "network_discovery")["reason"] == "missing_encrypted_current_observations"


def test_replaced_suffix_list_is_reloaded(tmp_path, monkeypatch):
    path = tmp_path / "list.dat"
    monkeypatch.setenv("ETA_HUNT_PSL_PATH", str(path))
    body = eta_public_suffix.BUNDLED.read_text(encoding="utf-8")
    path.write_text(body, encoding="utf-8")
    first = load_suffix_list()
    path.write_text(body.replace("// ===END ICANN", "zz--example\n// ===END ICANN"), encoding="utf-8")
    assert first.registrable_domain("a.zz--example") is None
    assert load_suffix_list().registrable_domain("a.zz--example") == "a.zz--example"
    assert load_suffix_list().version != first.version


def test_dga_evaluates_suffixes_outside_the_old_subset(store, config):  # noqa: F811
    ingest(store, history_records() + [
        dns_record(f"dns-history-{i}", START - timedelta(minutes=30 - i)) for i in range(3)])
    label = "abcdefghijklmnopqrstuvwxyz0123456789"
    ingest(store, [dns_record(f"dns-{i}", START + timedelta(seconds=20 * i), code="3",
                              query=f"{label}{i}.{suffix}")
                   for i, suffix in enumerate(("xyz", "co.in", "top"))], exporter="current")
    finding = one(run_rows(store, config), "dga")
    assert finding["status"] == "SUSPICIOUS_INDICATOR"
    assert finding["observed"]["distinct_registrable_domains"] == 3
    assert finding["threshold"]["public_suffix_list"] == load_suffix_list().version


def as_live(flows):
    return [flow.model_copy(update={"source_kind": "live"}) for flow in flows]


@pytest.mark.parametrize("suspicious", [True, False])
def test_live_reports_arithmetic_but_never_a_verdict(store, config, suspicious):  # noqa: F811
    seed_detector(store, "data_exfiltration", suspicious)
    current, history = read_rows(store)
    results = evaluate(as_live(current), as_live(history), START, END, config)
    assert {item["status"] for item in results} == {"NOT_EVALUATED"}
    assert {item["reason"] for item in results} == {PROVENANCE}
    transfer = one(results, "data_exfiltration")
    assert transfer["threshold_exceeded"] is suspicious
    # Missing features remain unknown rather than false.
    assert one(results, "dga")["threshold_exceeded"] is None


def test_live_integrity_problem_withholds_arithmetic_and_is_visible(store, config):  # noqa: F811
    seed_detector(store, "data_exfiltration", True)
    current, history = map(as_live, read_rows(store))
    conflict = current[0].model_copy(update={
        "record": current[0].record.model_copy(update={"tx_bytes": 999})})
    for item in evaluate([*current, conflict], history, START, END, config):
        assert item["reason"] == PROVENANCE
        assert "conflicting_duplicate_evidence" in item["limitations"]
        assert item["threshold_exceeded"] is None
        assert item["measurement_reason"] == "conflicting_duplicate_evidence"


def test_live_unverified_encryption_withholds_arithmetic(store, config):  # noqa: F811
    ingest(store, history_records())
    ingest(store, [record("label-only", START, tx_bytes=2_000_000, tls_version=None, ja3s_hash=None,
                          tls_certificate_issuer=None)], exporter="current")
    current, history = map(as_live, read_rows(store))
    item = one(evaluate(current, history, START, END, config), "data_exfiltration")
    assert item["threshold_exceeded"] is None
    assert "unverified_encryption" in item["limitations"]


def test_one_service_with_zero_mad_does_not_disable_multi_stage_elsewhere(store, config):  # noqa: F811
    # The zero-MAD service sorts first, so its findings precede the normal one.
    quiet, normal = "198.51.100.20", "198.51.100.30"
    records = []
    for i, size in enumerate((100, 200, 300)):
        when = START - timedelta(minutes=20) + timedelta(seconds=60 * i)
        records += [record(f"quiet-{i}", when, dst_ip=quiet, tx_bytes=100),
                    record(f"normal-{i}", when, dst_ip=normal, tx_bytes=size)]
    ingest(store, records)
    ingest(store, [record(f"{name}-current-{i}", START + timedelta(seconds=60 * i), dst_ip=dst)
                   for name, dst in (("quiet", quiet), ("normal", normal)) for i in range(4)],
           exporter="current")
    by_service = {item["scope"]["destination_ip"]: item
                  for item in findings(run_rows(store, config), "multi_stage")}
    assert by_service[quiet]["reason"] == "transfer_comparison_unavailable"
    assert by_service[normal]["status"] == "NO_INDICATOR"


def test_rolling_windows_report_occupancy(store, config):  # noqa: F811
    seed_detector(store, "low_slow_exfiltration", True)
    observed = one(run_rows(store, config), "low_slow_exfiltration")["observed"]
    assert observed["5"]["occupied_windows"] == observed["60"]["occupied_windows"] == 3
    assert observed["60"]["possible_windows"] == 168
    assert observed["5"]["possible_windows"] == 168 * 12


def test_summary_counts_and_bounds_evidence(store, config):  # noqa: F811
    seed_detector(store, "data_exfiltration", True)
    results = run_rows(store, config)
    transfer = one(results, "data_exfiltration")
    transfer["supporting_evidence_ids"]["historical"] = [str(i) for i in range(MAX_PUBLISHED_EVIDENCE + 1)]
    summary = {item["detector"]: item for item in summarize(results)}
    assert tuple(summary) == DETECTORS
    item = summary["data_exfiltration"]
    assert (item["findings"], item["measured"], item["threshold_exceeded"]) == (1, 1, 1)
    assert item["status_counts"] == {"SUSPICIOUS_INDICATOR": 1}
    assert item["matches"][0]["evidence_ids_truncated"] is True
    assert len(item["matches"][0]["supporting_evidence_ids"]["historical"]) == MAX_PUBLISHED_EVIDENCE
    assert len(transfer["supporting_evidence_ids"]["historical"]) == MAX_PUBLISHED_EVIDENCE + 1
    assert summary["dga"]["matches"] == [] and summary["dga"]["measured"] == 0
    assert summary["dga"]["unmeasured_reason_counts"] == {"insufficient_dns_history": 1}


def test_read_only_endpoint_is_opt_in_authenticated_and_saves_nothing(store, monkeypatch):  # noqa: F811
    pytest.importorskip("fastapi")
    pytest.importorskip("langchain_core")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from eta_api import make_router, read_only_guard
    from eta_engine import analyze

    seed_detector(store, "data_exfiltration", True)
    service = SimpleNamespace(store=store, context=lambda request: analyze(
        store, request.ip_address, request.source_kind,
        request.as_of - timedelta(minutes=request.window_minutes), request.as_of))
    app = FastAPI()
    app.middleware("http")(read_only_guard)
    app.include_router(make_router(lambda: service))
    client = TestClient(app)
    monkeypatch.setenv("ETA_API_TOKEN", "test-token")
    monkeypatch.setenv("ETA_HUNT_MIN_HISTORY", "3")
    headers = {"Authorization": "Bearer test-token"}
    url = "/api/v2/hunt-observations"
    params = {"ip_address": HOST, "source_kind": "demo", "window_minutes": 120, "as_of": END.isoformat()}
    assert client.get(url, params=params).status_code == 401
    assert client.get(url, params=params, headers=headers).json()["enabled"] is False
    monkeypatch.setenv("ETA_HUNT_OBSERVATION", "1")
    response = client.get(url, params=params, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is True and body["severity_affected"] is False
    assert [item["detector"] for item in body["detectors"]] == list(DETECTORS)
    assert client.get(url, params={**params, "ip_address": "bad"}, headers=headers).status_code == 422
    assert client.get(url, params={**params, "as_of": "2025-01-10T12:00:00"}, headers=headers).status_code == 422
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0
