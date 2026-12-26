import json
import sqlite3

import pytest

from examples.create_mixed_demo_snapshot import create_snapshot, mix_record


def make_source(path):
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE metadata (
            evidence_id TEXT, source_kind TEXT, exporter_id TEXT, ended_at TEXT, record_json TEXT
        )""")
        records = [
            ("live-tls", "live", "amx", "2026-01-03", {
                "record_id": "one", "tls_version": "TLS 1.3", "ja3_hash": "a" * 32,
                "ja3s_hash": None, "tx_bytes": 0,
            }),
            ("live-plain", "live", "amx", "2026-01-02", {
                "record_id": "two", "protocol": "UDP", "dst_port": 443,
            }),
            ("demo", "demo", "mock", "2026-01-04", {
                "record_id": "three", "tls_version": "TLS 1.3",
            }),
        ]
        db.executemany("INSERT INTO metadata VALUES (?, ?, ?, ?, ?)", [
            (evidence, kind, exporter, ended, json.dumps(record))
            for evidence, kind, exporter, ended, record in records
        ])


def test_snapshot_preserves_source_and_marks_only_generated_fields(tmp_path):
    source, output = tmp_path / "source.sqlite", tmp_path / "demo.sqlite"
    make_source(source)
    before = source.read_bytes()
    counts = create_snapshot(source, output, 100)
    assert source.read_bytes() == before
    assert counts["records"] == 2
    assert counts["records_with_synthetic_fields"] == 1
    assert counts["ja3s_hash"] == 1
    with sqlite3.connect(output) as db:
        rows = db.execute("""SELECT original_evidence_id, record_status, original_record_json,
                             mixed_record_json, synthetic_fields_json
                             FROM mixed_demo_records ORDER BY original_evidence_id""").fetchall()
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='metadata'").fetchone()
    plain, tls = rows
    assert plain[0] == "live-plain"
    assert json.loads(plain[2]) == json.loads(plain[3])
    assert json.loads(plain[4]) == {}
    assert tls[0] == "live-tls"
    assert tls[1] == "mixed_demo_not_live_evidence"
    original, mixed, provenance = map(json.loads, tls[2:])
    assert mixed["ja3_hash"] == original["ja3_hash"] == "a" * 32
    assert mixed["tx_bytes"] == original["tx_bytes"] == 0
    assert original["ja3s_hash"] is None and len(mixed["ja3s_hash"]) == 32
    assert provenance["ja3s_hash"]["status"] == "synthetic"
    assert {key for key in mixed if original.get(key) != mixed[key]} == set(provenance)
    assert all(value["status"] == "synthetic" for value in provenance.values())


def test_empty_tls_does_not_infer_fingerprints_and_generation_is_stable():
    assert "ja3_hash" not in mix_record({"protocol": "HTTPS", "ja3_hash": None}, "e")[1]
    source = {"tls_version": "TLS 1.3", "ja3_hash": "", "ja3s_hash": None}
    first, provenance = mix_record(source, "e")
    assert first == mix_record(source, "e")[0]
    assert {"ja3_hash", "ja3s_hash"} <= set(provenance)
    assert source["ja3_hash"] == "" and source["ja3s_hash"] is None


def test_contextual_synthetic_fields_do_not_override_observations():
    source = {
        "protocol": "TCP", "application": "http", "http_host": "real.example",
        "tcp_rtt": "0.01", "tcp_rtt_ms": 10.0, "tcp_flags": "0",
        "started_at": "2026-01-01T00:00:00Z", "ended_at": "2026-01-01T00:00:30Z",
        "src_instance_name": "observed instance", "dst_country": "US",
    }
    mixed, fields = mix_record(source, "e")
    for key, value in source.items():
        if key in {"src_instance_name", "dst_country"}:
            assert key not in mixed and key not in fields
            continue
        assert mixed[key] == value and key not in fields
    assert {"interval_mean", "timing_std_dev", "interval_samples", "http_uri"} <= fields.keys()
    assert mixed["interval_mean"] * mixed["interval_samples"] <= 30
    assert mixed["interval_samples"] == 2
    assert "dns_query_name" not in fields and "tls_version" not in fields
    assert "src_instance_id" not in fields and "dst_asn" not in fields


def test_snapshot_sanitizes_both_records_and_preserves_provenance(tmp_path):
    source, output = tmp_path / "source.sqlite", tmp_path / "demo.sqlite"
    make_source(source)
    record = {
        "record_id": "one", "tls_version": "TLS 1.3", "tx_bytes": 0,
        "src_ip_scope": "private", "dst_asn": 64500,
        "src_ip_geoip_country_db_freshness": "fresh", "dst_country": "SECRET_COUNTRY",
        "src_instance_name": "SECRET_INSTANCE", "dst_instance_mapping_id": "SECRET_MAPPING",
        "simulated_enrichment": {
            "provenance": "fixture", "data_source": "mock", "is_simulated": True,
            "mock_flow_id": "SECRET_MOCK_ID", "src_instance_id": "SECRET_MOCK_INSTANCE",
        },
        "identity_context": {
            "record_source": {"source_kind": "demo", "data_source": "mock"},
            "source": {"instance_name": {"value": "SECRET_NESTED"},
                       "identity_mapping": {"mapping_id": "SECRET_NESTED_MAPPING"},
                       "geoip": {"country": "SECRET_NESTED_COUNTRY"}, "port": 42},
            "simulated_identity_context": {"data_source": "mock", "is_simulated": True,
                                           "dst_instance_name": "SECRET_SIMULATED"},
        },
        "amx_metadata": {"nested": [{"Dst_Asn_Name": "SECRET_ASN", "tcp_flags": "S"},
                                    {"mock_identity": {"name": "SECRET_IDENTITY"}}]},
    }
    with sqlite3.connect(source) as db:
        db.execute("UPDATE metadata SET record_json=? WHERE evidence_id='live-tls'", (json.dumps(record),))
    before = source.read_bytes()
    create_snapshot(source, output, 100)
    assert source.read_bytes() == before
    with sqlite3.connect(output) as db:
        original_raw, mixed_raw, fields_raw = db.execute(
            "SELECT original_record_json, mixed_record_json, synthetic_fields_json "
            "FROM mixed_demo_records WHERE original_evidence_id='live-tls'"
        ).fetchone()
        info = dict(db.execute("SELECT key, value FROM demo_snapshot_info"))
    assert "SECRET_" not in original_raw + mixed_raw + fields_raw
    assert str(source) not in json.dumps(info)
    original, mixed, fields = map(json.loads, (original_raw, mixed_raw, fields_raw))
    assert original["tx_bytes"] == mixed["tx_bytes"] == 0
    assert original["identity_context"]["record_source"] == {"source_kind": "demo", "data_source": "mock"}
    assert original["identity_context"]["source"]["port"] == 42
    assert original["simulated_enrichment"] == {"provenance": "fixture", "data_source": "mock", "is_simulated": True}
    assert original["identity_context"]["simulated_identity_context"] == {"data_source": "mock", "is_simulated": True}
    assert original["amx_metadata"]["nested"][0] == {"tcp_flags": "S"}
    assert "src_ip_scope" not in original and "dst_asn" not in original
    assert set(fields) == {key for key in mixed if original.get(key) != mixed[key]}
    assert all(value["status"] == "synthetic" for value in fields.values())
    assert record["src_instance_name"] == "SECRET_INSTANCE"


def test_mix_record_does_not_mutate_nested_input():
    record = {"nested": [{"dst_country": "secret", "tcp_flags": "S"}]}
    mixed, fields = mix_record(record, "e")
    assert mixed == {"nested": [{"tcp_flags": "S"}]}
    assert record["nested"][0]["dst_country"] == "secret"
    assert fields == {}


@pytest.mark.parametrize("field", [
    "dst_asn", "dst_country", "dst_asn_name", "dst_geoip_source",
    "src_ip_country", "src_ip_asn", "dst_ip_country", "dst_ip_asn",
    "src_ip_scope", "dst_ip_scope", "src_ip_geoip_source", "dst_ip_geoip_source",
    "src_ip_country_status", "dst_ip_asn_status", "dst_ip_geoip_asn_db_build_date",
    "src_ip_geoip_country_db_freshness", "dst_ip_geoip_lookup_at",
    "src_instance_status", "dst_instance_source", "src_instance_observed_at",
    "dst_instance_valid_to", "dst_geo_country", "is_bogon_or_private",
    "srcInstanceId", "dstCountry", "geo-location", "ASN",
])
def test_retired_fields_are_removed_at_every_depth(field):
    mixed, fields = mix_record({field: "sensitive", "nested": [{field: "sensitive", "tx_bytes": 3}]}, "e")
    assert field not in mixed and field not in mixed["nested"][0]
    assert mixed["nested"][0]["tx_bytes"] == 3
    assert fields == {}


def test_reads_uncheckpointed_wal_without_changing_database(tmp_path):
    source, output = tmp_path / "source.sqlite", tmp_path / "demo.sqlite"
    make_source(source)
    with sqlite3.connect(source) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("UPDATE metadata SET record_json=? WHERE evidence_id='live-tls'",
                       (json.dumps({"tx_bytes": 123, "dst_country": "SECRET"}),))
        writer.commit()
        wal = tmp_path / "source.sqlite-wal"
        before, wal_before = source.read_bytes(), wal.read_bytes()
        create_snapshot(source, output, 100)
        assert source.read_bytes() == before and wal.read_bytes() == wal_before
        with sqlite3.connect(output) as db:
            original = json.loads(db.execute(
                "SELECT original_record_json FROM mixed_demo_records WHERE original_evidence_id='live-tls'"
            ).fetchone()[0])
        assert original == {"tx_bytes": 123}


def test_source_connection_refuses_writes(tmp_path, monkeypatch):
    source, output = tmp_path / "source.sqlite", tmp_path / "demo.sqlite"
    make_source(source)
    before = source.read_bytes()
    connect = sqlite3.connect
    source_opened = []

    def checked_connect(database, *args, **kwargs):
        db = connect(database, *args, **kwargs)
        if kwargs.get("uri"):
            assert str(database).endswith("?mode=ro")
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                db.execute("UPDATE metadata SET exporter_id='modified'")
            source_opened.append(True)
        return db

    monkeypatch.setattr(sqlite3, "connect", checked_connect)
    create_snapshot(source, output, 100)
    assert source_opened == [True] and source.read_bytes() == before


def test_failed_snapshot_is_removed_without_touching_source(tmp_path):
    source, output = tmp_path / "source.sqlite", tmp_path / "demo.sqlite"
    make_source(source)
    with sqlite3.connect(source) as db:
        db.execute("UPDATE metadata SET record_json='not JSON' WHERE evidence_id='live-tls'")
    before = source.read_bytes()
    with pytest.raises(ValueError):
        create_snapshot(source, output, 100)
    assert not output.exists() and source.read_bytes() == before


def test_partial_or_unavailable_timing_is_not_fabricated():
    for source in (
        {"interval_mean": 1, "started_at": "2026-01-01T00:00:00Z", "ended_at": "2026-01-01T00:01:00Z"},
        {"duration_unavailable": True, "started_at": "2026-01-01T00:00:00Z", "ended_at": "2026-01-01T00:01:00Z"},
        {"started_at": "bad", "ended_at": "bad"},
    ):
        _, fields = mix_record(source, "e")
        assert not {"interval_mean", "timing_std_dev", "interval_samples"} & fields.keys()


def test_never_overwrites_existing_file_and_honors_limit(tmp_path):
    source, output = tmp_path / "source.sqlite", tmp_path / "demo.sqlite"
    make_source(source)
    with pytest.raises(ValueError, match="separate"):
        create_snapshot(source, source, 1)
    assert create_snapshot(source, output, 1)["records"] == 1
    snapshot = output.read_bytes()
    with pytest.raises(FileExistsError):
        create_snapshot(source, output, 1)
    assert output.read_bytes() == snapshot
    link = tmp_path / "link.sqlite"
    link.symlink_to(output)
    with pytest.raises(FileExistsError):
        create_snapshot(source, link, 1)
    assert output.read_bytes() == snapshot
    dangling = tmp_path / "dangling.sqlite"
    target = tmp_path / "missing.sqlite"
    dangling.symlink_to(target)
    with pytest.raises(FileExistsError):
        create_snapshot(source, dangling, 1)
    assert dangling.is_symlink() and not target.exists()
    with pytest.raises(ValueError, match="positive"):
        create_snapshot(source, tmp_path / "other.sqlite", 0)