import json
import sqlite3
from decimal import Decimal

import pytest

import scripts.remove_network_enrichment as migration
from scripts.remove_network_enrichment import clean, main, migrate, parse


def create_database(path):
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE metadata (evidence_id TEXT PRIMARY KEY, source_kind TEXT,
                                   exporter_id TEXT, record_json TEXT, serialized_bytes INTEGER);
            CREATE TABLE investigations (id TEXT PRIMARY KEY, source_kind TEXT, report_json TEXT);
            CREATE TABLE mixed_demo_records (original_evidence_id TEXT PRIMARY KEY,
                original_source_kind TEXT, original_record_json TEXT, mixed_record_json TEXT,
                synthetic_fields_json TEXT);
            CREATE TABLE unrelated (id TEXT, record_json TEXT);
        """)
        record = {
            "evidence_id": "ev", "source_id": "src", "exporter_id": "export",
            "session_id": "session", "src_ip": "192.0.2.1", "name": "unrelated",
            "source_kind": "demo", "dst_country": "US", "dst_asn": 64500,
            "src_instance_name": "secret", "nested": [{"new_destination_asn": True, "tx": 1}],
            "identity_context": {
                "record_source": {"source_kind": "demo", "exporter_id": "export"},
                "flow_tuple": {"src_ip": "192.0.2.1", "dst_port": 443},
                "source": {"ip": {"value": "192.0.2.1", "source": "observed", "status": "observed"},
                           "port": 42, "instance_id": "secret", "identity_mapping": {"mapping_id": "secret"},
                           "geoip": {"country": "US"}},
            },
            "source_identity": {"id": "secret", "name": "secret", "ip": "192.0.2.1",
                                "source_kind": "demo", "evidence_id": "ev"},
            "destination_geo": {"country": "US", "asn": 64500, "provider": "db", "ip": "192.0.2.2"},
            "description": "free text US and instance secret is deliberately retained",
        }
        raw = json.dumps(record, ensure_ascii=False)
        db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?)", ("ev", "demo", "export", raw, len(raw.encode())))
        db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?)", ("keep", "live", "other", '{ "unchanged": "é" }', 999))
        db.execute("INSERT INTO investigations VALUES (?, ?, ?)",
                   ("report", "live", '{"asns":[64500],"evidence_id":"ev","source_kind":"live"}'))
        db.execute("INSERT INTO mixed_demo_records VALUES (?, ?, ?, ?, ?)",
                   ("snap", "live", '{"src_ip_country":"US","source_kind":"live"}',
                    '{"dst_instance_id":"secret","session_id":"s"}',
                    '{"dst_asn":{"status":"synthetic"},"tx_bytes":{"status":"synthetic"}}'))
        db.execute("INSERT INTO unrelated VALUES (?, ?)", ("unrelated", '{"dst_country":"must remain"}'))
    return record


def test_inspect_apply_counts_and_preservation(tmp_path, capsys):
    path = tmp_path / "temporary db.sqlite"
    original = create_database(path)
    before = path.read_bytes()
    assert main([str(path)]) == 0
    inspection = json.loads(capsys.readouterr().out)
    assert path.read_bytes() == before
    assert inspection["mode"] == "inspect" and inspection["validated"] is False
    counts = inspection["tables"]
    assert counts["metadata"]["record_json"] == {"scanned": 2, "changed": 1, "removed_keys": 12}
    assert counts["investigations"]["report_json"] == {"scanned": 1, "changed": 1, "removed_keys": 1}
    for column in ("original_record_json", "mixed_record_json", "synthetic_fields_json"):
        assert counts["mixed_demo_records"][column] == {"scanned": 1, "changed": 1, "removed_keys": 1}
    assert "unrelated" not in counts

    assert main([str(path), "--apply"]) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["validated"] is True and applied["tables"] == counts
    with sqlite3.connect(path) as db:
        kind, exporter, raw, size = db.execute(
            "SELECT source_kind, exporter_id, record_json, serialized_bytes FROM metadata WHERE evidence_id='ev'"
        ).fetchone()
        cleaned = json.loads(raw)
        assert kind == "demo" and exporter == "export" and size == len(raw.encode("utf-8"))
        for key in ("evidence_id", "source_id", "exporter_id", "session_id", "src_ip", "name", "description", "source_kind"):
            assert cleaned[key] == original[key]
        assert cleaned["identity_context"]["record_source"] == original["identity_context"]["record_source"]
        assert cleaned["identity_context"]["flow_tuple"] == original["identity_context"]["flow_tuple"]
        assert cleaned["identity_context"]["source"] == {"ip": {"value": "192.0.2.1", "source": "observed", "status": "observed"}, "port": 42}
        assert cleaned["source_identity"] == {"ip": "192.0.2.1", "source_kind": "demo", "evidence_id": "ev"}
        assert cleaned["destination_geo"] == {"ip": "192.0.2.2"}
        assert cleaned["nested"] == [{"tx": 1}]
        assert db.execute("SELECT record_json, serialized_bytes FROM metadata WHERE evidence_id='keep'").fetchone() == ('{ "unchanged": "é" }', 999)
        assert db.execute("SELECT source_kind, report_json FROM investigations").fetchone() == ("live", '{"evidence_id":"ev","source_kind":"live"}')
        assert db.execute("SELECT original_source_kind FROM mixed_demo_records").fetchone() == ("live",)
        assert db.execute("SELECT record_json FROM unrelated").fetchone() == ('{"dst_country":"must remain"}',)
    second = migrate(path, apply=True)
    assert all(stats["changed"] == 0 for table in second["tables"].values() for stats in table.values())


@pytest.mark.parametrize("bad", ['{', '{"duplicate":1,"duplicate":2}', '{"n":NaN}', None])
def test_bad_json_rolls_back_earlier_updates(tmp_path, bad):
    path = tmp_path / "temporary.sqlite"
    create_database(path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE investigations SET report_json=?", (bad,))
        previous = db.execute("SELECT record_json, serialized_bytes FROM metadata WHERE evidence_id='ev'").fetchone()
    with pytest.raises(ValueError, match="investigations.report_json"):
        migrate(path, apply=True)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT record_json, serialized_bytes FROM metadata WHERE evidence_id='ev'").fetchone() == previous
        assert db.execute("SELECT report_json FROM investigations").fetchone() == (bad,)


def test_snapshot_only_and_exact_decimal_values(tmp_path):
    path = tmp_path / "snapshot.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE mixed_demo_records (original_evidence_id TEXT PRIMARY KEY, original_record_json TEXT, mixed_record_json TEXT, synthetic_fields_json TEXT)")
        raw = '{"dstCountry":"US","number":1.2345678901234567890123456789,"huge":1e9999}'
        db.execute("INSERT INTO mixed_demo_records VALUES (?, ?, ?, ?)", ("e", raw, raw, "{}"))
    result = migrate(path, apply=True)
    assert list(result["tables"]) == ["mixed_demo_records"]
    with sqlite3.connect(path) as db:
        value = parse(db.execute("SELECT original_record_json FROM mixed_demo_records").fetchone()[0])
    assert value == {"number": Decimal("1.2345678901234567890123456789"), "huge": Decimal("1e9999")}


@pytest.mark.parametrize("key", ["asns", "new_destination_asn", "dst_asn_name", "src_ip_geoip_source", "srcInstanceId", "dst-instance-name", "country", "geo-location", "source_identity_id"])
def test_matching_keys_at_depth_without_stripping_unrelated_ids(key):
    result, count = clean({"nested": [{key: "secret", "id": "keep", "name": "keep", "session_id": "s"}]})
    assert result == {"nested": [{"id": "keep", "name": "keep", "session_id": "s"}]}
    assert count == 1


def test_scalar_identity_containers_and_provenance():
    result, count = clean({"source_identity": "secret", "destination_geo": "secret", "identity_context": "secret",
                           "source_kind": "demo", "source_id": "keep"})
    assert result == {"source_kind": "demo", "source_id": "keep"} and count == 3


def test_nested_identity_and_geo_containers_keep_tuple_and_provenance():
    value = {
        "source_identity": {"identity": {"id": "secret", "name": "secret", "source_kind": "demo"},
                            "ip": {"value": "192.0.2.1", "source": "observed", "status": "observed"}},
        "source_geo": {"city": "secret", "latitude": 1, "source_kind": "demo", "src_ip": "192.0.2.1"},
    }
    result, count = clean(value)
    assert count == 4
    assert result == {"source_identity": {"identity": {"source_kind": "demo"}, "ip": value["source_identity"]["ip"]},
                      "source_geo": {"source_kind": "demo", "src_ip": "192.0.2.1"}}


def test_post_update_validation_failure_rolls_back(tmp_path, monkeypatch):
    path = tmp_path / "temporary.sqlite"
    create_database(path)
    with sqlite3.connect(path) as db:
        metadata = db.execute("SELECT * FROM metadata ORDER BY evidence_id").fetchall()
        reports = db.execute("SELECT * FROM investigations").fetchall()
        snapshots = db.execute("SELECT * FROM mixed_demo_records").fetchall()
    real_clean = migration.clean
    root_calls = 0

    def reject_validation(value, context=""):
        nonlocal root_calls
        result, count = real_clean(value, context)
        if isinstance(value, dict) and "identity_context" in value:
            root_calls += 1
            if root_calls == 2:
                count += 1
        return result, count

    monkeypatch.setattr(migration, "clean", reject_validation)
    with pytest.raises(ValueError, match="post-update validation failed"):
        migrate(path, apply=True)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT * FROM metadata ORDER BY evidence_id").fetchall() == metadata
        assert db.execute("SELECT * FROM investigations").fetchall() == reports
        assert db.execute("SELECT * FROM mixed_demo_records").fetchall() == snapshots


def test_missing_unknown_schema_and_trigger_are_rejected(tmp_path):
    missing = tmp_path / "missing.sqlite"
    with pytest.raises(FileNotFoundError):
        migrate(missing, apply=True)
    assert not missing.exists()
    unknown = tmp_path / "unknown.sqlite"
    with sqlite3.connect(unknown) as db:
        db.execute("CREATE TABLE unrelated (data TEXT)")
    with pytest.raises(ValueError, match="no supported tables"):
        migrate(unknown)
    path = tmp_path / "trigger.sqlite"
    create_database(path)
    with sqlite3.connect(path) as db:
        db.execute("CREATE TRIGGER side_effect AFTER UPDATE ON metadata BEGIN DELETE FROM unrelated; END")
    assert migrate(path)["mode"] == "inspect"
    with pytest.raises(ValueError, match="triggers"):
        migrate(path, apply=True)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT count(*) FROM unrelated").fetchone() == (1,)


def test_schema_mismatch_and_duplicate_keys_rollback(tmp_path):
    path = tmp_path / "duplicates.sqlite"
    with sqlite3.connect(path) as db:
        db.executescript("CREATE TABLE metadata (evidence_id TEXT, record_json TEXT, serialized_bytes INTEGER);"
                         "INSERT INTO metadata VALUES ('same', '{\"dst_asn\":1}', 13);"
                         "INSERT INTO metadata VALUES ('same', '{\"dst_asn\":2}', 13);")
    with pytest.raises(ValueError, match="not unique"):
        migrate(path, apply=True)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT record_json FROM metadata ORDER BY record_json").fetchall() == [('{"dst_asn":1}',), ('{"dst_asn":2}',)]
    broken = tmp_path / "broken.sqlite"
    with sqlite3.connect(broken) as db:
        db.execute("CREATE TABLE investigations (id TEXT)")
    with pytest.raises(ValueError, match="missing required columns"):
        migrate(broken)