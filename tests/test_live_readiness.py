import hashlib
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from scripts import live_readiness as readiness


START = datetime(2025, 1, 1, tzinfo=timezone.utc)
END = datetime(2025, 1, 1, 0, 1, tzinfo=timezone.utc)
WINDOW = (START, END)
HOST = "192.0.2.1"


def stage(port=1234):
    return {"src_ip": HOST, "src_port": port, "dst_ip": "192.0.2.2", "dst_port": 443,
            "transport": "TCP", "start": "2025-01-01T00:00:00Z", "end": "2025-01-01T00:01:00Z",
            "evidence_ref": "owner observation"}


def attestations():
    return {name: {"status": "healthy", "observed_at": "2025-01-01T00:00:30Z",
                   "evidence_ref": name + " observation"}
            for name in ("api", "ui", "processor", "receiver")}


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "storage.sqlite"
        self.spool_path = Path(self.tmp.name) / "spool.sqlite"
        self.body = json.dumps({"generator": "ami", "id": "one", "seq_num": "1"},
                               separators=(",", ":")).encode()
        self.digest = hashlib.sha256(self.body).hexdigest()
        self.key, self.generation = "session", "generation"
        self.exporter = "amx-assumed:" + hashlib.sha256(
            json.dumps([self.key, self.generation], separators=(",", ":")).encode()).hexdigest()[:32]
        self.record = {"record_id": self.digest, "src_ip": HOST, "src_port": 1234,
                       "dst_ip": "192.0.2.2", "dst_port": 443, "protocol": "TLS",
                       "started_at": "2025-01-01T00:00:01Z", "ended_at": "2025-01-01T00:00:10Z",
                       "tx_bytes": 100, "rx_bytes": 10, "ja3_hash": "a" * 32,
                       "ja3s_hash": "b" * 32, "tls_version": "TLS 1.3", "tcp_rtt": "0.01"}
        with sqlite3.connect(self.db_path) as db:
            db.execute("CREATE TABLE metadata (evidence_id TEXT, exporter_id TEXT, source_kind TEXT, "
                       "src_ip TEXT, ended_at TEXT, received_at TEXT, record_json TEXT, serialized_bytes INTEGER)")
            db.execute("CREATE TABLE metadata_sessions (evidence_id TEXT, session_key TEXT, generation TEXT)")
            db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       ("evidence", self.exporter, "live", HOST, "2025-01-01T00:00:10+00:00",
                        "2025-01-01T00:00:20+00:00", json.dumps(self.record), 1))
            db.execute("INSERT INTO metadata_sessions VALUES (?, ?, ?)", ("evidence", self.key, self.generation))
        with sqlite3.connect(self.spool_path) as db:
            db.execute("CREATE TABLE flow_sessions (session_key TEXT, generation TEXT)")
            db.execute("CREATE TABLE flow_records (session_key TEXT, seen REAL, body BLOB)")
            db.execute("CREATE INDEX flow_records_seen ON flow_records(seen)")
            db.execute("INSERT INTO flow_sessions VALUES (?, ?)", (self.key, self.generation))
            db.execute("INSERT INTO flow_records VALUES (?, ?, ?)",
                       (self.key, START.timestamp() + 15, self.body))

    def storage(self):
        store = readiness.ReadOnlyStore(self.db_path)
        try:
            return readiness.storage_snapshot(store, {HOST}, WINDOW, START + timedelta(seconds=30))
        finally:
            store.close()

    def test_counts_coverage_and_independent_delivery(self):
        report, recent = self.storage()
        self.assertEqual(report["total_count"], 1)
        self.assertEqual(report["counts_by_source"], {"live": 1})
        self.assertEqual(report["live_recent_count"], 1)
        self.assertEqual(report["live_recent_by_host"], {HOST: 1})
        self.assertEqual(report["newest_ended_at"], "2025-01-01T00:00:10+00:00")
        self.assertEqual(report["field_coverage"]["ja3s_hash"]["present"], 1)
        spool = readiness.spool_snapshot(self.spool_path, recent, WINDOW)
        self.assertEqual(spool["record_count"], 1)
        self.assertEqual(spool["processor_delivery"]["status"], "MATCHED")
        match = spool["processor_delivery"]["matches"][0]
        self.assertEqual(match["record_id"], self.digest)
        self.assertEqual(match["stored_received_at"], "2025-01-01T00:00:20+00:00")

    def test_missing_field_is_not_credited(self):
        for field in ("ja3_hash", "ja3s_hash", "tls_version", "tcp_rtt", "timing"):
            with self.subTest(field=field):
                record = dict(self.record)
                record.pop(field, None)
                with sqlite3.connect(self.db_path) as db:
                    db.execute("UPDATE metadata SET record_json=?", (json.dumps(record),))
                coverage = self.storage()[0]["field_coverage"][field]
                self.assertEqual((coverage["present"], coverage["missing_or_invalid"]), (0, 1))

    def test_wrong_bytes_timestamp_or_session_never_match(self):
        _, recent = self.storage()
        for column, value in (("body", self.body + b" "), ("seen", START.timestamp() + 25),
                              ("session_key", "another")):
            with self.subTest(column=column):
                with sqlite3.connect(self.spool_path) as db:
                    db.execute(f"UPDATE flow_records SET {column}=?", (value,))
                try:
                    result = readiness.spool_snapshot(self.spool_path, recent, WINDOW)
                    self.assertEqual(result["processor_delivery"]["status"], "UNKNOWN")
                except ValueError as exc:
                    self.assertIn("session identity", str(exc))
                finally:
                    with sqlite3.connect(self.spool_path) as db:
                        db.execute("UPDATE flow_records SET session_key=?, seen=?, body=?",
                                   (self.key, START.timestamp() + 15, self.body))

    def test_non_amx_and_simulated_live_data_fail_closed(self):
        for exporter, record in (("other", self.record),
                                 (self.exporter, {**self.record, "simulated_enrichment": {"x": 1}})):
            with self.subTest(exporter=exporter):
                with sqlite3.connect(self.db_path) as db:
                    db.execute("UPDATE metadata SET exporter_id=?, record_json=?", (exporter, json.dumps(record)))
                report, records = self.storage()
                self.assertIsNone(records)
                self.assertEqual(report["attempt_window_status"], "UNKNOWN")

    def test_spool_simulated_and_invalid_timestamp_fail_closed(self):
        for seen, body in ((START.timestamp() + 15, b'{"simulated_enrichment":{}}'),):
            with self.subTest(seen=seen, body=body):
                with sqlite3.connect(self.spool_path) as db:
                    db.execute("UPDATE flow_records SET seen=?, body=?", (seen, body))
                with self.assertRaises(ValueError):
                    readiness.spool_snapshot(self.spool_path, [], WINDOW)

    def test_caps_fail_without_partial_count(self):
        with sqlite3.connect(self.spool_path) as db:
            db.execute("INSERT INTO flow_records SELECT session_key, seen, body FROM flow_records")
        with patch.object(readiness, "MAX_WINDOW_RECORDS", 1):
            result = readiness.spool_snapshot(self.spool_path, [], WINDOW)
            self.assertEqual(result["record_count"], 2)
            self.assertIn("exceeds 10,000 rows", result["processor_delivery"]["reason"])
        with patch.object(readiness, "MAX_READ_BYTES", 1):
            report, attempted = self.storage()
            self.assertIsNone(attempted)
            self.assertIn("byte limit", report["attempt_window_reason"])
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO metadata SELECT * FROM metadata")
        with patch.object(readiness, "MAX_WINDOW_RECORDS", 1):
            report, attempted = self.storage()
            self.assertEqual(report["total_count"], 2)
            self.assertIsNone(attempted)
            self.assertIn("exceeds 10,000 rows", report["attempt_window_reason"])

    def test_exact_counts_not_limited_by_old_history_and_recent_is_current(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO metadata SELECT evidence_id, exporter_id, 'demo', src_ip, "
                       "'2020-01-01T00:00:00+00:00', received_at, record_json, serialized_bytes "
                       "FROM metadata")
        with sqlite3.connect(self.spool_path) as db:
            db.execute("INSERT INTO flow_records VALUES (?, ?, ?)", (self.key, 1, self.body))
        with patch.object(readiness, "MAX_WINDOW_RECORDS", 1):
            store = readiness.ReadOnlyStore(self.db_path)
            try:
                report, attempted = readiness.storage_snapshot(store, {HOST}, WINDOW, END + timedelta(hours=1))
            finally:
                store.close()
            self.assertEqual(report["total_count"], 2)
            self.assertEqual(report["counts_by_source"], {"demo": 1, "live": 1})
            self.assertEqual(report["live_recent_count"], 0)
            self.assertEqual(report["attempt_window_count"], 1)
            self.assertEqual(report["as_of"], (END + timedelta(hours=1)).isoformat())
            spool = readiness.spool_snapshot(self.spool_path, attempted, WINDOW)
            self.assertEqual(spool["record_count"], 2)
            self.assertEqual(spool["window_record_count"], 1)
            self.assertEqual(spool["processor_delivery"]["status"], "MATCHED")

    def test_large_history_count_is_exact_without_materializing_history(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10001) "
                       "INSERT INTO metadata SELECT 'old-' || i, 'old', 'demo', ?, "
                       "'2020-01-01T00:00:00+00:00', '2020-01-01T00:00:00+00:00', '{}', 2 FROM n",
                       (HOST,))
        with sqlite3.connect(self.spool_path) as db:
            db.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10001) "
                       "INSERT INTO flow_records SELECT ?, 1, ? FROM n", (self.key, self.body))
        report, attempted = self.storage()
        self.assertEqual(report["total_count"], 10002)
        self.assertEqual(report["counts_by_source"]["demo"], 10001)
        spool = readiness.spool_snapshot(self.spool_path, attempted, WINDOW)
        self.assertEqual(spool["record_count"], 10002)
        self.assertEqual(spool["window_record_count"], 1)
        self.assertEqual(spool["processor_delivery"]["status"], "MATCHED")

    def test_aggregate_deadline_does_not_report_partial_count(self):
        store = readiness.ReadOnlyStore(self.db_path)
        try:
            with patch.object(readiness, "monotonic", side_effect=[0, readiness.BASELINE_QUERY_SECONDS + 1]):
                with self.assertRaisesRegex(readiness.AnalysisLimitError, "Aggregate read deadline exceeded"):
                    readiness.aggregate_rows(store.db, "SELECT COUNT(*) FROM metadata")
        finally:
            store.close()

    def test_spool_missing_seen_index_fails_closed(self):
        with sqlite3.connect(self.spool_path) as db:
            db.execute("DROP INDEX flow_records_seen")
        spool = readiness.spool_snapshot(self.spool_path, [], WINDOW)
        self.assertEqual(spool["record_count"], 1)
        self.assertEqual(spool["processor_delivery"]["status"], "UNKNOWN")
        self.assertIn("flow_records_seen", spool["processor_delivery"]["reason"])

    def test_recent_window_handles_z_and_subsecond_boundaries(self):
        self.record["ended_at"] = "2025-01-01T00:00:10Z"
        with sqlite3.connect(self.db_path) as db:
            db.execute("UPDATE metadata SET ended_at=?, record_json=?",
                       (self.record["ended_at"], json.dumps(self.record)))
        store = readiness.ReadOnlyStore(self.db_path)
        try:
            as_of = START + timedelta(seconds=10, microseconds=500000)
            report, attempted = readiness.storage_snapshot(store, {HOST}, WINDOW, as_of)
            self.assertEqual(report["live_recent_count"], 1)
            self.assertEqual(report["newest_ended_at"], "2025-01-01T00:00:10+00:00")
            self.assertEqual(len(attempted), 1)
            report, _ = readiness.storage_snapshot(store, {HOST}, WINDOW, START + timedelta(seconds=10))
            self.assertEqual(report["live_recent_count"], 0)
        finally:
            store.close()

    def test_delivery_needs_stored_record_id_and_window_timestamps(self):
        self.record["record_id"] = "different"
        with sqlite3.connect(self.db_path) as db:
            db.execute("UPDATE metadata SET record_json=?", (json.dumps(self.record),))
        _, recent = self.storage()
        self.assertEqual(readiness.spool_snapshot(self.spool_path, recent, WINDOW)
                         ["processor_delivery"]["status"], "UNKNOWN")
        self.record["record_id"] = self.digest
        with sqlite3.connect(self.db_path) as db:
            db.execute("UPDATE metadata SET record_json=?, received_at=?",
                       (json.dumps(self.record), "2025-01-01T00:01:00+00:00"))
        _, recent = self.storage()
        self.assertEqual(readiness.spool_snapshot(self.spool_path, recent, WINDOW)
                         ["processor_delivery"]["status"], "UNKNOWN")

    def test_missing_snapshot_and_read_only_database(self):
        self.assertEqual(readiness.spool_snapshot(None, [], WINDOW)["status"], "UNKNOWN")
        missing = Path(self.tmp.name) / "missing.sqlite"
        with self.assertRaises(sqlite3.Error):
            readiness.spool_snapshot(missing, [], WINDOW)
        self.assertFalse(missing.exists())
        store = readiness.ReadOnlyStore(self.db_path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                store.db.execute("DELETE FROM metadata")
        finally:
            store.close()


class AttestationTests(unittest.TestCase):
    def test_service_evidence_requires_healthy_time_and_reference(self):
        evidence = attestations()
        evidence["api"].pop("evidence_ref")
        evidence["processor"]["observed_at"] = "2025-01-01T00:01:00Z"
        report = readiness.service_attestations(evidence, START + timedelta(seconds=30))
        self.assertEqual(report["api"]["status"], "UNKNOWN")
        self.assertEqual(report["processor"]["status"], "UNKNOWN")
        self.assertEqual(report["ui"]["status"], "ATTESTED HEALTHY")
        self.assertEqual(readiness.service_attestations({}, END)["receiver"]["status"], "UNKNOWN")
        evidence["receiver"]["status"] = "unhealthy"
        self.assertEqual(readiness.service_attestations(evidence, END)["receiver"]["status"],
                 "ATTESTED UNHEALTHY")
        self.assertEqual(readiness.service_attestations(attestations(), END + timedelta(hours=1))
                 ["ui"]["status"], "UNKNOWN")

    def test_upstream_stages_are_distinct_and_not_inferred(self):
        attempt = stage()
        attempt["raw_amx"] = stage()
        report = readiness.stage_attestations(attempt, WINDOW)
        self.assertTrue(all(value["status"] == "UNKNOWN" for value in report.values()))
        attempt["ami_extraction"] = stage()
        attempt["amx_export"] = stage(port=9999)
        attempt["collector_mapping"] = {**stage(), "raw_field": "ssl_protocol_version"}
        report = readiness.stage_attestations(attempt, WINDOW)
        self.assertEqual(report["ami_extraction"]["status"], "ATTESTED")
        self.assertEqual(report["amx_export"]["status"], "UNKNOWN")
        self.assertEqual(report["collector_mapping"]["status"], "ATTESTED")
        attempt["collector_mapping"]["stored_field"] = "tls_version"
        self.assertEqual(readiness.stage_attestations(attempt, WINDOW)["collector_mapping"]["status"], "ATTESTED")


class ReadinessGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.manifest_path = root / "manifest.json"
        self.evidence_path = root / "services.json"
        self.attempts = []
        self.flows = []
        for index in range(5):
            item = stage(1234 + index)
            fields = {"ja3_hash": "a" * 32, "ja3s_hash": "b" * 32, "tls_version": "TLS 1.3"}
            item["capture"] = {**stage(1234 + index), **fields, "tcp_rtt_ms": 10}
            item["raw_amx"] = stage(1234 + index)
            item["ui"] = {**stage(1234 + index), **fields, "tcp_rtt_ms": 10}
            item["ami_extraction"] = {**stage(1234 + index), "fields": dict(fields)}
            item["amx_export"] = {**stage(1234 + index), "fields": dict(fields)}
            item["collector_mapping"] = {**stage(1234 + index), "fields": {
                field: {"raw_field": readiness.MAPPING_NAMES[field], "stored_field": field,
                        "raw_value": value, "stored_value": value} for field, value in fields.items()}}
            self.attempts.append(item)
            record = readiness.MetadataRecord.model_validate({
                "record_id": f"record-{index}", "src_ip": HOST, "src_port": 1234 + index,
                "dst_ip": "192.0.2.2", "dst_port": 443, "protocol": "TLS",
                "started_at": START.isoformat(), "ended_at": END.isoformat(),
                "tx_bytes": 100, "rx_bytes": 10, "tcp_rtt": "0.01", **fields})
            self.flows.append(SimpleNamespace(record=record, evidence_id=f"evidence-{index}",
                                              amx_session_key=f"session-{index}",
                                              amx_generation="generation", session_error=None))
        self.write_manifest()
        self.evidence_path.write_text(json.dumps(attestations()), encoding="utf-8")
        self.args = SimpleNamespace(start="2025-01-01T00:00:00Z", end="2025-01-01T00:01:00Z",
                                    host=[HOST], manifest=str(self.manifest_path), db="unused",
                                    evidence_snapshot=str(self.evidence_path), spool_snapshot="unused")
        self.store = Mock()
        self.store.raw_window.return_value = self.flows
        self.spool = {"status": "OBSERVED", "record_count": 5,
                      "processor_delivery": {"status": "MATCHED", "matches": [
                          {"evidence_id": flow.evidence_id} for flow in self.flows]}}
        self.fact = {"detection_status": "EVALUATED", "abstention_reasons": [],
                     "abstention_reason_codes": [], "behavioral_deviation_metrics": {}}
        self.analysis = SimpleNamespace(status="EVALUATED", limitations={}, evidence=self.flows,
                                        combined_facts=[self.fact] * 5)

    def write_manifest(self):
        self.manifest_path.write_text(json.dumps({"attempts": self.attempts}), encoding="utf-8")

    def evaluate(self, attempt_error=None, as_of=END):
        def check(attempt, window, hosts, candidates, scope, progress):
            if attempt_error:
                raise ValueError(attempt_error)
            return self.flows[attempt["src_port"] - 1234], {}

        timing = {"group": {"destination_ip": "192.0.2.2", "destination_port": 443,
                            "transport": "TCP", "encrypted": True,
                            "total_intervals": readiness.MIN_TIMING_SAMPLES}}
        with patch.object(readiness, "ReadOnlyStore", return_value=self.store), \
                         patch.object(readiness, "datetime", wraps=datetime) as clock, \
             patch.object(readiness, "storage_snapshot", return_value=({"status": "OBSERVED"}, [])), \
             patch.object(readiness, "spool_snapshot", return_value=self.spool), \
             patch.object(readiness, "check_attempt", side_effect=check), \
             patch.object(readiness, "live_scope", return_value=None), \
             patch.object(readiness, "in_live_scope", return_value=True), \
             patch.object(readiness, "analyze", return_value=self.analysis), \
             patch.object(readiness, "fetch_host_baseline", return_value=Mock(model_dump=Mock(return_value={}))), \
             patch.object(readiness, "protocol_window_facts", return_value=timing):
            clock.now.return_value = as_of
            return readiness.run(self.args)

    def test_ready_requires_all_delivery_and_attestations(self):
        report = self.evaluate()
        self.assertEqual(report["status"], "NOT EVALUATED")
        self.assertTrue(any("caller-attested" in blocker for blocker in report["blockers"]))
        self.spool["processor_delivery"]["matches"].pop()
        report = self.evaluate()
        self.assertEqual(report["status"], "NOT EVALUATED")
        self.assertIn("Attempt 5: spool-to-storage delivery not matched", report["blockers"])

    def test_missing_stage_or_service_blocks_ready(self):
        del self.attempts[0]["ami_extraction"]
        self.write_manifest()
        self.evidence_path.write_text(json.dumps({}), encoding="utf-8")
        report = self.evaluate()
        self.assertEqual(report["status"], "NOT EVALUATED")
        self.assertIn("Attempt 1: ami_extraction unverified", report["blockers"])
        self.assertIn("receiver: service status unknown", report["blockers"])

    def test_generic_stage_claims_do_not_prove_fields(self):
        self.attempts[0]["ami_extraction"].pop("fields")
        self.write_manifest()
        report = self.evaluate()
        self.assertEqual(report["status"], "NOT EVALUATED")
        coverage = report["attempts"][0]["field_coverage"]
        for field in ("ja3_hash", "ja3s_hash", "tls_version", "tcp_rtt_ms", "timing"):
            self.assertEqual(coverage[field]["stages"]["ami_extraction"]["status"], "UNKNOWN")
            self.assertEqual(coverage[field]["first_disappearance"], "UNKNOWN")
        self.assertIn("Attempt 1: ja3_hash unverified at ami_extraction", report["blockers"])

    def test_mismatched_mapping_and_unknown_intermediate_are_not_disappearance(self):
        mapping = self.attempts[0]["collector_mapping"]["fields"]["ja3_hash"]
        mapping["stored_value"] = "c" * 32
        del self.attempts[0]["amx_export"]["fields"]["ja3_hash"]
        self.write_manifest()
        report = self.evaluate()
        path = report["attempts"][0]["field_coverage"]["ja3_hash"]
        self.assertEqual(path["stages"]["amx_export"]["status"], "UNKNOWN")
        self.assertEqual(path["stages"]["collector_mapping"]["reason"], "mapping values differ")
        self.assertEqual(path["first_disappearance"], "UNKNOWN")
        self.assertEqual(report["status"], "NOT EVALUATED")

    def test_explicit_absence_requires_known_prior_stages(self):
        item = self.attempts[0]
        item["amx_export"]["fields"]["ja3_hash"] = {"absent": True}
        coverage = readiness.field_coverage(item, WINDOW, {HOST: self.flows})
        self.assertEqual(coverage["ja3_hash"]["first_disappearance"], "amx_export")
        del item["ami_extraction"]["fields"]["ja3_hash"]
        coverage = readiness.field_coverage(item, WINDOW, {HOST: self.flows})
        self.assertEqual(coverage["ja3_hash"]["first_disappearance"], "UNKNOWN")

    def test_actual_tuple_time_and_field_correlation(self):
        record = self.flows[0].record
        flow = readiness.StoredFlow(evidence_id="evidence-0", exporter_id="amx-assumed:example",
                                    source_kind="live", record=record, serialized_bytes=1,
                                    amx_session_key="session-0", amx_generation="generation")
        item = self.attempts[0]
        item["https_verified"] = True
        item["verification_ref"] = "verified curl result"
        item["raw_amx"] = {**stage(), "record_id": record.record_id,
                           "exporter_id": flow.exporter_id, "ssl_fingerprint_ja3": "a" * 32,
                           "ssl_fingerprint_ja3s": "b" * 32, "ssl_protocol_version": "TLS 1.3",
                           "tcp_rtt": "0.01"}
        item["ui"].update(flow_id=flow.evidence_id, source_kind="live")
        progress = {"stages": {name: "NOT EVALUATED" for name in ("capture", "raw_amx", "storage", "ui")}}
        actual, _ = readiness.check_attempt(item, WINDOW, {HOST}, {HOST: [flow]}, None, progress)
        self.assertEqual(actual.evidence_id, flow.evidence_id)
        item["ui"]["src_port"] += 1
        with self.assertRaisesRegex(ValueError, "ui tuple or time mismatch"):
            readiness.check_attempt(item, WINDOW, {HOST}, {HOST: [flow]}, None, progress)

    def test_explicit_timing_and_rtt_values_retain_refs_and_unknowns(self):
        item = self.attempts[0]
        item["ami_extraction"]["fields"]["tcp_rtt_ms"] = 4.5
        item["ami_extraction"]["fields"]["timing"] = {
            "interval_mean": 1.0, "timing_std_dev": 0.1, "interval_samples": 3}
        coverage = readiness.field_coverage(item, WINDOW, {HOST: self.flows})
        rtt = coverage["tcp_rtt_ms"]["stages"]["ami_extraction"]
        self.assertEqual(rtt["value"], 4.5)
        self.assertEqual(rtt["evidence_ref"], "owner observation")
        self.assertEqual(rtt["tuple"], [HOST, 1234, "192.0.2.2", 443, "TCP"])
        self.assertEqual(rtt["start"], START.isoformat())
        self.assertEqual(coverage["timing"]["stages"]["ami_extraction"]["value"]["interval_samples"], 3)
        self.assertEqual(coverage["timing"]["stages"]["collector_mapping"]["status"], "UNKNOWN")
        self.assertEqual(coverage["tcp_rtt_ms"]["stages"]["amx_export"]["status"], "UNKNOWN")

    def test_old_attempts_and_old_service_observations_cannot_be_ready(self):
        report = self.evaluate(as_of=END + timedelta(hours=1))
        self.assertEqual(report["status"], "NOT EVALUATED")
        self.assertIn("Attempt window is not wholly within the current 15-minute freshness window",
                      report["blockers"])
        self.assertTrue(all(item["status"] == "UNKNOWN" for item in report["service_attestations"].values()))

    def test_unavailable_spool_blocks_ready(self):
        self.spool = {"status": "UNKNOWN", "reason": "Local spool snapshot not supplied"}
        report = self.evaluate()
        self.assertEqual(report["spool"]["processor_delivery"]["status"], "UNKNOWN")
        self.assertIn("Processor delivery not independently matched", report["blockers"])
        self.assertEqual(report["status"], "NOT EVALUATED")

    def test_existing_attempt_and_detector_errors_are_preserved(self):
        message = "ja3_hash differs across stages"
        report = self.evaluate(attempt_error=message)
        self.assertIn("Attempt 1 (attempt): " + message, report["blockers"])
        self.assertEqual(report["attempts"][0]["reason"], message)
        self.fact["detection_status"] = "ABSTAIN_INSUFFICIENT_DATA"
        report = self.evaluate()
        self.assertTrue(any("detector status ABSTAIN_INSUFFICIENT_DATA" in blocker
                            for blocker in report["blockers"]))
        self.assertEqual(report["status"], "NOT EVALUATED")
