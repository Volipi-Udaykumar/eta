import sqlite3
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from eta_engine import MetadataRecord
from eta_live_store import PureLiveStore
from eta_engine import Store
from amx_processor import poll_window
from unittest.mock import Mock, patch
from unittest.mock import patch as mock_patch


class PureLiveStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "pure-live.sqlite3"
        self.store = PureLiveStore(self.path)

    @staticmethod
    def record(name, when, **kwargs):
        values = {
            "record_id": name, "src_ip": "172.20.0.2", "src_port": 40000,
            "dst_ip": "172.21.0.2", "dst_port": 443, "protocol": "TLS",
            "application": "https", "started_at": when,
            "ended_at": when + timedelta(seconds=1), "tx_bytes": 100, "rx_bytes": 50,
            "tls_version": "TLS 1.3", "ja3_hash": "a" * 32,
            "ja3s_hash": "b" * 32,
        }
        values.update(kwargs)
        return MetadataRecord(**values)

    def test_allowlisted_schema_nulls_and_prior_only_baseline(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        points = [self.record(f"real-record-{i}", start + timedelta(minutes=i)) for i in range(6)]
        result = self.store.ingest(points)
        self.assertEqual(result, {"accepted": 6, "skipped_unverified": 0})
        with self.store.connect() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(live_flows)")}
            self.assertEqual(columns, {
                "record_id", "started_at", "ended_at", "src_ip", "src_port", "dst_ip", "dst_port",
                "protocol", "tx_bytes", "rx_bytes", "duration_seconds", "tx_rate", "timing_std_dev",
                "interval_mean", "interval_samples", "peer_count", "encryption_eligible", "tls_version",
            })
            rows = db.execute(
                "SELECT duration_seconds, tx_rate, timing_std_dev, interval_mean, interval_samples "
                "FROM live_flows ORDER BY started_at").fetchall()
            self.assertEqual(rows[0]["duration_seconds"], 1.0)
            self.assertEqual(rows[0]["tx_rate"], 100.0)
            self.assertIsNone(rows[0]["timing_std_dev"])
            self.assertIsNone(rows[0]["interval_mean"])
            self.assertIsNone(rows[0]["interval_samples"])
            baselines = db.execute("SELECT * FROM live_baselines ORDER BY as_of").fetchall()
            self.assertEqual(baselines[0]["prior_record_count"], 0)
            self.assertEqual(baselines[0]["status"], "INSUFFICIENT_HISTORY")
            self.assertIsNone(baselines[0]["prior_destinations_json"])
            self.assertEqual(baselines[-1]["prior_record_count"], 5)
            self.assertEqual(baselines[-1]["status"], "READY")
            self.assertEqual(baselines[-1]["tx_rate_mean"], 100.0)
            baseline_columns = {row["name"] for row in db.execute("PRAGMA table_info(live_baselines)")}
            self.assertNotIn("prior_fingerprints_json", baseline_columns)
            tables = {row["name"] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertEqual(tables, {"live_flows", "live_baselines", "projection_health"})

    def test_only_verified_encryption_is_admitted(self):
        when = datetime.now(timezone.utc)
        unverified = self.record("unverified", when, tls_version=None, ja3_hash=None, ja3s_hash=None)
        accepted = self.store.ingest([unverified])
        self.assertEqual(accepted, {"accepted": 0, "skipped_unverified": 1})
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM live_flows").fetchone()[0], 0)
        verified = self.record("verified", when)
        self.assertEqual(self.store.ingest([verified])["accepted"], 1)

    def test_enrichment_and_simulated_records_never_enter_projection(self):
        when = datetime.now(timezone.utc)
        record = self.record("actual-observation-only", when)
        result = self.store.ingest([record])
        self.assertEqual(result["accepted"], 1)
        with self.store.connect() as db:
            fields = {row["name"] for row in db.execute("PRAGMA table_info(live_flows)")}
            self.assertFalse(any("geo" in name or "asn" in name or "instance" in name
                                 or "enrichment" in name for name in fields))
            stored = db.execute("SELECT * FROM live_flows").fetchone()
            self.assertEqual(stored["record_id"], "actual-observation-only")
            self.assertEqual(stored["encryption_eligible"], 1)
            self.assertNotIn("ja3_hash", fields)
            self.assertNotIn("ja3s_hash", fields)
            self.assertNotIn("tcp_rtt_ms", fields)

    def test_duplicate_record_is_idempotent(self):
        record = self.record("once", datetime.now(timezone.utc))
        self.assertEqual(self.store.ingest([record])["accepted"], 1)
        self.assertEqual(self.store.ingest([record])["accepted"], 0)
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM live_flows").fetchone()[0], 1)

    def test_processor_projects_normalized_amx_observation_only(self):
        body = {
            "generator": "approved-test-ami", "id": "observed-flow", "seq_num": "1",
            "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "src_port": "41000",
            "dst_port": "443", "protocol": "6", "app_name": "https",
            "start_time": "2025:01:01 00:00:40.000", "end_time": "2025:01:01 00:00:50.000",
            "src_bytes": "100", "dst_bytes": "50", "ssl_protocol_version": "TLS 1.3",
        }
        now = datetime(2025, 1, 1, 0, 1, tzinfo=timezone.utc)
        spool = Mock()
        spool.active_window.return_value = (now.timestamp(), [
            ("session", "generation", 1, now.timestamp() - 1, json.dumps(body).encode())])
        source_path = Path(self.tmp.name) / "eta-source.sqlite3"
        source = Store(str(source_path))
        pure_path = Path(self.tmp.name) / "eta-pure-live.sqlite3"
        pure = PureLiveStore(pure_path)
        with patch("amx_processor.live_scope", return_value=None), \
                patch("eta_engine.live_scope", return_value=None):
            result = poll_window(spool, source, now=now.timestamp(), dispatch=lambda *args: None,
                                 pure_live_store=pure)
        self.assertEqual(result["records"], 1)
        with pure.connect() as db:
            flow = db.execute("SELECT * FROM live_flows").fetchone()
            self.assertEqual(flow["src_ip"], "192.0.2.1")
            self.assertEqual(flow["dst_ip"], "192.0.2.2")
            self.assertEqual(flow["tx_bytes"], 100)
            self.assertEqual(flow["rx_bytes"], 50)
            self.assertEqual(flow["tls_version"], "TLS 1.3")
            self.assertIsNone(flow["interval_samples"])
            self.assertEqual(flow["encryption_eligible"], 1)
            names = {row["name"] for row in db.execute("PRAGMA table_info(live_flows)")}
            self.assertFalse(any("geo" in name or "asn" in name or "instance" in name for name in names))
            self.assertFalse({"ja3_hash", "ja3s_hash", "tcp_rtt_ms"} & names)

    def test_removes_legacy_rtt_and_fingerprint_columns(self):
        record = self.record("legacy-columns", datetime.now(timezone.utc))
        self.store.ingest([record])
        with self.store.connect() as db:
            db.execute("ALTER TABLE live_flows ADD COLUMN ja3_hash TEXT")
            db.execute("ALTER TABLE live_flows ADD COLUMN ja3s_hash TEXT")
            db.execute("ALTER TABLE live_flows ADD COLUMN tcp_rtt_ms REAL")
            db.execute("ALTER TABLE live_baselines ADD COLUMN prior_fingerprints_json TEXT")
            db.execute("UPDATE live_flows SET ja3_hash='sensitive-ja3', ja3s_hash='sensitive-ja3s', tcp_rtt_ms=12")
            db.execute("UPDATE live_baselines SET prior_fingerprints_json='sensitive-fingerprints'")

        migrated = PureLiveStore(self.path)
        with migrated.connect() as db:
            flow_columns = {row["name"] for row in db.execute("PRAGMA table_info(live_flows)")}
            baseline_columns = {row["name"] for row in db.execute("PRAGMA table_info(live_baselines)")}
            self.assertFalse({"ja3_hash", "ja3s_hash", "tcp_rtt_ms"} & flow_columns)
            self.assertNotIn("prior_fingerprints_json", baseline_columns)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM live_flows").fetchone()[0], 1)

    def test_refuses_existing_non_projection_database(self):
        other = Path(self.tmp.name) / "unrelated.sqlite3"
        with sqlite3.connect(other) as db:
            db.execute("CREATE TABLE metadata (secret TEXT)")
        with self.assertRaisesRegex(ValueError, "non-projection tables"):
            PureLiveStore(other)

    def test_over_limit_baseline_keeps_baseline_values_null(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        records = [self.record(f"cap-{i}", start + timedelta(seconds=i * 2)) for i in range(4)]
        with mock_patch("eta_live_store.MAX_WINDOW_RECORDS", 2):
            self.store.ingest(records)
        with self.store.connect() as db:
            baseline = db.execute("SELECT * FROM live_baselines WHERE record_id='cap-3'").fetchone()
            self.assertEqual(baseline["status"], "NOT_EVALUATED")
            self.assertIn("exceeds 2 rows", baseline["reason"])
            self.assertIsNone(baseline["prior_destinations_json"])
            self.assertIsNone(baseline["tx_rate_mean"])
            self.assertIsNone(baseline["peer_count"])


if __name__ == "__main__":
    unittest.main()
