import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from langchain_core.prompt_values import ChatPromptValue
from langchain_core.runnables import RunnableLambda

from eta_api import make_router
from eta_capture import CaptureStore
from eta_engine import (PLAYBOOKS, AnalysisLimitError, BaselineRawLimitError, MetadataBatch, MetadataRecord, SimulatedEnrichment,
                        Store, StoredFlow, _session_flows, aggregate_host_history, analyze)
from eta_prediction import CoverageNarrative, PredictionError, assess_window, build_coverage_chain
from eta_service import HunterService, InvestigationRequest


class CoverageDetectorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(str(Path(self.directory.name) / "coverage.sqlite"))
        self.start = datetime(2025, 1, 1, 12, 0, tzinfo=timezone.utc)
        self.rag = patch("eta_prediction.retrieve_evidence_playbooks", return_value=PLAYBOOKS[:2])
        self.rag.start()
        self.addCleanup(self.rag.stop)
        self.captures = patch("ui.main.get_capture_store", return_value=CaptureStore(
            str(Path(self.directory.name) / "captures.sqlite3"),
        ))
        self.captures.start()
        self.addCleanup(self.captures.stop)

    def record(self, name, src, when, size, **kwargs):
        values = {
            "record_id": name, "src_ip": src, "dst_ip": "8.8.8.8", "dst_port": 443,
            "protocol": "HTTPS", "started_at": when, "ended_at": when + timedelta(seconds=1),
            "tx_bytes": size, "rx_bytes": 0,
            "ja3_hash": "a" * 32, "ja3s_hash": "b" * 32,
        }
        values.update(kwargs)
        return MetadataRecord(**values)

    def ingest(self, *records, exporter="test"):
        self.store.ingest(MetadataBatch(exporter_id=exporter, source_kind="demo",
                                        counter_mode="delta", records=list(records)))

    def setup_peer_history(self, same_size=False):
        self.ingest(
            self.record("h1", "172.20.0.4", self.start - timedelta(minutes=6), 100),
            self.record("h2", "172.20.0.5", self.start - timedelta(minutes=1),
                        100 if same_size else 110),
            self.record("outside", "172.20.1.9", self.start - timedelta(minutes=14), 1),
        )

    def result(self, **kwargs):
        return analyze(self.store, "172.20.0.3", "demo", self.start,
                       self.start + timedelta(minutes=1), **kwargs)

    def test_complete_peer_history_and_corroboration(self):
        self.setup_peer_history()
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000,
                                dst_asn=999, ja3_hash="c" * 32))
        fact = self.result().combined_facts[0]
        self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_source"], "peer_ipv4_24")
        self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_session_count"], 2)
        self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_span_seconds"], 300)
        self.assertGreater(fact["evidence_confidence_score"], 0.8)
        self.assertTrue(fact["flags"]["extreme_behavioral_deviation"])
        self.assertIsNone(fact["flags"]["new_destination_asn"])
        self.assertTrue(fact["flags"]["ja3_anomaly"])
        self.assertEqual(fact["severity"], "MEDIUM")

    def test_cold_start_abstains_without_computed_indicators(self):
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000))
        analysis = self.result()
        fact = analysis.combined_facts[0]
        self.assertEqual(analysis.status, "ABSTAIN_INSUFFICIENT_DATA")
        self.assertTrue(all(value is None for value in fact["flags"].values()))
        self.assertIsNone(fact["behavioral_deviation_metrics"]["session_bytes"])
        self.assertEqual(analysis.signals, [])

    def test_https_label_is_not_observed_tls(self):
        record = self.record("current", "172.20.0.3", self.start, 100,
                             ja3_hash=None, ja3s_hash=None)
        self.assertEqual(record.encryption_status, "unverified")
        self.assertFalse(record.encrypted)
        self.assertTrue(record.eta_eligible)
        observed = record.model_copy(update={"tls_version": "TLS 1.3"})
        self.assertEqual(observed.encryption_status, "verified")

    def test_simulated_enrichment_cannot_be_submitted_as_live(self):
        point = self.record("simulated", "172.20.0.3", self.start, 100).model_copy(update={
            "simulated_enrichment": SimulatedEnrichment(provenance="simulated_lab", src_instance_name="fixture")
        })
        with self.assertRaises(ValueError):
            MetadataBatch(exporter_id="collector", source_kind="live", counter_mode="delta", records=[point])

    def test_live_optional_fields_and_history_boundary(self):
        base = dict(dst_ip="10.0.0.2", dst_asn=None, ja3_hash=None, ja3s_hash=None, tls_version="TLS 1.3")
        with patch.dict("os.environ", {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/24",
                                          "ETA_LIVE_DESTINATION_IP": "10.0.0.2"}):
            records = [
                self.record("h1", "172.20.0.4", self.start - timedelta(minutes=6), 100, **base),
                self.record("h2", "172.20.0.5", self.start - timedelta(minutes=1), 110, **base),
                self.record("current", "172.20.0.3", self.start, 1000, **base),
            ]
            self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                            counter_mode="delta", records=records))
            fact = analyze(self.store, "172.20.0.3", "live", self.start,
                           self.start + timedelta(minutes=1)).combined_facts[0]
            self.assertEqual(fact["detection_status"], "NOT_EVALUATED")
            self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_status"], "NOT_EVALUATED")
            self.assertIsNone(fact["behavioral_deviation_metrics"]["session_bytes"])
            self.assertLess(fact["evidence_confidence_score"], 0.4)
            self.assertIn("current_flow_provenance_unverified", fact["abstention_reason_codes"])
            self.assertTrue(any("Historical baseline was not evaluated" in reason
                                for reason in fact["abstention_reasons"]))
            self.assertTrue(all(value is None for value in fact["flags"].values()))
            self.assertIsNone(fact["flags"]["new_destination_asn"])
            self.assertIsNone(fact["flags"]["ja3_anomaly"])
            self.assertEqual(fact["severity"], "NONE")
            self.assertNotIn("simulated_enrichment", fact)

    def test_history_under_300_seconds_abstains(self):
        self.ingest(
            self.record("h1", "172.20.0.4", self.start - timedelta(minutes=6), 100),
            self.record("h2", "172.20.0.5", self.start - timedelta(seconds=61), 110),
            self.record("current", "172.20.0.3", self.start, 1000),
        )
        fact = self.result().combined_facts[0]
        self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_span_seconds"], 299)
        self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
        self.assertIn("Historical session starts span less than 300 seconds", fact["abstention_reasons"])

    def test_timezone_offsets_are_normalized_before_history_grouping(self):
        offset = timezone(timedelta(hours=5, minutes=30))
        record = self.record("offset", "172.20.0.4", (self.start - timedelta(minutes=6)).astimezone(offset), 100)
        self.assertEqual(record.started_at, self.start - timedelta(minutes=6))

    def test_boundaries_and_independent_corroboration(self):
        # Historical per-minute counts of two and one make three current sessions
        # an independently measurable timing deviation (z = 3).
        self.start = self.start.replace(minute=30)
        self.setup_peer_history()
        self.ingest(
            self.record("h1-second", "172.20.0.4", self.start - timedelta(minutes=6) + timedelta(seconds=2), 100),
            self.record("current", "172.20.0.3", self.start, 1000, dst_asn=999, ja3_hash="c" * 32),
        )
        for score, status, severity in [
            (0.399999, "ABSTAIN_INSUFFICIENT_DATA", "NONE"),
            (0.4, "EVALUATED", "NONE"),
            (0.8, "EVALUATED", "NONE"),
            (0.800001, "EVALUATED", "MEDIUM"),
        ]:
            with self.subTest(score=score), patch("eta_engine._coverage_confidence", return_value=(score, [])):
                fact = self.result().combined_facts[0]
                self.assertEqual((fact["detection_status"], fact["severity"]), (status, severity))
        self.ingest(self.record("same-context", "172.20.0.3",
                                self.start + timedelta(seconds=2), 1000, dst_asn=999))
        fact = self.result().combined_facts[1]
        self.assertTrue(fact["flags"]["extreme_behavioral_deviation"])
        self.assertIsNone(fact["flags"]["new_destination_asn"])
        self.assertFalse(fact["flags"]["ja3_anomaly"])
        self.assertEqual(fact["severity"], "NONE")
        self.ingest(self.record("three-indicators", "172.20.0.3",
                                self.start + timedelta(seconds=3), 1000, dst_asn=999, ja3_hash="c" * 32))
        fact = self.result().combined_facts[2]
        self.assertTrue(fact["flags"]["extreme_behavioral_deviation"])
        self.assertTrue(fact["flags"]["timing_irregularity"])
        self.assertTrue(fact["flags"]["ja3_anomaly"])
        self.assertIsNone(fact["flags"]["new_destination_asn"])
        self.assertEqual(fact["severity"], "HIGH")

    def test_missing_metadata_and_zero_variance(self):
        self.setup_peer_history(same_size=True)
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000, ja3_hash=None))
        fact = self.result().combined_facts[0]
        self.assertLess(fact["evidence_confidence_score"], 0.8)
        self.assertIn("JA3 unavailable", fact["abstention_reasons"])
        self.assertEqual(fact["behavioral_deviation_metrics"]["session_bytes"]["status"], "zero_variance")
        self.assertIsNone(fact["flags"]["extreme_behavioral_deviation"])
        self.assertNotEqual(fact["severity"], "HIGH")

    def test_long_term_host_precedes_lab_peers_and_current_window(self):
        self.setup_peer_history()
        self.ingest(
            self.record("host-day-one", "172.20.0.3", self.start - timedelta(days=2), 500),
            self.record("host-day-two", "172.20.0.3", self.start - timedelta(days=1), 600),
            self.record("current", "172.20.0.3", self.start, 1000, ja3_hash="c" * 32),
        )
        fact = self.result().combined_facts[0]
        profile = fact["behavioral_deviation_metrics"]
        self.assertEqual(profile["baseline_source"], "host")
        self.assertEqual(profile["baseline_mode"], "rolling_host")
        self.assertEqual(profile["baseline_maturity_seconds"], 86400)
        self.assertEqual(profile["baseline_session_count"], 2)
        self.assertEqual(profile["session_bytes"]["mean"], 550)
        with patch.dict("os.environ", {"ETA_BASELINE_MODE": "lab"}):
            fallback = self.result().combined_facts[0]["behavioral_deviation_metrics"]
        self.assertEqual(fallback["baseline_mode"], "lab_fallback")
        self.assertEqual(fallback["baseline_source"], "peer_ipv4_24")

    def test_exact_session_aggregation_matches_existing_baseline(self):
        for session, when, size in (("one", self.start - timedelta(days=3), 100),
                                    ("two", self.start - timedelta(days=2), 110)):
            records = [self.record(f"{session}-{i}", "172.20.0.3", when + timedelta(seconds=2 * i), size)
                       for i in range(2)]
            self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                            counter_mode="delta", amx_session_key=session,
                                            amx_generation="generation", records=records))
        current = self.record("current", "172.20.0.3", self.start, 1000, ja3_hash="c" * 32)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[current]))
        original = self.store.flows

        def force_aggregate(ip, kind, start, end, **kwargs):
            if end - start > timedelta(days=1):
                raise BaselineRawLimitError("Synthetic raw record cap")
            return original(ip, kind, start, end, **kwargs)

        with patch.dict("os.environ", {"ETA_BASELINE_MODE": "hybrid"}):
            expected = analyze(self.store, current.src_ip, "live", self.start, self.start + timedelta(minutes=1))
            with patch.object(self.store, "flows", side_effect=force_aggregate):
                actual = analyze(self.store, current.src_ip, "live", self.start, self.start + timedelta(minutes=1))
        self.assertEqual(actual.model_dump(mode="json"), expected.model_dump(mode="json"))

    def test_large_complete_baseline_and_raw_boundary(self):
        first = self.start - timedelta(days=3)
        second = self.start - timedelta(days=2)
        template = self.record("template", "172.20.0.3", first, 1)

        def row(index):
            when = first + timedelta(seconds=index) if index < 5000 else second + timedelta(seconds=index - 5000)
            point = template.model_copy(update={
                "record_id": f"history-{index}", "started_at": when,
                "ended_at": when + timedelta(seconds=1), "tx_bytes": 1 if index < 5000 else 2,
            })
            payload = point.model_dump_json()
            return (f"history-{index}", "collector", "live", point.src_ip, point.ended_at.isoformat(),
                    point.ended_at.isoformat(), payload, len(payload.encode("utf-8")))

        with self.store.connect() as db:
            db.executemany("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (row(i) for i in range(10000)))
            db.executemany("INSERT INTO metadata_sessions VALUES (?, ?, ?)",
                           ((f"history-{i}", "first" if i < 5000 else "second", "generation")
                            for i in range(10000)))
            db.executemany("INSERT INTO trusted_amx_records VALUES (?)",
                           ((f"history-{i}",) for i in range(10000)))
        current = self.record("current", "172.20.0.3", self.start, 100000, ja3_hash="c" * 32)
        self.store.ingest_many([MetadataBatch(exporter_id="amx-assumed:current", source_kind="live",
                                              amx_session_key="current", amx_generation="generation",
                                              counter_mode="delta", records=[current])], trusted_amx=True)
        with patch.dict("os.environ", {"ETA_BASELINE_MODE": "hybrid"}), \
                patch("eta_engine.aggregate_host_history", wraps=aggregate_host_history) as aggregate:
            at_limit = analyze(self.store, current.src_ip, "live", self.start, self.start + timedelta(minutes=1))
            aggregate.assert_not_called()
        self.assertEqual(at_limit.combined_facts[0]["behavioral_deviation_metrics"]["baseline_raw_record_count"],
                 10000)
        with self.store.connect() as db:
            db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row(10000))
            db.execute("INSERT INTO metadata_sessions VALUES (?, ?, ?)", ("history-10000", "second", "generation"))
            db.execute("INSERT INTO trusted_amx_records VALUES (?)", ("history-10000",))
        with patch.dict("os.environ", {"ETA_BASELINE_MODE": "hybrid"}), \
                patch("eta_engine.aggregate_host_history", wraps=aggregate_host_history) as aggregate:
            over_limit = analyze(self.store, current.src_ip, "live", self.start,
                                 self.start + timedelta(minutes=1))
            self.assertEqual(over_limit.status, "NOT_EVALUATED")
            self.assertEqual(over_limit.combined_facts[0]["behavioral_deviation_metrics"]["baseline_raw_record_count"],
                             10001)
            aggregate.assert_not_called()

    def test_aggregation_rejects_incomplete_or_unsupported_sessions(self):
        when = self.start - timedelta(days=2)
        records = [self.record("one", "172.20.0.3", when, 100),
                   self.record("two", "172.20.0.3", when + timedelta(seconds=2), 100,
                               dst_port=8443)]
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", amx_session_key="session",
                                        amx_generation="generation", records=records))
        with self.assertRaisesRegex(AnalysisLimitError, "differing non-detail fields.*NOT EVALUATED"):
            aggregate_host_history(self.store, "172.20.0.3", "live",
                                   self.start - timedelta(days=30), self.start, set())
        with patch("eta_engine.baseline_clock", side_effect=[0, 10, 10, 10]):
            with self.assertRaisesRegex(AnalysisLimitError, "timed out.*NOT EVALUATED"):
                aggregate_host_history(self.store, "172.20.0.3", "live",
                                       self.start - timedelta(days=30), self.start, set())
        with patch("eta_engine.MAX_BASELINE_SCAN_RECORDS", 1):
            with self.assertRaisesRegex(AnalysisLimitError, "input budget.*NOT EVALUATED"):
                aggregate_host_history(self.store, "172.20.0.3", "live",
                                       self.start - timedelta(days=30), self.start, set())

        boundary = self.start - timedelta(days=30)
        crossing = self.record("crossing", "172.20.0.4", boundary - timedelta(microseconds=1), 100)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[crossing]))
        with self.assertRaisesRegex(AnalysisLimitError, "cannot be aggregated exactly.*NOT EVALUATED"):
            aggregate_host_history(self.store, "172.20.0.4", "live", boundary, self.start, set())

        uniform = [self.record(f"uniform-{index}", "172.20.0.5", when + timedelta(seconds=index * 2), 100)
                   for index in range(2)]
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", amx_session_key="uniform",
                                        amx_generation="generation", records=uniform))
        with patch("eta_engine.MAX_BASELINE_SUMMARY_BYTES", 1):
            with self.assertRaisesRegex(AnalysisLimitError, "summary size budget.*NOT EVALUATED"):
                aggregate_host_history(self.store, "172.20.0.5", "live",
                                       self.start - timedelta(days=30), self.start, set())

        overlapping = [self.record("overlap-one", "172.20.0.6", when, 100),
                       self.record("overlap-two", "172.20.0.6", when + timedelta(microseconds=500000), 100)]
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", amx_session_key="overlap",
                                        amx_generation="generation", records=overlapping))
        with self.assertRaisesRegex(AnalysisLimitError, "overlapping intervals.*NOT EVALUATED"):
            aggregate_host_history(self.store, "172.20.0.6", "live",
                                   self.start - timedelta(days=30), self.start, set())

    def test_aggregation_matches_session_detail_conflicts_and_nulls(self):
        when = self.start - timedelta(days=3)
        groups = [
            ("conflict", [dict(ja3_hash="a" * 32, cipher_suite="first"),
                          dict(ja3_hash="c" * 32, cipher_suite="second")]),
            ("nulls", [dict(ja3s_hash=None, tls_version=None, cipher_suite="suite"),
                       dict(ja3s_hash="b" * 32, tls_version="TLS 1.3", cipher_suite="suite")]),
            ("all-null", [dict(ja3s_hash=None, cipher_suite="suite"),
                          dict(ja3s_hash=None, cipher_suite="suite")]),
        ]
        for offset, (session, attributes) in enumerate(groups):
            records = [self.record(f"{session}-{i}", "172.20.0.3",
                                   when + timedelta(days=offset, seconds=2 * i), 100 + i, **values)
                       for i, values in enumerate(attributes)]
            self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                            counter_mode="delta", amx_session_key=session,
                                            amx_generation="generation", records=records))
        start = self.start - timedelta(days=30)
        expected = _session_flows(self.store.flows("172.20.0.3", "live", start, self.start))
        actual = aggregate_host_history(self.store, "172.20.0.3", "live", start, self.start, set())
        self.assertEqual([flow.model_dump(mode="json") for flow in sorted(actual, key=lambda f: f.evidence_id)],
                         [flow.model_dump(mode="json") for flow in sorted(expected, key=lambda f: f.evidence_id)])
        by_session = {flow.amx_session_key: flow.record for flow in actual}
        self.assertIsNone(by_session["conflict"].ja3_hash)
        self.assertIsNone(by_session["conflict"].cipher_suite)
        self.assertEqual(by_session["nulls"].ja3s_hash, "b" * 32)
        self.assertEqual(by_session["nulls"].tls_version, "TLS 1.3")
        self.assertIsNone(by_session["all-null"].ja3s_hash)

        current = self.record("current-detail", "172.20.0.3", self.start, 1000, ja3_hash="d" * 32)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[current]))
        original = self.store.flows

        def force_aggregate(ip, kind, start, end, **kwargs):
            if end - start > timedelta(days=1):
                raise BaselineRawLimitError("Synthetic raw record cap")
            return original(ip, kind, start, end, **kwargs)

        for fingerprint_only in (False, True):
            with self.subTest(fingerprint_only=fingerprint_only), \
                    patch.dict("os.environ", {"ETA_BASELINE_MODE": "hybrid"}):
                expected_analysis = analyze(self.store, current.src_ip, "live", self.start,
                                            self.start + timedelta(minutes=1), fingerprint_only=fingerprint_only)
                with patch.object(self.store, "flows", side_effect=force_aggregate):
                    actual_analysis = analyze(self.store, current.src_ip, "live", self.start,
                                              self.start + timedelta(minutes=1), fingerprint_only=fingerprint_only)
                self.assertEqual(actual_analysis.model_dump(mode="json"), expected_analysis.model_dump(mode="json"))

    def test_aggregation_rejects_unvalidated_and_filter_sensitive_details(self):
        when = self.start - timedelta(days=2)
        records = [self.record("unsafe-one", "172.20.0.3", when, 100, ja3_hash=None),
                   self.record("unsafe-two", "172.20.0.3", when + timedelta(seconds=2), 100,
                               ja3_hash="a" * 32)]
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live", counter_mode="delta",
                                        amx_session_key="unsafe", amx_generation="generation", records=records))
        start = self.start - timedelta(days=30)
        with self.assertRaisesRegex(AnalysisLimitError, "differing detail fields.*NOT EVALUATED"):
            aggregate_host_history(self.store, "172.20.0.3", "live", start, self.start, set())

        conflicts = [self.record("filter-one", "172.20.0.5", when, 100,
                                 ja3_hash="a" * 32, ja3s_hash="b" * 32),
                     self.record("filter-two", "172.20.0.5", when + timedelta(seconds=2), 100,
                                 ja3_hash="c" * 32, ja3s_hash="d" * 32)]
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live", counter_mode="delta",
                                        amx_session_key="filter", amx_generation="generation", records=conflicts))
        with self.assertRaisesRegex(AnalysisLimitError, "conflicts change post-aggregation filtering.*NOT EVALUATED"):
            aggregate_host_history(self.store, "172.20.0.5", "live", start, self.start, set())

        # A non-representative row is not guaranteed to have passed ingestion validation.
        valid = [self.record("malformed-one", "172.20.0.4", when, 100),
                 self.record("malformed-two", "172.20.0.4", when + timedelta(seconds=2), 100)]
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live", counter_mode="delta",
                                        amx_session_key="malformed", amx_generation="generation", records=valid))
        with self.store.connect() as db:
            row = db.execute("SELECT evidence_id, record_json FROM metadata WHERE src_ip=? ORDER BY ended_at",
                             ("172.20.0.4",)).fetchone()
        invalid_detail = json.loads(row["record_json"])
        invalid_detail["ja3_hash"] = "not-a-valid-fingerprint"
        invalid_other = json.loads(row["record_json"])
        invalid_other["dst_port"] = "443"
        duplicate = row["record_json"][:-1] + ',"ja3_hash":"' + "c" * 32 + '"}'
        for encoded in (json.dumps(invalid_detail), json.dumps(invalid_other), duplicate):
            with self.subTest(payload=encoded), self.store.connect() as db:
                db.execute("UPDATE metadata SET record_json=?, serialized_bytes=? WHERE evidence_id=?",
                           (encoded, len(encoded.encode("utf-8")), row["evidence_id"]))
            with self.assertRaisesRegex(AnalysisLimitError, "invalid or out-of-window.*NOT EVALUATED"):
                aggregate_host_history(self.store, "172.20.0.4", "live", start, self.start, set())

    def test_aggregation_limits_reject_complete_history_without_truncation(self):
        start = self.start - timedelta(days=30)
        for index in range(3):
            point = self.record(f"limit-{index}", "172.20.0.3", start + timedelta(days=index + 1), 100)
            self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live", counter_mode="delta",
                                            amx_session_key=f"session-{index}", amx_generation="generation",
                                            records=[point]))
        with patch("eta_engine.MAX_WINDOW_RECORDS", 3):
            self.assertEqual(len(aggregate_host_history(self.store, "172.20.0.3", "live", start, self.start, set())), 3)
        with patch("eta_engine.MAX_WINDOW_RECORDS", 2):
            with self.assertRaisesRegex(AnalysisLimitError, "exceeds 2 raw records.*NOT EVALUATED"):
                aggregate_host_history(self.store, "172.20.0.3", "live", start, self.start, set())
        with patch("eta_engine.MAX_BASELINE_SCAN_BYTES", 1):
            with self.assertRaisesRegex(AnalysisLimitError, "input budget.*NOT EVALUATED"):
                aggregate_host_history(self.store, "172.20.0.3", "live", start, self.start, set())
        current = self.record("limit-current", "172.20.0.3", self.start, 1000)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live", counter_mode="delta",
                                        records=[current]))
        original = self.store.flows

        def force_aggregate(ip, kind, start, end, **kwargs):
            if end - start > timedelta(days=1):
                raise BaselineRawLimitError("Synthetic raw record cap")
            return original(ip, kind, start, end, **kwargs)

        with patch("eta_engine.MAX_WINDOW_RECORDS", 2), \
                patch.dict("os.environ", {"ETA_BASELINE_MODE": "hybrid"}), \
                patch.object(self.store, "flows", side_effect=force_aggregate):
            result = analyze(self.store, current.src_ip, "live", self.start,
                             self.start + timedelta(minutes=1))
            self.assertEqual(result.status, "NOT_EVALUATED")
            self.assertEqual(result.baseline.reason_code, "current_flow_provenance_unverified")

    def test_aggregation_actual_session_limit(self):
        start = self.start - timedelta(days=30)
        point = self.record("template-limit", "172.20.0.3", start + timedelta(days=1), 100)

        def row(index):
            payload = point.model_copy(update={"record_id": f"session-limit-{index}"}).model_dump_json()
            return (f"session-limit-{index}", "collector", "live", point.src_ip, point.ended_at.isoformat(),
                    point.ended_at.isoformat(), payload, len(payload.encode("utf-8")))

        with self.store.connect() as db:
            db.executemany("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (row(index) for index in range(10000)))
        # A longer test deadline avoids conflating the session cap with machine speed;
        # production still enforces its original deadline.
        with patch("eta_engine.BASELINE_QUERY_SECONDS", 60):
            self.assertEqual(len(aggregate_host_history(self.store, point.src_ip, "live", start, self.start, set())),
                             10000)
            with self.store.connect() as db:
                db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row(10000))
            with self.assertRaisesRegex(AnalysisLimitError, "exceeds 10000 raw records.*NOT EVALUATED"):
                aggregate_host_history(self.store, point.src_ip, "live", start, self.start, set())

    def test_aggregation_rejects_invalid_session_provenance(self):
        point = self.record("bad-provenance", "172.20.0.3", self.start - timedelta(days=2), 100)
        self.ingest(point)
        with self.store.connect() as db:
            evidence_id = db.execute("SELECT evidence_id FROM metadata WHERE src_ip=?", (point.src_ip,)).fetchone()[0]
            db.execute("INSERT INTO metadata_sessions VALUES (?, ?, ?)", (evidence_id, "session", "generation"))
        with self.assertRaisesRegex(AnalysisLimitError, "invalid or out-of-window.*NOT EVALUATED"):
            aggregate_host_history(self.store, point.src_ip, "demo", self.start - timedelta(days=30),
                                   self.start, set())

    def test_unverified_live_history_is_not_used_for_baseline(self):
        for session, when in (("one", self.start - timedelta(days=3)), ("two", self.start - timedelta(days=2))):
            point = self.record(session, "172.20.0.3", when, 100)
            self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                            counter_mode="delta", amx_session_key=session,
                                            amx_generation="generation", records=[point]))
        current = self.record("current", "172.20.0.3", self.start, 1000, ja3_hash="c" * 32)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[current], amx_session_key="current",
                                        amx_generation="generation"))
        result = analyze(self.store, current.src_ip, "live", self.start,
                         self.start + timedelta(minutes=1))
        self.assertEqual(result.status, "NOT_EVALUATED")
        self.assertEqual(result.baseline.reason_code, "current_flow_provenance_unverified")

    def test_partial_historical_coverage_penalizes_confidence(self):
        self.ingest(
            self.record("h1", "172.20.0.4", self.start - timedelta(minutes=6), 100, ja3_hash=None),
            self.record("h2", "172.20.0.5", self.start - timedelta(minutes=1), 110),
            self.record("current", "172.20.0.3", self.start, 1000, ja3_hash="c" * 32),
        )
        fact = self.result().combined_facts[0]
        self.assertLess(fact["evidence_confidence_score"], 0.8)
        self.assertEqual(fact["severity"], "NONE")
        self.assertIn("JA3 missing from some historical sessions", fact["abstention_reasons"])

    def test_processor_dispatches_only_corroborated_alerts(self):
        from amx_processor import poll_window
        from amx_receiver import FlowSpooler

        spool = FlowSpooler(str(Path(self.directory.name) / "spool.sqlite"))
        history = [
            self.record("h1", "172.20.0.4", self.start - timedelta(minutes=6), 100),
            self.record("h2", "172.20.0.5", self.start - timedelta(minutes=1), 110),
        ]
        self.store.ingest(MetadataBatch(exporter_id="history", source_kind="live",
                                        counter_mode="delta", records=history))
        end = self.start + timedelta(seconds=50)
        payload = {
            "generator": "ami", "id": "current", "seq_num": "1", "src_ip": "172.20.0.3",
            "dst_ip": "8.8.8.8", "src_port": "1234", "dst_port": "443", "protocol": "6",
            "start_time": self.start.strftime("%Y:%m:%d %H:%M:%S.000"),
            "end_time": (self.start + timedelta(seconds=1)).strftime("%Y:%m:%d %H:%M:%S.000"),
            "src_bytes": "1000", "dst_bytes": "0", "ssl_protocol_version": "TLS 1.3",
            "ssl_fingerprint_ja3": "a" * 32, "ssl_fingerprint_ja3s": "b" * 32,
        }
        dispatch = Mock()
        with patch.dict("os.environ", {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/24",
                                      "ETA_LIVE_DESTINATION_IP": "8.8.8.8"}):
            spool.store([payload], seen=end.timestamp() - 1)
            result = poll_window(spool, self.store, now=end.timestamp(), dispatch=dispatch)
            self.assertEqual(result["triggered"], 0)
            dispatch.assert_not_called()
            payload.update(id="new-fingerprint", ssl_fingerprint_ja3="c" * 32)
            spool.store([payload], seen=end.timestamp() - 1)
            result = poll_window(spool, self.store, now=end.timestamp(), dispatch=dispatch)
        self.assertEqual(result["triggered"], 0)
        dispatch.assert_not_called()

    def test_future_and_same_session_do_not_train_baseline(self):
        self.ingest(self.record("old", "172.20.0.3", self.start - timedelta(minutes=6), 100),
                    exporter="amx-assumed:one")
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000),
                    exporter="amx-assumed:one")
        self.ingest(self.record("future", "172.20.0.4", self.start + timedelta(seconds=10), 100))
        fact = self.result().combined_facts[0]
        self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_session_count"], 0)
        self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")

    def test_overlapping_intervals_are_not_summed(self):
        first = self.record("one", "172.20.0.3", self.start, 100,
                            ended_at=self.start + timedelta(seconds=10))
        second = self.record("two", "172.20.0.3", self.start + timedelta(seconds=5), 200)
        flows = [StoredFlow(evidence_id=str(i), exporter_id="amx-assumed:one", source_kind="live",
                            amx_session_key="session", amx_generation="generation",
                            record=record, serialized_bytes=1) for i, record in enumerate((first, second))]
        with self.assertLogs("eta-hunter", level="WARNING"):
            self.assertEqual(_session_flows(flows), [])

    def test_legacy_and_overlapping_groups_are_explicit_abstentions(self):
        first = self.record("one", "172.20.0.3", self.start, 100,
                            ended_at=self.start + timedelta(seconds=10))
        second = self.record("two", "172.20.0.3", self.start + timedelta(seconds=5), 200)
        flows = [StoredFlow(evidence_id=str(i), exporter_id="amx-assumed:one", source_kind="demo",
                            amx_session_key="session", amx_generation="generation",
                            record=record, serialized_bytes=1) for i, record in enumerate((first, second))]
        with self.assertLogs("eta-hunter", level="WARNING"):
            result = self.result(current_flows=flows)
        self.assertEqual(result.eligible_records, 1)
        self.assertEqual(result.combined_facts[0]["abstention_reason_codes"][-1], "overlapping_session_intervals")
        legacy = [flow.model_copy(update={"amx_session_key": None, "amx_generation": None}) for flow in flows]
        result = self.result(current_flows=legacy)
        self.assertEqual(result.combined_facts[0]["abstention_reason_codes"][-1], "missing_session_generation")

    def test_unverified_history_is_not_used_to_inflate_confidence(self):
        self.ingest(self.record("h1", "172.20.0.4", self.start - timedelta(minutes=6), 100,
                                protocol="TCP", ja3s_hash=None),
                    self.record("h2", "172.20.0.5", self.start - timedelta(minutes=1), 110,
                                protocol="TCP", ja3s_hash=None))
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000))
        fact = self.result().combined_facts[0]
        self.assertEqual(fact["behavioral_deviation_metrics"]["baseline_session_count"], 0)
        self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")

    def test_llm_receives_abstention_and_cannot_override_python(self):
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000))
        fact = self.result().combined_facts[0]
        fact["dst_country"] = "SECRET_COUNTRY"
        fact["dst_asn"] = 64500
        fact["amx_metadata"] = {"http_uri": "/sensitive-fixture", "dst_country": "SECRET_COUNTRY"}
        fact["same_host_plaintext_context"] = [{"metadata": {"http_uri": "/sensitive-fixture"}}]
        chain = Mock()
        chain.invoke.return_value = CoverageNarrative(explanation="Insufficient history.")
        with patch("eta_prediction.local_chain", return_value=chain):
            output = assess_window([fact])
        context = json.loads(chain.invoke.call_args.args[0]["context"])
        observed = context["observations"][0]
        self.assertEqual(observed["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
        self.assertEqual(observed["evidence_confidence_score"], fact["evidence_confidence_score"])
        self.assertEqual(observed["behavioral_deviation_metrics"], fact["behavioral_deviation_metrics"])
        self.assertNotIn("dst_country", observed)
        self.assertNotIn("dst_asn", observed)
        self.assertNotIn("new_destination_asn", json.dumps(context))
        self.assertNotIn("SECRET_COUNTRY", json.dumps(context))
        self.assertNotIn("64500", json.dumps(context))
        self.assertNotIn("sensitive-fixture", json.dumps(context))
        self.assertIn("ABSTAIN_INSUFFICIENT_DATA", output["reply"])
        fact["severity"] = "HIGH"
        with self.assertRaises(PredictionError):
            assess_window([fact])

    def test_service_keeps_abstention_after_inconclusive_behavior_assessment(self):
        from eta_behavior import BehaviorAssessment, BehaviorDecision, BehaviorFinding, build_facts

        self.ingest(self.record("current", "172.20.0.3", self.start, 1000))
        service = HunterService(self.store.path)
        request = InvestigationRequest(
            ip_address="172.20.0.3", source_kind="demo", as_of=self.start + timedelta(minutes=1),
            window_minutes=1, use_llm=True,
        )
        analysis = service.context(request)
        behavior = BehaviorAssessment(
            model="test", decision=BehaviorDecision(
                verdict="inconclusive", summary="History is insufficient.",
                findings=[BehaviorFinding(
                    category="Insufficient Evidence", confidence="low",
                    fact_ids=["flow1.tx_rate"], baseline_fact_ids=["baseline.record_count"],
                    playbook_ids=[], rationale="There is insufficient history.",
                    alternative_explanations=["The observation window may be incomplete."],
                    missing_context=["Mature host history"],
                )],
            ),
            fact_catalog=build_facts(analysis), retrieved_playbooks=[],
            tools_used=["fetch_host_baseline", "retrieve_playbooks"],
        )
        with patch.object(service, "assess", return_value=behavior):
            report = service.investigate(request)
        self.assertIsNone(report.is_threat)
        self.assertEqual(report.analysis.status, "ABSTAIN_INSUFFICIENT_DATA")
        self.assertEqual(report.analysis.severity, "NONE")
        self.assertEqual(report.decision_source, "local_math")
        self.assertEqual(report.behavior_status, "assessed")

    def test_api_exposes_nullable_abstention_without_llm(self):
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000))
        service = HunterService(self.store.path)
        app = FastAPI()
        app.include_router(make_router(lambda: service))
        with patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            response = TestClient(app).post(
                "/api/v2/investigate", headers={"Authorization": "Bearer test-token"},
                json={"ip_address": "172.20.0.3", "source_kind": "demo", "window_minutes": 1,
                      "as_of": (self.start + timedelta(minutes=1)).isoformat(), "use_llm": False},
            )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsNone(response.json()["is_threat"])
        self.assertEqual(response.json()["analysis"]["status"], "ABSTAIN_INSUFFICIENT_DATA")

    def test_explanation_prompt_enforces_python_decisions(self):
        prompts = []
        model = Mock()
        def capture(prompt: ChatPromptValue) -> CoverageNarrative:
            prompts.append(prompt.to_string())
            return CoverageNarrative(explanation="Sparse.")
        model.with_structured_output.return_value = RunnableLambda(capture)
        build_coverage_chain(model).invoke({"context": '{"detection_status":"ABSTAIN_INSUFFICIENT_DATA"}'})
        self.assertIn("Do NOT invent threats", prompts[0])
        self.assertIn("Python alone decides", prompts[0])
        self.assertIn("Do NOT mention JSON, arrays, objects", prompts[0])
        self.assertIn("window-wide summary", prompts[0])
        self.assertIn("does not mean the records were discarded", prompts[0])
        self.assertIn("ABSTAIN_INSUFFICIENT_DATA", prompts[0])

    def test_window_summary_includes_flows_beyond_detailed_examples(self):
        self.setup_peer_history()
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000, ja3_hash="c" * 32))
        evaluated = self.result().combined_facts[0]
        abstained = deepcopy(evaluated)
        abstained.update(
            evidence_confidence_score=0.3, detection_status="ABSTAIN_INSUFFICIENT_DATA", severity="NONE",
            flags={key: None for key in evaluated["flags"]}, abstention_reasons=["JA3 unavailable"],
        )
        chain = Mock()
        chain.invoke.return_value = CoverageNarrative(explanation="Review evaluated activity.")
        cases = [
            ([abstained] * 12 + [evaluated], 12, 1),
            ([evaluated] * 12 + [abstained], 1, 12),
        ]
        for facts, abstention_count, evaluated_count in cases:
            with self.subTest(abstention_count=abstention_count), patch(
                "eta_prediction.local_chain", return_value=chain
            ):
                output = assess_window(facts)
                raw_context = chain.invoke.call_args.args[0]["context"]
                self.assertLessEqual(len(raw_context.encode("utf-8")), 6000)
                context = json.loads(raw_context)
                summary = context["window_summary"]
                self.assertEqual(summary["abstained_flows"], abstention_count)
                self.assertEqual(summary["evaluated_flows"], evaluated_count)
                self.assertEqual(summary["abstention_reasons"]["JA3 unavailable"], abstention_count)
                self.assertGreaterEqual(context["detailed_observations_omitted"], 1)
                self.assertEqual(len(context["observations"]) + context["detailed_observations_omitted"], 13)
                group = summary["evaluated_indicator_groups"][0]
                self.assertEqual((group["severity"], group["flow_count"]), ("MEDIUM", evaluated_count))
                self.assertIn("extreme_behavioral_deviation", group["triggered_indicators"])
                self.assertIn("ja3_anomaly", group["triggered_indicators"])
                self.assertNotIn("new_destination_asn", group["triggered_indicators"])
                self.assertIn(f"{abstention_count} ABSTAIN_INSUFFICIENT_DATA", output["reply"])

    def test_model_format_descriptions_are_retried_then_rejected(self):
        self.ingest(self.record("current", "172.20.0.3", self.start, 1000))
        fact = self.result().combined_facts[0]
        chain = Mock()
        chain.invoke.side_effect = [
            CoverageNarrative(explanation="The JSON object contains traffic."),
            CoverageNarrative(explanation="The flow was not assessed due to insufficient history."),
        ]
        with patch("eta_prediction.local_chain", return_value=chain):
            output = assess_window([fact])
        self.assertEqual(chain.invoke.call_count, 2)
        self.assertIn("insufficient history", output["reply"])
        chain.invoke.side_effect = [
            CoverageNarrative(explanation="The JSON object contains traffic."),
            CoverageNarrative(explanation="The array describes traffic."),
        ]
        with patch("eta_prediction.local_chain", return_value=chain), self.assertRaises(PredictionError):
            assess_window([fact])

    def test_inventory_exposes_real_latest_flow_and_window_totals(self):
        from ui.main import app

        self.ingest(
            self.record("first", "172.20.0.3", self.start, 100, rx_bytes=30,
                        tcp_rtt="0.000330", tcp_flags="12", cipher_suite="TLS_TEST"),
            self.record("latest", "172.20.0.3", self.start + timedelta(seconds=2), 200,
                        rx_bytes=50, tcp_rtt="0.000500", tcp_flags="0x1f", ja3_hash="c" * 32),
        )
        service = HunterService(self.store.path)
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=self.start + timedelta(minutes=1)), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            client = TestClient(app)
            self.assertEqual(client.get("/api/inventory?source_kind=demo").status_code, 401)
            response = client.get("/api/inventory?source_kind=demo",
                                  headers={"Authorization": "Bearer test-token"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        host = body["hosts"][0]
        self.assertEqual((host["tx"], host["rx"], host["flow_count"]), (300, 80, 2))
        self.assertEqual((host["rtt"], host["flags"], host["ja3"]), (0.5, 31, "c" * 32))
        self.assertIsNone(host["cipher"])
        self.assertEqual(host["abstained_count"], 2)
        self.assertEqual(host["latest_flow_status"], "ABSTAIN_INSUFFICIENT_DATA")
        self.assertEqual(host["session_started_at"], (self.start + timedelta(seconds=2)).isoformat())
        self.assertEqual(host["session_ended_at"], (self.start + timedelta(seconds=3)).isoformat())
        self.assertTrue(all(value is None for value in host["indicators"].values()))
        self.assertEqual(body["summary"], {
            "delivered_records": None, "stored_records": 2, "eligible_sessions": 2,
            "evaluated_sessions": 0, "abstained_sessions": 2,
            "not_evaluated_sessions": 0,
            "indicator_sessions": 0, "indicator_hosts": 0,
        })

    def test_inventory_separates_live_from_demo_and_reports_poller_health(self):
        from ui.main import app

        live = self.record("live", "172.20.0.3", self.start, 100, ja3s_hash=None, ja3_hash=None,
                   dst_asn=64500, dst_country="SECRET_COUNTRY")
        demo = self.record("demo", "172.20.0.4", self.start, 200)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[live]))
        self.ingest(demo)
        service = HunterService(self.store.path)
        end = self.start + timedelta(minutes=1)
        with patch("eta_engine.utc_now", return_value=end):
            service.store.record_processor_health(True, 30, "ssh")
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=end), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            client = TestClient(app)
            headers = {"Authorization": "Bearer test-token"}
            body = client.get("/api/inventory?source_kind=live", headers=headers).json()
            self.assertEqual(client.get("/api/inventory", headers=headers).json()["source_kind"], "live")
            self.assertEqual(body["stored_records_in_event_window"], 1)
            self.assertEqual(body["flow_records_shown"], 1)
            self.assertFalse(body["flow_records_truncated"])
            flow = body["flow_records"][0]
            self.assertEqual((flow["src_ip"], flow["dst_ip"]), ("172.20.0.3", "8.8.8.8"))
            self.assertNotIn("source_geo", flow)
            self.assertNotIn("destination_geo", flow)
            self.assertNotIn("SECRET_COUNTRY", json.dumps(body))
            self.assertNotIn("64500", json.dumps(body))
            self.assertEqual(body["poller_health"]["status"], "reachable")
            self.assertEqual(body["collector_health"], "unknown")
            self.assertEqual(len(body["hosts"]), 1)
            host = body["hosts"][0]
            self.assertIsNone(host["hostname"])
            for field in ("src_ip_scope", "src_ip_country", "src_ip_asn", "dst_ip_scope",
                          "dst_ip_country", "dst_ip_asn", "dst_ip_geoip_source"):
                self.assertNotIn(field, host)
            self.assertEqual(host["encryption_status"], "unverified")
            self.assertEqual(host["flow_count"], host["evaluated_count"] + host["abstained_count"]
                             + host["not_evaluated_count"])
            self.assertEqual(host["baseline_status"], "NOT_EVALUATED")
            empty = client.get("/api/inventory?source_kind=live&time_window_minutes=1", headers=headers).json()
            self.assertEqual(empty["source_kind"], "live")
            demo_body = client.get("/api/inventory?source_kind=demo", headers=headers).json()
            self.assertEqual(demo_body["hosts"][0]["source_kind"], "demo")
            self.assertIsNone(demo_body["hosts"][0]["hostname"])
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=end + timedelta(minutes=3)), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            stale = TestClient(app).get("/api/inventory?source_kind=live",
                                        headers={"Authorization": "Bearer test-token"}).json()
            empty = TestClient(app).get("/api/inventory?source_kind=live&time_window_minutes=1",
                                        headers={"Authorization": "Bearer test-token"}).json()
        self.assertEqual(stale["poller_health"]["status"], "stale")
        self.assertEqual((empty["stored_records_in_event_window"], empty["hosts"]), (0, []))

    def test_auth_poll_health_and_live_receipt_are_independent(self):
        from ui.main import app

        live = self.record("live-old", "172.20.0.3", self.start, 100)
        demo = self.record("demo", "172.20.0.4", self.start, 200)
        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[live]))
        self.ingest(demo)
        end = self.start + timedelta(hours=1)
        with self.store.connect() as db:
            db.execute("UPDATE metadata SET received_at=? WHERE source_kind='live'", (end.isoformat(),))
        service = HunterService(self.store.path)
        with patch("eta_engine.utc_now", return_value=end):
            service.store.record_processor_health(False, 30, "ssh")
        headers = {"Authorization": "Bearer sentinel-ui-token"}
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=end), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "sentinel-ui-token"}):
            client = TestClient(app)
            for path in ("/api/inventory?source_kind=live", "/api/live/flows"):
                self.assertEqual(client.get(path).status_code, 401)
                self.assertEqual(client.get(path, headers={"Authorization": "Bearer wrong"}).status_code, 401)
            inventory = client.get("/api/inventory?source_kind=live", headers=headers).json()
            sample = client.get("/api/live/flows", headers=headers).json()
            self.assertEqual(inventory["stored_records_in_event_window"], 0)
            self.assertEqual(inventory["last_received_at"], end.isoformat())
            self.assertEqual(inventory["poller_health"]["status"], "error")
            self.assertFalse(inventory["poller_health"]["last_poll_succeeded"])
            self.assertIn("processor logs", inventory["poller_health"]["message"])
            self.assertEqual(sample["last_received_at"], end.isoformat())
            self.assertEqual(sample["poller_health"]["status"], "error")
            self.assertEqual([flow["record_id"] for flow in sample["flow_records"]], ["live-old"])
            self.assertNotIn("sentinel-ui-token", json.dumps(sample))
            self.assertNotIn("sentinel-ui-token", json.dumps(inventory))
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=end + timedelta(minutes=3)), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "sentinel-ui-token"}):
            stale = TestClient(app).get("/api/live/flows", headers=headers).json()
        self.assertEqual(stale["poller_health"]["status"], "stale")
        self.assertFalse(stale["poller_health"]["last_poll_succeeded"])
        self.assertEqual(stale["last_received_at"], end.isoformat())
    def test_live_inventory_remains_visible_on_poll_failure_and_limit_has_no_verdict(self):
        from ui.main import app

        self.store.ingest(MetadataBatch(exporter_id="collector", source_kind="live",
                                        counter_mode="delta", records=[
                                            self.record(str(i), "172.20.0.3", self.start, 100)
                                            for i in range(3)
                                        ]))
        end = self.start + timedelta(minutes=1)
        with patch("eta_engine.utc_now", return_value=end):
            self.store.record_processor_health(False, 30, "ssh")
        service = HunterService(self.store.path)
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=end), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            client = TestClient(app, headers={"Authorization": "Bearer test-token"})
            body = client.get("/api/inventory?source_kind=live").json()
            self.assertEqual(body["poller_health"]["status"], "error")
            self.assertEqual(len(body["flow_records"]), 3)
            with patch("eta_engine.MAX_WINDOW_RECORDS", 2):
                limited = client.get("/api/inventory?source_kind=live")
            self.assertEqual(limited.status_code, 413)
            self.assertIn("No partial verdict", limited.json()["detail"])
            sample = client.get("/api/live/flows?limit=2").json()
            self.assertEqual(sample["poller_health"]["status"], "error")
            self.assertEqual(sample["analysis_status"], "not_evaluated")
            self.assertTrue(sample["flow_records_truncated"])
            self.assertEqual(len(sample["flow_records"]), 2)
            self.assertTrue(all(flow["analysis_status"] == "not_evaluated"
                                for flow in sample["flow_records"]))

    def test_actual_live_record_limit_does_not_return_partial_verdict(self):
        from ui.main import app

        point = self.record("limit", "172.20.0.3", self.start, 100)
        end = self.start + timedelta(minutes=1)
        payload = point.model_dump_json()
        def row(index):
            return (f"limit-{index}", "collector", "live", point.src_ip,
                    point.ended_at.isoformat(), end.isoformat(), payload, len(payload))

        with self.store.connect() as db:
            db.executemany("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (row(i) for i in range(10000)))
        self.assertEqual(len(self.store.flows(point.src_ip, "live", self.start, end)), 10000)
        with self.store.connect() as db:
            db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row(10000))
        with patch("ui.main.get_service", return_value=HunterService(self.store.path)), \
                patch("ui.main.utc_now", return_value=end), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            client = TestClient(app, headers={"Authorization": "Bearer test-token"})
            response = client.get("/api/inventory?source_kind=live")
            self.assertEqual(response.status_code, 413)
            self.assertIn("No partial verdict", response.json()["detail"])
            sample = client.get("/api/live/flows?limit=50").json()
            self.assertEqual(sample["flow_records_shown"], 50)
            self.assertTrue(sample["flow_records_truncated"])
            self.assertEqual(sample["analysis_status"], "not_evaluated")
            self.assertTrue(all(flow["analysis_status"] == "not_evaluated"
                                for flow in sample["flow_records"]))

    def test_inventory_summary_reconciles_evaluated_and_abstained_sessions(self):
        from ui.main import app

        self.setup_peer_history()
        self.ingest(
            self.record("evaluated", "172.20.0.3", self.start, 1000, ja3_hash="c" * 32),
            self.record("unknown", "172.20.0.6", self.start, 100,
                        application="Classification-unknown"),
        )
        service = HunterService(self.store.path)
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=self.start + timedelta(minutes=1)), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            body = TestClient(app).get(
                "/api/inventory?source_kind=demo&time_window_minutes=1",
                headers={"Authorization": "Bearer test-token"},
            ).json()
        summary = body["summary"]
        self.assertEqual(summary["stored_records"], 2)
        self.assertIsNone(summary["delivered_records"])
        self.assertEqual(summary["eligible_sessions"], 2)
        self.assertEqual(summary["evaluated_sessions"], 1)
        self.assertEqual(summary["abstained_sessions"], 1)
        self.assertEqual(summary["indicator_sessions"], 1)
        self.assertEqual(summary["indicator_hosts"], 1)

    def test_inventory_does_not_invent_invalid_session_timestamps(self):
        from ui.main import app

        point = self.record("legacy", "172.20.0.3", self.start, 100)
        self.store.ingest(MetadataBatch(exporter_id="amx-assumed:legacy", source_kind="live",
                                        counter_mode="delta", records=[point]))
        service = HunterService(self.store.path)
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.utc_now", return_value=self.start + timedelta(minutes=1)), \
                patch("eta_engine.live_scope", return_value=None), \
                patch.dict("os.environ", {"ETA_API_TOKEN": "test-token"}):
            body = TestClient(app).get(
                "/api/inventory?time_window_minutes=1",
                headers={"Authorization": "Bearer test-token"},
            ).json()
        host = body["hosts"][0]
        self.assertIn("missing_session_generation", host["abstention_reason_codes"])
        self.assertIsNone(host["session_started_at"])
        self.assertIsNone(host["session_ended_at"])

    def test_precrypt_is_authenticated_and_clearly_simulated(self):
        from ui.main import app

        with patch.dict("os.environ", {
            "ETA_API_TOKEN": "test-token", "ETA_PRECRYPT_DEMO_TOKEN": "demo-value",
            "HACKATHON_DEMO_MODE": "true",
            "ETA_READ_ONLY": "false",
        }, clear=True):
            client = TestClient(app)
            request = {"ip_address": "172.20.0.3", "auth_token": "demo-value"}
            self.assertEqual(client.post("/api/precrypt", json=request).status_code, 401)
            headers = {"Authorization": "Bearer test-token"}
            self.assertEqual(client.post("/api/precrypt", headers=headers,
                                         json={**request, "ip_address": "invalid"}).status_code, 422)
            self.assertEqual(client.post("/api/precrypt", headers=headers,
                                         json={**request, "auth_token": ""}).status_code, 422)
            self.assertEqual(client.post("/api/precrypt", headers=headers,
                                         json={**request, "auth_token": "wrong-token"}).status_code, 403)
            response = client.post("/api/precrypt", headers=headers, json=request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        body = response.json()
        self.assertTrue(body["simulation"])
        self.assertIn("verified locally", body["authorization"])
        self.assertEqual((body["pid"], body["process_name"]), (4012, "python3"))
        self.assertEqual(body["plaintext_payload"],
                         'POST /api/v1/telemetry_update HTTP/1.1\nHost: 10.0.1.254\n'
                         'User-Agent: python-requests/2.25.1\nContent-Type: application/json\n\n'
                         '{"cmd": "whoami", "response": "root\\n", "exfil_data": "shadow_hash_dump_start..."}')
        self.assertNotIn("demo-value", response.text)

    def test_precryption_service_requires_authentication_and_target_activation(self):
        from fm_precryption_service import GigamonFMPrecryption

        service = GigamonFMPrecryption()
        with self.assertRaises(RuntimeError):
            service.enable_ebpf_precryption("172.20.0.3")
        with self.assertRaises(ValueError):
            service.authenticate("demo", "")
        service.authenticate("demo", "demo-password")
        with self.assertRaises(RuntimeError):
            service.extract_plaintext_payload("172.20.0.3")
        service.enable_ebpf_precryption("192.0.2.1")
        with self.assertRaises(RuntimeError):
            service.extract_plaintext_payload("172.20.0.3")
        result = service.extract_plaintext_payload("192.0.2.1")
        self.assertTrue(result["plaintext"].startswith("GET /health"))
        self.assertNotIn("exfil_data", result["plaintext"])


if __name__ == "__main__":
    unittest.main()
