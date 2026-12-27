import json
import hashlib
import os
import sqlite3
import subprocess
import tempfile
import threading
import traceback
import unittest
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from amx_processor import RemoteSpool, main, make_dispatch, normalize_record, poll_loop, poll_window, run_processor, triage_host
from amx_receiver import FlowSpooler
from eta_behavior import build_facts
from eta_engine import AnalysisLimitError, IngestConflict, MetadataBatch, MetadataRecord, Store, _session_flows, analyze
from eta_processor_runtime import ProcessorLock


NOW = datetime(2025, 1, 1, 0, 1, 0, tzinfo=timezone.utc)


def record(seq="1", end="2025:01:01 00:00:50.000", dst="2001:db8::2"):
    return {
        "generator": "ami", "id": "flow-1", "seq_num": seq,
        "src_ip": "2001:db8::1", "dst_ip": dst,
        "src_port": "1234", "dst_port": "443", "protocol": "6",
        "start_time": "2025:01:01 00:00:40.000", "end_time": end,
        "src_bytes": "100", "dst_bytes": "10", "ssl_protocol_version": "TLS 1.3",
        "private_raw_field": "must not reach the model",
    }


class ProcessorTests(unittest.TestCase):
    def test_fresh_cutoff_excludes_old_and_in_progress_spool_records(self):
        cutoff = NOW - timedelta(seconds=20)
        entries = [
            ("old", dict(record(), id="old", start_time="2025:01:01 00:00:20.000",
                         end_time="2025:01:01 00:00:30.000"), cutoff.timestamp() - 1),
            ("in-progress", dict(record(), id="in-progress", start_time="2025:01:01 00:00:30.000",
                                 end_time="2025:01:01 00:00:50.000"), NOW.timestamp() - 1),
            ("new", dict(record(), id="new", start_time="2025:01:01 00:00:45.000",
                         end_time="2025:01:01 00:00:50.000"), NOW.timestamp() - 1),
        ]
        spool = Mock()
        spool.active_window.return_value = (NOW.timestamp(), [
            (key, "generation", 1, seen, json.dumps(body).encode())
            for key, body, seen in entries
        ])
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"ETA_LIVE_AFTER_UTC": cutoff.isoformat()}), \
                patch("amx_processor.live_scope", return_value=None), \
                patch("eta_engine.live_scope", return_value=None):
            store = Store(str(Path(tmp) / "isolated.sqlite3"))
            projection = Mock()
            result = poll_window(spool, store, now=NOW.timestamp(), dispatch=Mock(),
                                 pure_live_store=projection)
            saved = store.flows("2001:db8::1", "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0].record.record_id, normalize_record(json.dumps(entries[2][1]).encode()).record_id)
            self.assertEqual(result["excluded"], 2)
            self.assertEqual(len(projection.ingest.call_args.args[0]), 1)
        spool.mark_llm_processed.assert_not_called()

    def test_fresh_cutoff_rejects_timezone_naive_value_before_polling(self):
        spool = Mock()
        with patch.dict(os.environ, {"ETA_LIVE_AFTER_UTC": "2025-01-01T00:00:00"}):
            with self.assertRaisesRegex(ValueError, "timezone-aware"):
                poll_window(spool, Mock())
        spool.active_window.assert_not_called()

    def test_no_triage_dispatch_does_not_schedule_or_mark(self):
        args = SimpleNamespace(workers=1, no_triage=True, interval=30, once=True)
        spool, store, owner = Mock(), Mock(), Mock()
        def fake_poll(*unused, dispatch, **kwargs):
            dispatch("host", [], [("session", "generation", 1)], NOW, NOW)
            return {"triggered": 1}
        with patch("amx_processor.poll_window", side_effect=fake_poll), \
                patch("amx_processor.make_dispatch") as make:
            self.assertEqual(poll_loop(args, (None,) * 4, owner, spool, store, "run", threading.Event()), 0)
        make.assert_not_called()
        spool.mark_llm_processed.assert_not_called()

    def test_analysis_limit_retains_ingestion_without_partial_verdict_or_llm(self):
        point = normalize_record(json.dumps(record()).encode())
        spool = Mock()
        spool.active_window.return_value = (NOW.timestamp(), [
            ("session", "generation", 1, NOW.timestamp() - 1, json.dumps(record()).encode()),
        ])
        assess, dispatch = Mock(), Mock()
        with tempfile.TemporaryDirectory() as tmp, \
                patch("amx_processor.live_scope", return_value=None), \
                patch("eta_engine.live_scope", return_value=None):
            store = Store(str(Path(tmp) / "isolated.sqlite3"))
            history = [
                point.model_copy(update={"record_id": f"history-{i}",
                                         "started_at": point.started_at - timedelta(hours=1),
                                         "ended_at": point.ended_at - timedelta(hours=1)})
                for i in range(3)
            ]
            store.ingest_many([MetadataBatch(exporter_id="amx-assumed:history", source_kind="live",
                                             amx_session_key="history", amx_generation="generation",
                                             counter_mode="delta", records=history)], trusted_amx=True)
            with patch("eta_engine.MAX_WINDOW_RECORDS", 2), \
                    self.assertLogs("amx-processor", level="WARNING") as logs:
                result = poll_window(spool, store, assess=assess, dispatch=dispatch)
            self.assertEqual(result["not_evaluated_hosts"], 1)
            self.assertEqual(result["triggered"], 0)
            self.assertEqual(result["records"], 1)
            with store.connect() as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM metadata").fetchone()[0], 4)
            self.assertIn("NOT EVALUATED", " ".join(logs.output))
            assess.assert_not_called()
            dispatch.assert_not_called()
            spool.mark_llm_processed.assert_not_called()

    def test_successful_poll_with_capped_analysis_records_real_collection_health(self):
        spool = Mock()
        spool.active_window.return_value = (NOW.timestamp(), [
            ("session", "generation", 1, NOW.timestamp() - 1, json.dumps(record()).encode()),
        ])
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"ETA_DB_PATH": str(Path(tmp) / "isolated.sqlite3")}), \
                patch("sys.argv", ["amx_processor.py", "--once", "--spool", "unused"]), \
                patch("amx_processor.FlowSpooler", return_value=spool), \
                patch("amx_processor.live_scope", return_value=None), \
                patch("eta_engine.live_scope", return_value=None), \
                patch("amx_processor.analyze", side_effect=AnalysisLimitError("No partial verdict")):
            store = Store(os.environ["ETA_DB_PATH"])
            with patch("amx_processor.get_service", return_value=Mock(store=store)), \
                    self.assertLogs("amx-processor", level="WARNING"):
                self.assertEqual(main(), 0)
            with store.connect() as db:
                health = db.execute("SELECT * FROM processor_health").fetchone()
                self.assertEqual(health["successful"], 1)
                self.assertEqual(health["checked_at"], health["last_success_at"])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM metadata").fetchone()[0], 1)
            spool.mark_llm_processed.assert_not_called()

    def test_captured_wire_shape_keeps_utc_intervals_and_unknown_evidence(self):
        first = {
            "generator": "test", "id": "11179920660006699009", "seq_num": "892528",
            "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
            "src_port": "47918", "dst_port": "443", "protocol": "6",
            "tcp_flags": "16", "app_name": "Classification-unknown",
            "start_time": "2026:12:23 05:27:50.959", "end_time": "2026:12:23 05:28:50.351",
            "src_bytes": "1512", "dst_bytes": "0", "src_packets": "28", "dst_packets": "0",
        }
        second = dict(first, seq_num="892590", start_time="2026:12:23 05:28:55.471",
                      end_time="2026:12:23 05:29:05.695", src_bytes="324", src_packets="6")
        now = datetime(2026, 12, 23, 5, 30, 10, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory, \
                patch("eta_engine.utc_now", return_value=now), \
                patch("eta_engine.live_scope", return_value=None), \
                patch("amx_processor.live_scope", return_value=None):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            spool.store([first], seen=1798003767.836085)
            spool.store([second], seen=1798003798.833779)
            poll_window(spool, store, now=now.timestamp(), dispatch=lambda *args: None)
            start = datetime(2026, 12, 23, 5, 27, tzinfo=timezone.utc)
            flows = store.flows("192.0.2.1", "live", start, now)
            self.assertEqual(len(flows), 2)
            self.assertEqual(flows[0].record.started_at,
                             datetime(2026, 12, 23, 5, 27, 50, 959000, tzinfo=timezone.utc))
            self.assertEqual([flow.record.tx_bytes for flow in flows], [1512, 324])
            self.assertTrue(all(flow.record.encryption_status == "unverified" for flow in flows))
            self.assertTrue(all(flow.record.ja3_hash is None and flow.record.dst_asn is None for flow in flows))
            session = _session_flows(flows)[0]
            self.assertEqual((session.record.tx_bytes, session.record.rx_bytes), (1836, 0))
            analysis = analyze(store, "192.0.2.1", "live", start, now)
            self.assertEqual(analysis.eligible_records, 1)
            fact = analysis.combined_facts[0]
            self.assertEqual(fact["detection_status"], "NOT_EVALUATED")
            self.assertIn("classification_unknown", fact["abstention_reason_codes"])
            self.assertIn("unobserved_encryption", fact["abstention_reason_codes"])

    def test_collector_generations_are_distinct_and_replays_deduplicate(self):
        first = json.dumps(record(seq="1", end="2025:01:01 00:00:45.000")).encode()
        second = json.dumps(record(seq="2")).encode()
        spool = Mock()
        spool.active_window.return_value = (NOW.timestamp(), [
            ("session", "generation-1", 1, NOW.timestamp() - 1, first),
            ("session", "generation-2", 1, NOW.timestamp() - 1, second),
        ])
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            poll_window(spool, store, dispatch=lambda *args: None)
            poll_window(spool, store, dispatch=lambda *args: None)
            flows = store.flows("2001:db8::1", "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual(len(flows), 2)
            self.assertEqual(len({flow.exporter_id for flow in flows}), 2)
            self.assertEqual({(flow.amx_session_key, flow.amx_generation) for flow in flows},
                             {("session", "generation-1"), ("session", "generation-2")})
            self.assertTrue(all(flow.record.simulated_enrichment is None for flow in flows))

    def test_existing_legacy_record_is_not_duplicated_on_generation_upgrade(self):
        body = json.dumps(record()).encode()
        point = normalize_record(body)
        legacy = "amx-assumed:" + hashlib.sha256(b"session").hexdigest()[:32]
        spool = Mock()
        spool.active_window.return_value = (NOW.timestamp(), [
            ("session", "generation-1", 1, NOW.timestamp() - 1, body),
        ])
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            store.ingest(MetadataBatch(exporter_id=legacy, source_kind="live",
                                       counter_mode="delta", records=[point]))
            poll_window(spool, store, dispatch=lambda *args: None)
            flows = store.flows(point.src_ip, "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual(len(flows), 1)
            self.assertEqual(flows[0].amx_generation, "generation-1")
            analysis = analyze(store, point.src_ip, "live", NOW - timedelta(minutes=1), NOW)
            self.assertNotIn("missing_session_generation", analysis.combined_facts[0]["abstention_reason_codes"])

    def test_missing_spool_generation_is_not_guessed(self):
        body = json.dumps(record()).encode()
        spool = Mock()
        spool.active_window.return_value = (NOW.timestamp(), [("session", "", 1, NOW.timestamp(), body)])
        with tempfile.TemporaryDirectory() as directory, self.assertLogs("amx-processor", level="WARNING"):
            store = Store(os.path.join(directory, "engine.sqlite"))
            result = poll_window(spool, store, dispatch=lambda *args: None)
            self.assertEqual((result["records"], result["invalid"]), (0, 1))

    def test_collector_rejects_stale_address_and_requires_host_key_checking(self):
        with self.assertRaisesRegex(ValueError, "stale collector"):
            RemoteSpool("ubuntu@10.0.1.175", "ubuntu@jump", "key", "known")
        spool = RemoteSpool("ubuntu@192.168.89.148", "ubuntu@jump", "key", "known")
        self.assertIn("StrictHostKeyChecking=yes", spool.command)
        self.assertIn("UserKnownHostsFile=known", spool.command)
        self.assertIn("ProxyCommand=", " ".join(spool.command))

    def test_collector_direct_connection_omits_proxy_but_keeps_strict_checking(self):
        spool = RemoteSpool("ubuntu@192.168.89.148", None, "key", "known")
        command = " ".join(spool.command)
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn("UserKnownHostsFile=known", command)
        self.assertNotIn("ProxyCommand=", command)
        self.assertIn("sudo -A -u eta-amx /usr/bin/python3 /opt/eta-amx/amx_spool_cli.py", command)

    def test_parser_accepts_direct_collector_and_rejects_partial_ssh_args(self):
        args = SimpleNamespace(
            pure_live_db=None, spool=None, ssh_host="ubuntu@192.168.89.148", ssh_jump=None,
            ssh_key="key", ssh_known_hosts="known", once=True, interval=30, workers=2,
        )
        remote = (args.ssh_host, args.ssh_jump, args.ssh_key, args.ssh_known_hosts)
        owner = Mock(database=Path("health.sqlite3"))
        with patch("amx_processor.RemoteSpool") as remote_spool, \
                patch("amx_processor.live_scope", return_value=({}, [])), \
                patch("amx_processor.poll_loop", return_value=0):
            remote_spool.return_value.active_window.return_value = (0, [])
            self.assertEqual(run_processor(args, remote, owner), 0)
        remote_spool.assert_called_once_with("ubuntu@192.168.89.148", None, "key", "known")

        with patch("sys.argv", ["amx_processor.py", "--ssh-host", "collector", "--ssh-key", "key"]), \
                patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                main()

    def test_remote_errors_are_actionable_and_do_not_expose_subprocess_details(self):
        secret = "sentinel-collector-secret"
        spool = RemoteSpool("collector", "jump", secret, "known")
        errors = [
            (subprocess.TimeoutExpired(["ssh", secret], 60, stderr=secret), "timed out"),
            (subprocess.CalledProcessError(255, ["ssh", secret], stderr=secret), "ETA_COLLECTOR_SSH_KEY"),
        ]
        for error, expected in errors:
            with self.subTest(expected=expected), patch("amx_processor.subprocess.run", side_effect=error):
                with self.assertRaises(OSError) as raised:
                    spool.request({"operation": "snapshot"})
                formatted = "".join(traceback.format_exception(raised.exception))
                self.assertIn(expected, formatted)
                self.assertNotIn(secret, formatted)
        with patch("amx_processor.subprocess.run", side_effect=subprocess.CalledProcessError(
                255, ["ssh", secret], stderr=b"ssh: connect to host: No route to host")):
            with self.assertRaises(OSError) as raised:
                spool.request({"operation": "snapshot"})
            self.assertEqual(raised.exception.code, "CONNECTIVITY_FAILED")
            self.assertNotIn(secret, "".join(traceback.format_exception(raised.exception)))
        with patch("amx_processor.subprocess.run", return_value=Mock(stdout=secret.encode())):
            with self.assertRaises(OSError) as raised:
                spool.request({"operation": "snapshot"})
            self.assertIn("invalid JSON", str(raised.exception))
            self.assertNotIn(secret, "".join(traceback.format_exception(raised.exception)))
        with patch.object(spool, "request", return_value={"records": [[secret]]}):
            with self.assertRaises(OSError) as raised:
                spool.active_window()
            self.assertIn("invalid snapshot", str(raised.exception))
            self.assertNotIn(secret, "".join(traceback.format_exception(raised.exception)))

    def test_failed_poll_logs_no_credentials_and_records_failure(self):
        secret = "sentinel-collector-secret"
        store = Mock()
        args = ["amx_processor.py", "--once", "--ssh-host", "collector", "--ssh-jump", "jump",
                "--ssh-key", secret, "--ssh-known-hosts", "known"]
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"ETA_DB_PATH": str(Path(tmp) / "health.sqlite3")}), \
                patch("sys.argv", args), patch("amx_processor.live_scope", return_value=None), \
                patch("amx_processor.get_service", return_value=Mock(store=store)), \
                patch("amx_processor.subprocess.run", side_effect=subprocess.TimeoutExpired(
                    ["ssh", secret], 60, stderr=secret)), \
                patch("amx_processor.poll_window", side_effect=lambda spool, *args, **kwargs: spool.active_window()), \
                self.assertLogs("amx-processor", level="ERROR") as logs:
            self.assertEqual(main(), 1)
        self.assertIn("timed out", " ".join(logs.output))
        self.assertNotIn(secret, " ".join(logs.output))
        call = store.record_processor_health.call_args
        self.assertEqual(call.args, (False, 30, "ssh"))
        self.assertIsInstance(call.kwargs["owner"], ProcessorLock)
        self.assertEqual(call.kwargs["failure_code"], "CONNECTIVITY_FAILED")
        self.assertEqual(store.record_processor_health.call_count, 1)

    def test_unexpected_poll_error_is_logged_without_its_sensitive_details(self):
        store = Mock()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"ETA_DB_PATH": str(Path(tmp) / "health.sqlite3")}), \
                patch("sys.argv", ["amx_processor.py", "--once", "--spool", "unused"]), \
                patch("amx_processor.live_scope", return_value=None), \
                patch("amx_processor.FlowSpooler"), \
                patch("amx_processor.get_service", return_value=Mock(store=store)), \
                patch("amx_processor.poll_window", side_effect=ValueError("sentinel-secret")), \
                self.assertLogs("amx-processor", level="ERROR") as logs:
            self.assertEqual(main(), 1)
        self.assertNotIn("sentinel-secret", " ".join(logs.output))
        call = store.record_processor_health.call_args
        self.assertEqual(call.args, (False, 30, "local"))
        self.assertIsInstance(call.kwargs["owner"], ProcessorLock)
        self.assertEqual(call.kwargs["failure_code"], "POLL_FAILED")
        self.assertEqual(store.record_processor_health.call_count, 1)

    def test_rtt_conversion_persistence_and_invalid_values(self):
        point = normalize_record(json.dumps(dict(record(), tcp_rtt="0.000330")).encode())
        self.assertEqual(point.tcp_rtt_ms, 0.33)
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            batch = MetadataBatch(exporter_id="amx-assumed:rtt", source_kind="live",
                                  counter_mode="delta", records=[point])
            store.ingest(batch)
            with store.connect() as db:
                body = json.loads(db.execute("SELECT record_json FROM metadata").fetchone()[0])
                self.assertEqual((body["tcp_rtt"], body["tcp_rtt_ms"]), ("0.000330", 0.33))
                db.execute("UPDATE metadata SET record_json=json_remove(record_json, '$.tcp_rtt_ms')")
            store.ingest(batch)
            with store.connect() as db:
                body = json.loads(db.execute("SELECT record_json FROM metadata").fetchone()[0])
                self.assertEqual(body["tcp_rtt_ms"], 0.33)
        for value in ("-1", "NaN", "1e999999999", "invalid"):
            with self.subTest(value=value), self.assertLogs("amx-processor", level="WARNING"):
                point = normalize_record(json.dumps(dict(record(), tcp_rtt=value)).encode())
                self.assertIsNone(point.tcp_rtt)
                self.assertIsNone(point.tcp_rtt_ms)
        with self.assertRaises(ValueError):
            MetadataRecord.model_validate({**point.model_dump(), "tcp_rtt": "0.000330", "tcp_rtt_ms": 1})

    def test_ja3_and_dns_bypass_scope_without_dns_detection(self):
        settings = {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
                    "ETA_LIVE_DESTINATION_IP": "10.0.1.254"}
        common = dict(src_ip="192.0.2.77", dst_ip="198.51.100.8")
        ja3 = dict(record(), **common, id="ja3", app_name="Classification-unknown",
                   ssl_fingerprint_ja3="a" * 32, tcp_rtt="0.000330")
        ja3.pop("ssl_protocol_version")
        dns_name = dict(record(), **common, id="dns-name", app_name="dns", protocol="17",
                        dns_query="example.test")
        dns_name.pop("ssl_protocol_version")
        dns_id = dict(record(), **common, id="dns-id", app_name="Classification-unknown",
                      app_id="32", dns_query="id.example.test")
        dns_id.pop("ssl_protocol_version")
        control = dict(record(), **common, id="control", app_name="Classification-unknown")
        control.pop("ssl_protocol_version")
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, settings, clear=True):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            spool.store([ja3, dns_name, dns_id, control], seen=NOW.timestamp() - 1)
            result = poll_window(spool, store, now=NOW.timestamp(), dispatch=lambda *args: None)
            self.assertEqual((result["records"], result["excluded"]), (3, 1))
            stored = store.flows(common["src_ip"], "live", NOW - timedelta(minutes=1), NOW,
                                 include_context=True)
            self.assertEqual(len(stored), 3)
            self.assertEqual(sum(flow.record.eta_eligible for flow in stored), 1)
            id_record = next(flow.record for flow in stored if flow.record.application_id == "32")
            self.assertEqual(id_record.encryption_status, "unencrypted")
            analysis = analyze(store, common["src_ip"], "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual(analysis.eligible_records, 1)
            self.assertEqual(analysis.combined_facts[0]["amx_metadata"]["tcp_rtt_ms"], 0.33)
            self.assertEqual(analysis.combined_facts[0]["same_host_plaintext_context_count"], 2)

    def test_rich_metadata_storage_context_and_interval_conflicts(self):
        from types import SimpleNamespace
        from eta_behavior import assess_behavior

        ja3_a, ja3_b = "a" * 32, "b" * 32
        first = dict(record(seq="1", end="2025:01:01 00:00:45.000"),
                     ssl_fingerprint_ja3=ja3_a, ssl_fingerprint_ja3s="c" * 32,
                     ssl_cipher_suite_id="TLS_AES_128_GCM_SHA256", tcp_flags="12", tcp_rtt="0.001234",
                     ssl_certificate_dn_subject="CN=example")
        second = dict(record(seq="2"), start_time="2025:01:01 00:00:45.000",
                      ssl_fingerprint_ja3=ja3_b)
        dns = dict(record(), id="dns", app_name="dns", protocol="17", dst_port="53",
                   dns_query="example.test", dns_reply_code="0", dns_ttl="300")
        http = dict(record(), id="http", app_name="http", dst_port="80",
                    http_uri="/report?secret=hidden#fragment", http_user_agent="TestAgent")
        for plain in (dns, http):
            plain.pop("ssl_protocol_version")
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            spool.store([first, second, dns, http], seen=NOW.timestamp() - 1)
            with patch("amx_processor.analyze", wraps=analyze) as analyzer:
                poll_window(spool, store, now=NOW.timestamp())
            aggregate = analyzer.call_args.kwargs["current_flows"][0].record
            self.assertIsNone(aggregate.ja3_hash)
            self.assertEqual(aggregate.ja3s_hash, "c" * 32)
            self.assertEqual(aggregate.cipher_suite, "TLS_AES_128_GCM_SHA256")
            current = store.flows("2001:db8::1", "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual({flow.record.ja3_hash for flow in current}, {ja3_a, ja3_b})
            all_records = store.flows("2001:db8::1", "live", NOW - timedelta(minutes=1), NOW,
                                      include_context=True)
            self.assertEqual(len(all_records), 4)
            self.assertEqual(next(flow.record.http_uri for flow in all_records if flow.record.http_uri),
                             "/report?secret=hidden#fragment")
            analysis = analyze(store, "2001:db8::1", "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual(analysis.eligible_records, 1)
            context = analysis.combined_facts[0]["same_host_plaintext_context"]
            self.assertEqual(len(context), 2)
            self.assertIn("example.test", json.dumps(context))
            self.assertIn("/report", json.dumps(context))
            self.assertNotIn("secret=hidden", json.dumps(context))
            self.assertNotIn("fragment", json.dumps(context))

            calls = [
                SimpleNamespace(
                    id="baseline", type="function",
                    function=SimpleNamespace(
                        name="fetch_host_baseline",
                        arguments='{"ip_address":"2001:db8::1"}',
                    ),
                ),
                SimpleNamespace(
                    id="playbooks", type="function",
                    function=SimpleNamespace(name="retrieve_playbooks", arguments='{"query":"AMX metadata"}'),
                ),
            ]
            responses = [
                SimpleNamespace(choices=[SimpleNamespace(
                    message=SimpleNamespace(content=None, tool_calls=calls),
                )]),
                SimpleNamespace(choices=[SimpleNamespace(
                    finish_reason="stop",
                    message=SimpleNamespace(content=json.dumps({
                        "verdict": "inconclusive", "summary": "History is insufficient.",
                        "findings": [{
                            "category": "Insufficient Evidence", "confidence": "low",
                            "fact_ids": ["flow1.tx_rate"], "baseline_fact_ids": ["baseline.record_count"],
                            "playbook_ids": [], "rationale": "There is insufficient history.",
                            "alternative_explanations": ["The observation window may be incomplete."],
                            "missing_context": ["Mature host history"],
                        }],
                    })),
                )]),
            ]
            with patch("eta_behavior.OpenAI") as factory, \
                    patch("eta_behavior.retrieve_playbooks", return_value=[]):
                factory.return_value.__enter__.return_value.chat.completions.create.side_effect = responses
                assess_behavior(analysis)
                messages = factory.return_value.__enter__.return_value.chat.completions.create.call_args_list[-1]
                payload = json.loads(messages.kwargs["messages"][1]["content"])
            serialized = json.dumps(payload)
            metadata = payload["amx_metadata"][0]["metadata"]
            self.assertNotIn("ja3_hash", metadata)
            self.assertEqual(metadata["ja3s_hash"], "c" * 32)
            self.assertIn("example.test", serialized)
            self.assertIn("/report", serialized)
            self.assertIn("TestAgent", serialized)
            self.assertIn("0.001234", serialized)
            self.assertIn("TLS_AES_128_GCM_SHA256", serialized)
            self.assertNotIn(ja3_a, serialized)
            self.assertNotIn(ja3_b, serialized)
            self.assertNotIn("secret=hidden", serialized)
            self.assertNotIn("fragment", serialized)
            self.assertNotIn("must not reach the model", serialized)

    def test_rich_amx_replay_upgrades_legacy_without_overwriting_conflicts(self):
        raw = dict(record(), ssl_fingerprint_ja3="a" * 32, tcp_flags="12")
        point = normalize_record(json.dumps(raw).encode())
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            batch = MetadataBatch(exporter_id="amx-assumed:rich", source_kind="live",
                                  counter_mode="delta", records=[point.model_copy(
                                      update={"ja3_hash": None, "tcp_flags": None, "tls_version": None})])
            store.ingest(batch)
            store.ingest(batch.model_copy(update={"records": [point]}))
            stored = store.flows(point.src_ip, "live", NOW - timedelta(minutes=1), NOW)[0].record
            self.assertEqual((stored.ja3_hash, stored.tcp_flags), ("a" * 32, "12"))
            with self.assertRaises(IngestConflict):
                store.ingest(batch.model_copy(update={"records": [
                    point.model_copy(update={"ja3_hash": "b" * 32})]}))

    def test_plaintext_context_is_bounded_and_scoped_to_host_and_window(self):
        point = normalize_record(json.dumps(record()).encode())
        dns = point.model_copy(update={"application": "dns", "protocol": "UDP", "dns_query_name": "example.test"})
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            records = [point] + [dns.model_copy(update={"record_id": f"dns-{i}"}) for i in range(13)]
            records += [
                dns.model_copy(update={"record_id": "other-host", "src_ip": "2001:db8::3",
                                       "dns_query_name": "other-host.test"}),
                dns.model_copy(update={"record_id": "other-window",
                                       "started_at": NOW - timedelta(minutes=3),
                                       "ended_at": NOW - timedelta(minutes=2),
                                       "dns_query_name": "other-window.test"}),
            ]
            store.ingest(MetadataBatch(exporter_id="test", source_kind="live",
                                       counter_mode="delta", records=records))
            result = analyze(store, point.src_ip, "live", NOW - timedelta(minutes=1), NOW)
            fact = result.combined_facts[0]
            self.assertEqual(fact["same_host_plaintext_context_count"], 13)
            self.assertEqual(len(fact["same_host_plaintext_context"]), 12)
            self.assertNotIn("other-host.test", json.dumps(fact))
            self.assertNotIn("other-window.test", json.dumps(fact))
            self.assertEqual(result.eligible_records, 1)

    def test_protocol_window_model_contract_keeps_measured_reasoning(self):
        from langchain_core.runnables import RunnableLambda
        from eta_engine import protocol_behavior_fact
        from eta_prediction import PlaybookIndex, TriageOpinion, build_chain
        fact = protocol_behavior_fact({
            "patterns": {"Periodic connections": True, "Repeated encrypted uploads": False, "DNS burst": False},
            "transport": "TCP", "protocol": "TCP", "application": "Unknown tcp",
            "destination_port": 9000, "tx_bytes": 420, "rx_bytes": 0,
            "distinct_sessions": 21, "interval_samples": 20, "timing_cv": 0.001,
            "distinct_start_events": 21, "coincident_session_starts": 0,
            "connection_bursts": 21, "burst_idle_seconds": 0.1,
            "peak_sessions_per_10_seconds": None,
        })
        fact["private_payload"] = "never-send-this"
        fact["encryption_status"] = "unverified"
        fact["simulated_enrichment"] = {"provenance": "simulated_lab", "src_instance_name": "db-backend-3"}
        fact["dst_country"] = "Example Country"
        fact["dst_asn_name"] = "Example Network"
        fact["dst_asn"] = 64500
        fact["dst_geoip_source"] = "DB-IP Lite (offline)"
        fact["identity_context"] = {"record_source": {"source_kind": "demo"},
                        "source": {"instance_name": "nested-instance-secret"}}
        prompts = []
        model = Mock()
        def opinion(prompt):
            prompts.append(prompt.to_string())
            return TriageOpinion(threat_score=40, reasoning="Unsupported process-name speculation.")
        model.with_structured_output.return_value = RunnableLambda(opinion)
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        assessment, books = chain.invoke([fact])
        self.assertEqual(assessment.anomalies_detected, ["periodic_connections_flagged"])
        self.assertEqual(assessment.scenario.value, "periodic_connections")
        self.assertIn("distinct_sessions=21", assessment.reasoning)
        self.assertIn("intervals=20, timing_cv=0.001", assessment.reasoning)
        self.assertNotIn("speculation", assessment.reasoning)
        self.assertNotIn("never-send-this", prompts[0])
        self.assertNotIn("db-backend-3", prompts[0])
        self.assertNotIn("simulated_lab", prompts[0])
        self.assertNotIn("simulated_identity_context", prompts[0])
        self.assertNotIn("Example Country", prompts[0])
        self.assertNotIn("Example Network", prompts[0])
        self.assertNotIn("64500", prompts[0])
        self.assertNotIn("nested-instance-secret", prompts[0])
        self.assertNotIn("DB-IP Lite (offline)", prompts[0])
        self.assertIn("Source kinds represented: ['demo']", prompts[0])
        self.assertIn("not an external threat-intelligence", prompts[0])
        self.assertEqual([book["id"] for book in books], ["PB-PERIODIC"])
        from eta_engine import FLAG_NAMES
        active = {"periodic_connections_flagged", "repeated_upload_flagged",
                  "tunnel_flagged", "unexpected_destination_flagged"}
        combined = {**fact, "flags": {flag: flag in active for flag in FLAG_NAMES.values()}}
        assessment, books = chain.invoke([combined])
        self.assertEqual(set(assessment.anomalies_detected), active)
        self.assertEqual({book["id"] for book in books},
                         {"PB-PERIODIC", "PB-UPLOAD", "PB-TUNNEL", "PB-NEWDEST"})

    def test_measured_protocol_windows_and_normal_controls(self):
        from eta_engine import protocol_window_facts, utc_now
        end = utc_now()
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "mixed.sqlite"))

            def measure(protocol, application, count, spacing, tx, rx, *, quadratic=False,
                        noisy_start=False, coincident=False, near_coincident=False, exporter="test"):
                points = []
                for i in range(count):
                    offset = i // 2 if coincident or near_coincident else i
                    start = end - timedelta(seconds=3000 - (i * i if quadratic else offset * spacing))
                    if near_coincident and i % 2:
                        start += timedelta(milliseconds=8)
                    if noisy_start and i == 0:
                        start -= timedelta(seconds=10)
                    points.append(MetadataRecord(
                        record_id=str(i), src_ip="192.0.2.77", dst_ip="198.51.100.8",
                        dst_port=9000, protocol=protocol, application=application,
                        started_at=start, ended_at=start + timedelta(milliseconds=1),
                        tx_bytes=tx, rx_bytes=rx,
                    ))
                with store.connect() as db:
                    db.execute("DELETE FROM metadata")
                store.ingest(MetadataBatch(exporter_id=exporter, source_kind="live",
                                           counter_mode="delta", records=points))
                analysis = analyze(store, points[0].src_ip, "live", end - timedelta(hours=1), end)
                measurements = list(protocol_window_facts(analysis.evidence).values())
                active = {name for row in measurements for name, flag in row["patterns"].items() if flag}
                return active, measurements, analysis

            active, measured, analysis = measure("TCP", "Unknown tcp", 21, 2, 20, 0)
            self.assertEqual(active, {"Periodic connections"})
            self.assertAlmostEqual(measured[0]["timing_cv"], 0)
            self.assertEqual(measured[0]["interval_samples"], 20)
            self.assertEqual(analysis.status, "NOT_EVALUATED")
            self.assertTrue(all(f["detection_status"] == "NOT_EVALUATED"
                                for f in analysis.combined_facts))
            self.assertTrue(all(all(value is None for value in f["flags"].values())
                                for f in analysis.combined_facts))
            self.assertTrue(all(f["limitations"].get("encryption_assumed_unverified")
                                for f in analysis.combined_facts))
            self.assertEqual(measure("TCP", "Unknown tcp", 20, 2, 20, 0)[0], set())
            self.assertEqual(measure("TCP", "Unknown tcp", 22, 2, 20, 0, noisy_start=True)[0],
                             {"Periodic connections"})
            active, measured, _ = measure("TCP", "Unknown tcp", 42, 2, 20, 0, coincident=True)
            self.assertEqual(active, {"Periodic connections"})
            self.assertEqual(measured[0]["distinct_start_events"], 21)
            self.assertEqual(measured[0]["coincident_session_starts"], 21)
            self.assertEqual(measure("TCP", "Unknown tcp", 42, 0, 20, 0)[0], set())
            active, measured, _ = measure("TCP", "Unknown tcp", 42, 2, 20, 0, near_coincident=True)
            self.assertEqual(active, {"Periodic connections"})
            self.assertEqual(measured[0]["connection_bursts"], 21)
            self.assertEqual(measure("TCP", "Unknown tcp", 100, 0.01, 20, 0)[0], set(),
                             "Continuous high-rate traffic must not become artificial periodic bursts")
            self.assertEqual(measure("TCP", "Unknown tcp", 21, 2, 20, 0, quadratic=True)[0], set())
            active, measured, encrypted_analysis = measure("HTTPS", "https", 21, 5, 200, 200)
            self.assertEqual(active, {"Periodic connections"})
            self.assertEqual(encrypted_analysis.status, "NOT_EVALUATED")
            self.assertTrue(all(f["severity"] == "NONE" for f in encrypted_analysis.combined_facts))
            active, measured, _ = measure("HTTPS", "https", 3, 11, 1048576, 1000)
            self.assertEqual(active, {"Repeated encrypted uploads"})
            self.assertEqual(measured[0]["tx_bytes"], 3 * 1048576)
            self.assertEqual(measure("HTTPS", "https", 2, 11, 1048576, 1000)[0], set())
            self.assertEqual(measure("HTTPS", "https", 3, 11, 1048576, 1048576)[0], set())
            self.assertEqual(measure("TCP", "Unknown tcp", 3, 11, 1048576, 1000)[0],
                             {"Repeated encrypted uploads"})
            active, measured, _ = measure("UDP", "dns", 50, 0.1, 50, 80)
            self.assertEqual(active, set())
            self.assertEqual(measured, [])
            self.assertEqual(measure("UDP", "dns", 50, 1, 50, 80)[0], set())
            self.assertEqual(measure("UDP", "Unknown udp", 50, 0.1, 50, 80)[0], set())
            for protocol, app in (("TCP", "Unknown tcp"), ("HTTPS", "https")):
                active, measured, _ = measure(protocol, app, 60, 2, 1048576, 1000,
                                              exporter="amx-assumed:one-session")
                self.assertEqual(active, set(), "AMX interval exports must not become distinct connections")
                self.assertEqual(measured[0]["distinct_sessions"], 1)

    def test_processor_uses_persisted_cross_poll_connection_timing(self):
        from eta_engine import protocol_window_facts

        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            rows = []
            for i in range(21):
                start = NOW - timedelta(seconds=1250 - i * 60)
                raw = dict(record(), id=f"callback-{i}", seq_num=str(i),
                           protocol="6", app_name="Unknown tcp",
                           start_time=start.strftime("%Y:%m:%d %H:%M:%S.%f"),
                           end_time=(start + timedelta(milliseconds=1)).strftime("%Y:%m:%d %H:%M:%S.%f"))
                raw.pop("ssl_protocol_version")
                rows.append(raw)
            spool.store(rows[:20], seen=NOW.timestamp() - 70)
            poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp() - 65)
            spool.store(rows[20:], seen=NOW.timestamp() - 1)
            result = poll_window(spool, store,
                                 assess=lambda _: {"reply": "ok"},
                                 now=NOW.timestamp())
            self.assertEqual(result["triggered"], 0)
            flows = store.flows("2001:db8::1", "live", NOW - timedelta(minutes=30), NOW)
            windows = list(protocol_window_facts(flows).values())
            self.assertEqual(windows[0]["interval_samples"], 20)
            self.assertEqual(windows[0]["interval_mean_seconds"], 60)
            self.assertEqual(windows[0]["distinct_sessions"], 21)

    def test_application_adapter_upgrade_enriches_without_duplicate_or_counter_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            raw = dict(record(), app_id="BitTorrent")
            point = normalize_record(json.dumps(raw).encode())
            batch = MetadataBatch(exporter_id="amx-assumed:upgrade", source_kind="live",
                                  counter_mode="delta", records=[point.model_copy(update={"application": None})])
            store.ingest(batch)
            store.ingest(batch.model_copy(update={"records": [point]}))
            flows = store.flows(point.src_ip, "live", NOW - timedelta(seconds=60), NOW)
            self.assertEqual(len(flows), 1)
            self.assertEqual(flows[0].record.application, "BitTorrent")
            with self.assertRaises(IngestConflict):
                store.ingest(batch.model_copy(update={"records": [
                    point.model_copy(update={"tx_bytes": point.tx_bytes + 1})]}))
            with self.assertRaises(IngestConflict):
                store.ingest(batch.model_copy(update={"records": [
                    point.model_copy(update={"application": "DifferentApp"})]}))

    def test_amx_numeric_application_id_is_preserved_and_upgrades_legacy_record(self):
        raw = dict(record(), app_id="68", app_name="https", ssl_server_name="service.example.test")
        point = normalize_record(json.dumps(raw).encode())
        self.assertEqual((point.application, point.application_id), ("https", "68"))
        self.assertEqual(point.tls_server_name, "service.example.test")
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            batch = MetadataBatch(exporter_id="amx-assumed:app-id", source_kind="live",
                                  counter_mode="delta", records=[point.model_copy(
                                      update={"application_id": None, "tls_server_name": None})])
            store.ingest(batch)
            store.ingest(batch.model_copy(update={"records": [point]}))
            analysis = analyze(store, point.src_ip, "live", NOW - timedelta(seconds=60), NOW)
            self.assertEqual(len(analysis.evidence), 1)
            self.assertEqual(analysis.evidence[0].record.application_id, "68")
            self.assertEqual(analysis.evidence[0].record.tls_server_name, "service.example.test")
            self.assertEqual(analysis.combined_facts[0]["application_id"], "68")
            self.assertTrue(analysis.combined_facts[0]["tls_server_name_exported"])
            self.assertFalse(analysis.combined_facts[0]["ja3_observed"])
            self.assertNotIn("service.example.test", json.dumps(analysis.combined_facts))
            self.assertNotIn("must not reach the model", json.dumps(analysis.combined_facts))
            from eta_behavior import BehaviorAnalysisError, assess_behavior

            with patch("eta_behavior.OpenAI") as factory:
                with self.assertRaisesRegex(BehaviorAnalysisError, "NOT_EVALUATED.*no model call"):
                    assess_behavior(analysis)
            factory.assert_not_called()
            with self.assertRaises(IngestConflict):
                store.ingest(batch.model_copy(update={"records": [
                    point.model_copy(update={"application_id": "69"})]}))

    def test_application_classifications_reach_math_facts_without_private_fields(self):
        for field, value, expected in (
            ("application", "BitTorrent", "BitTorrent"),
            ("app_name", "SSL", "SSL"),
            ("l7_proto", "TOR", "TOR"), ("app_id", "HTTP", "HTTP"),
            ("app_id", 123, "app_id:123"),
        ):
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as directory:
                spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
                store = Store(os.path.join(directory, "engine.sqlite"))
                spool.store([dict(record(), **{field: value})], seen=NOW.timestamp() - 1)
                poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
                analysis = analyze(store, "2001:db8::1", "live", NOW - timedelta(seconds=60), NOW)
                if expected == "HTTP":
                    self.assertEqual(analysis.evidence, [])
                    continue
                self.assertEqual(analysis.evidence[0].record.application, expected)
                self.assertEqual(analysis.combined_facts[0]["application"], expected)
                self.assertEqual(analysis.combined_facts[0]["protocol"], "TLS 1.3")
                self.assertNotIn("must not reach the model", json.dumps(analysis.combined_facts))
        raw = dict(record(), application="ChosenApp", app_id=123)
        self.assertEqual(normalize_record(json.dumps(raw).encode()).application, "ChosenApp")
        self.assertIsNone(normalize_record(json.dumps(record()).encode()).application)

    def test_actual_amx_tls_spelling_is_encrypted_and_replay_enriches_legacy_metadata(self):
        raw = dict(record(), app_id="68", app_name="SSL", ssl_protocol_version="TLS_1_3")
        current = normalize_record(json.dumps(raw).encode())
        self.assertEqual((current.application, current.protocol, current.encrypted), ("SSL", "TLS 1.3", True))
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            batch = MetadataBatch(exporter_id="amx-assumed:wire", source_kind="live",
                                  counter_mode="delta", records=[current])
            store.ingest(batch)
            with store.connect() as db:
                body = current.model_dump(mode="json", exclude={"application", "duration_unavailable"})
                body["protocol"] = "TLS_1_3"
                payload = json.dumps(body)
                db.execute("UPDATE metadata SET record_json=?,serialized_bytes=?",
                           (payload, len(payload.encode())))
            store.ingest(batch)
            flows = store.flows(current.src_ip, "live", NOW - timedelta(seconds=60), NOW)
            self.assertEqual(len(flows), 1)
            self.assertTrue(flows[0].record.encrypted)
            self.assertEqual(flows[0].record.application, "SSL")

    def test_dpi_https_name_does_not_prove_encryption(self):
        raw = dict(record(), app_name="https")
        raw.pop("ssl_protocol_version")
        current = normalize_record(json.dumps(raw).encode())
        self.assertEqual((current.protocol, current.encryption_status), ("HTTPS", "unverified"))
        unknown = normalize_record(json.dumps({**raw, "app_name": "Classification-unknown"}).encode())
        self.assertEqual((unknown.protocol, unknown.encrypted), ("6", False))
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            batch = MetadataBatch(exporter_id="amx-assumed:dpi", source_kind="live",
                                  counter_mode="delta", records=[current])
            store.ingest(batch)
            with store.connect() as db:
                body = current.model_dump(mode="json", exclude={"application", "duration_unavailable"})
                body["protocol"] = "6"
                body["application"] = current.application
                payload = json.dumps(body)
                db.execute("UPDATE metadata SET record_json=?,serialized_bytes=?",
                           (payload, len(payload.encode())))
            store.ingest(batch)
            flow = store.flows(current.src_ip, "live", NOW - timedelta(seconds=60), NOW)[0]
            self.assertEqual(flow.record.protocol, "HTTPS")

    def test_scoped_poll_excludes_other_sources_and_destinations_without_deleting_spool(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, ETA_LIVE_SOURCE_CIDR="172.20.0.0/22",
            ETA_LIVE_DESTINATION_IP="10.0.1.254",
        ):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            rows = [
                dict(record(), id="target", src_ip="172.20.0.3", dst_ip="10.0.1.254"),
                dict(record(), id="other-dest", src_ip="172.20.0.3", dst_ip="10.0.1.118"),
                dict(record(), id="amx", src_ip="10.0.1.118", dst_ip="10.0.1.254"),
                dict(record(), id="outside", src_ip="172.20.4.1", dst_ip="10.0.1.254"),
            ]
            spool.store(rows, seen=NOW.timestamp() - 10)
            result = poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
            self.assertEqual((result["records"], result["excluded"], result["hosts"]), (1, 3, 1))
            self.assertEqual(spool.stats()["sessions"], 4)
            with store.connect() as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM metadata").fetchone()[0], 1)

    def test_scoped_poll_ingests_opted_in_nat_host_flow(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
            "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
            "ETA_LIVE_NAT_HOST_FLOW": "1",
        }, clear=True):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            spool.store([
                dict(record(), id="nat", src_ip="10.0.1.87", dst_ip="10.0.1.254"),
                dict(record(), id="other", src_ip="10.0.1.87", dst_ip="10.0.1.118"),
            ], seen=NOW.timestamp() - 10)
            result = poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
            self.assertEqual((result["records"], result["excluded"]), (1, 1))
            with store.connect() as db:
                self.assertEqual(db.execute("SELECT src_ip FROM metadata").fetchone()[0], "10.0.1.87")

    def test_plaintext_dns_is_stored_but_not_detected(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
            "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
            "ETA_LIVE_DEMO_RESOLVERS": "1",
        }, clear=True):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            history = [
                MetadataRecord(record_id=str(i), src_ip="172.20.0.3", dst_ip="10.0.1.254",
                               dst_port=18080, protocol="TCP",
                               started_at=NOW - timedelta(minutes=10 - i),
                               ended_at=NOW - timedelta(minutes=10 - i) + timedelta(milliseconds=1),
                               tx_bytes=50, rx_bytes=100)
                for i in range(3)
            ]
            store.ingest(MetadataBatch(exporter_id="history", source_kind="live",
                                       counter_mode="delta", records=history))
            rows = []
            for resolver in ("8.8.8.8", "1.1.1.1", "9.9.9.9"):
                for i in range(60):
                    start = NOW - timedelta(seconds=15 - i * 0.1)
                    rows.append(dict(
                        record(), id=f"{resolver}-{i}", src_ip="172.20.0.3", dst_ip=resolver,
                        dst_port="53", protocol="17", app_name="dns",
                        start_time=start.strftime("%Y:%m:%d %H:%M:%S.%f"),
                        end_time=(start + timedelta(milliseconds=1)).strftime("%Y:%m:%d %H:%M:%S.%f"),
                    ))
            rows.extend([
                dict(record(), id="amx", src_ip="10.0.1.118", dst_ip="8.8.8.8", dst_port="53"),
                dict(record(), id="other", src_ip="172.20.0.3", dst_ip="4.2.2.2", dst_port="53"),
                dict(record(), id="non-dns-port", src_ip="172.20.0.3", dst_ip="8.8.8.8"),
            ])
            spool.store(rows, seen=NOW.timestamp() - 5)
            received = []
            result = poll_window(
                spool, store, now=NOW.timestamp(),
                dispatch=lambda host, facts, sessions, start, end: received.extend(facts),
            )
            self.assertEqual((result["records"], result["excluded"], result["triggered"]), (180, 3, 0))
            self.assertEqual(result["unencrypted"], 0)
            self.assertEqual(received, [])
            self.assertEqual(spool.stats()["sessions"], 183)
            self.assertEqual(store.flows("172.20.0.3", "live", NOW - timedelta(minutes=1), NOW), [])
            self.assertEqual(len(store.flows("172.20.0.3", "live", NOW - timedelta(minutes=1), NOW,
                                             include_context=True)), 180)

    def test_bidirectional_poll_keeps_separate_sources_and_rejects_crossed_targets(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22", "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
            "ETA_LIVE_BIDIRECTIONAL": "1",
        }, clear=True):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            rows = []
            for source, target in (("172.20.0.3", "10.0.1.254"), ("172.21.0.3", "10.0.1.87")):
                for i in range(21):
                    start = NOW - timedelta(seconds=125 - i * 5)
                    row = dict(
                        record(), id=f"{source}-{i}", src_ip=source, dst_ip=target, dst_port="18080",
                        app_name="Unknown tcp", protocol="6",
                        start_time=start.strftime("%Y:%m:%d %H:%M:%S.%f"),
                        end_time=(start + timedelta(milliseconds=1)).strftime("%Y:%m:%d %H:%M:%S.%f"),
                    )
                    row.pop("ssl_protocol_version")
                    rows.append(row)
            rows.extend([
                dict(record(), id="crossed-1", src_ip="172.20.0.3", dst_ip="10.0.1.87"),
                dict(record(), id="crossed-2", src_ip="172.21.0.3", dst_ip="10.0.1.254"),
            ])
            spool.store(rows, seen=NOW.timestamp() - 5)
            result = poll_window(
                spool, store, now=NOW.timestamp(),
                dispatch=lambda host, facts, sessions, start, end: None,
            )
            self.assertEqual((result["records"], result["excluded"], result["hosts"]), (42, 2, 2))
            for source in ("172.20.0.3", "172.21.0.3"):
                self.assertEqual(len(store.flows(source, "live", NOW - timedelta(minutes=3), NOW)), 21)

    def test_sparse_active_session_abstains_before_model_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            baseline = MetadataRecord(
                record_id="baseline", src_ip="2001:db8::1", dst_ip="2001:db8::9",
                dst_port=443, protocol="TLS 1.3", started_at=NOW - timedelta(minutes=3),
                ended_at=NOW - timedelta(minutes=2), tx_bytes=10, rx_bytes=10,
            )
            store.ingest(MetadataBatch(exporter_id="baseline", source_kind="live",
                                       counter_mode="delta", records=[baseline]))
            spool.store([record()], seen=NOW.timestamp() - 10)
            received = []
            result = poll_window(spool, store, assess=lambda facts: received.extend(facts), now=NOW.timestamp())
            self.assertEqual(result["triggered"], 0)
            self.assertEqual(result["hosts"], 1)
            self.assertEqual(received, [])
            self.assertEqual(spool.stats()["sessions"], 1)
            analysis = analyze(store, "2001:db8::1", "live", NOW - timedelta(seconds=60), NOW)
            fact = analysis.combined_facts[0]
            self.assertEqual(fact["tx_rx_ratio"], 10)
            self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
            self.assertIn("insufficient_historical_sessions", fact["abstention_reason_codes"])
            self.assertTrue(any("AMX counters are assumed" in item for item in analysis.limitations))
            self.assertNotIn("must not reach the model", json.dumps(analysis.combined_facts))
            self.assertFalse({"destination", "protocol", "tx_bytes", "rx_bytes", "ja3", "ja4"}
                             & {fact.metric for fact in build_facts(analysis)})
            self.assertTrue(any(
                "assumed to be interval deltas" in item and "unverified" in item
                for item in analysis.limitations
            ))
            self.assertEqual(store.history(report_type="triage", source_kind="live"), [])
            self.assertEqual(store.history(), [], "abstentions must not create model reports")

    def test_active_session_assessment_excludes_configured_identity_context(self):
        from amx_processor import analyze as processor_analyze

        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            metadata_path = os.path.join(directory, "instance_metadata.json")
            observed_at = (NOW - timedelta(days=1)).isoformat()
            with open(metadata_path, "w", encoding="utf-8") as metadata_file:
                json.dump({
                    "version": 1,
                    "configured_mappings": [{
                        "mapping_id": "source-instance",
                        "address": "2001:db8::1",
                        "instance_id": "11111111-1111-4111-8111-111111111111",
                        "instance_name": "configured-source",
                        "observed_at": observed_at,
                        "valid_from": observed_at,
                        "valid_to": None,
                    }],
                    "mock_fixtures": [],
                }, metadata_file)
            spool.store([record()], seen=NOW.timestamp() - 10)
            assessed_facts = []

            def capture_analysis(*args, **kwargs):
                analysis = processor_analyze(*args, **kwargs)
                assessed_facts.extend(analysis.combined_facts)
                return analysis

            with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": metadata_path}), \
                    patch("amx_processor.analyze", side_effect=capture_analysis), \
                    patch("eta_identity.load_instance_metadata", side_effect=AssertionError("unexpected lookup")) as lookup, \
                    patch("eta_geoip._reader", side_effect=AssertionError("unexpected GeoIP lookup")) as geo_lookup:
                result = poll_window(
                    spool, store, assess=lambda facts: {"reply": "assessed"}, now=NOW.timestamp(),
                    dispatch=lambda *args: None,
                )
                lookup.assert_not_called()
                geo_lookup.assert_not_called()

        self.assertEqual(result["triggered"], 0)
        self.assertEqual(assessed_facts[0]["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
        self.assertNotIn("identity_context", assessed_facts[0])
        self.assertNotIn("11111111-1111-4111-8111-111111111111", json.dumps(assessed_facts))
        self.assertNotIn("configured-source", json.dumps(assessed_facts))

    def test_invalid_records_do_not_block_active_sessions(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            invalid = dict(record(end="2025:01:01 00:00:39.000"), id="invalid")
            spool.store([invalid, record()], seen=NOW.timestamp() - 10)
            with self.assertLogs("amx-processor", level="WARNING"):
                result = poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
            self.assertEqual((result["records"], result["invalid"]), (1, 1))
            self.assertEqual(spool.stats()["sessions"], 2)

    def test_persistence_failure_leaves_sessions_unacknowledged(self):
        spool = Mock()
        with patch("amx_processor.save_assessment", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertLogs("amx-processor", level="ERROR"):
                triage_host(spool, "192.0.2.1", [], [("session", 1, 1)],
                            lambda _: {"reply": "assessed"}, Mock(), "run", NOW, NOW)
        spool.mark_llm_processed.assert_not_called()

    def test_legacy_demo_priority_setting_cannot_upgrade_coverage_abstention(self):
        from eta_engine import COVERAGE_INDICATORS
        from eta_prediction import CoverageNarrative, assess_window

        fact = {
            "evidence_confidence_score": 0.2,
            "flags": {name: None for name in COVERAGE_INDICATORS},
            "detection_status": "ABSTAIN_INSUFFICIENT_DATA", "severity": "NONE",
            "abstention_reasons": ["Historical coverage is insufficient."],
            "unavailable_checks": list(COVERAGE_INDICATORS), "encryption_status": "verified",
        }
        chain = Mock()
        chain.invoke.return_value = CoverageNarrative(explanation="History is insufficient.")
        with patch.dict(os.environ, {"ETA_DEMO_UPLOAD_POLICY": "1"}), \
                patch("eta_prediction.local_chain", return_value=chain), \
                patch("eta_prediction.retrieve_evidence_playbooks", return_value=[]):
            result = assess_window([fact])
        self.assertNotIn("demo_priority", result)
        self.assertIn("0 EVALUATED; 1 ABSTAIN_INSUFFICIENT_DATA", result["reply"])

    def test_unverified_tcp_is_labeled_in_math_and_dashboard(self):
        from fastapi.testclient import TestClient
        from types import SimpleNamespace
        from ui.main import app

        env = {
            "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
            "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
            "ETA_LIVE_DEMO_RESOLVERS": "1",
            "ETA_API_TOKEN": "test",
            "ETA_READ_ONLY": "false",
        }
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, env, clear=True):
            store = Store(os.path.join(directory, "engine.sqlite"))
            history = MetadataRecord(
                record_id="history", src_ip="172.20.0.3", dst_ip="8.8.8.8", dst_port=53,
                protocol="UDP", application="dns", started_at=NOW - timedelta(hours=2),
                ended_at=NOW - timedelta(hours=2) + timedelta(seconds=1), tx_bytes=10, rx_bytes=10,
            )
            samples = [
                MetadataRecord(
                    record_id=f"sample-{i}", src_ip="172.20.0.3", dst_ip="10.0.1.254",
                    dst_port=18080, protocol="TCP", application="Unknown tcp",
                    started_at=NOW - timedelta(seconds=45 - i * 2),
                    ended_at=NOW - timedelta(seconds=44 - i * 2), tx_bytes=1_000_000, rx_bytes=100,
                ) for i in range(21)
            ]
            other_port = samples[0].model_copy(update={"record_id": "other", "src_ip": "172.20.0.4",
                                                        "dst_port": 443})
            store.ingest(MetadataBatch(exporter_id="test", source_kind="live",
                                       counter_mode="delta", records=[history, *samples, other_port]))
            analysis = analyze(store, "172.20.0.3", "live", NOW - timedelta(minutes=1), NOW)
            self.assertEqual(analysis.encrypted_records, 0)
            facts = analysis.combined_facts
            self.assertEqual(analysis.eligible_records, 21)
            self.assertTrue(all(f["detection_status"] == "NOT_EVALUATED" for f in facts))
            self.assertTrue(all(f["severity"] == "NONE" for f in facts))
            self.assertTrue(all(all(value is None for value in f["flags"].values()) for f in facts))
            self.assertTrue(all(f["encryption_status"] == "unverified" for f in facts))
            self.assertTrue(all(f["limitations"]["encryption_assumed_unverified"] for f in facts))
            self.assertTrue(any(f.metric == "encryption_status" and f.value == "unverified"
                                for f in build_facts(analysis)))
            self.assertEqual(analyze(store, "172.20.0.4", "live", NOW - timedelta(minutes=1), NOW)
                             .eligible_records, 1)

            from eta_prediction import CoverageNarrative, assess_window
            contexts = []
            chain = Mock()
            chain.invoke.side_effect = lambda payload: (
                contexts.append(payload["context"])
                or CoverageNarrative(explanation="Insufficient history; encryption is unverified.")
            )
            with patch("eta_prediction.local_chain", return_value=chain), \
                    patch("eta_prediction.retrieve_evidence_playbooks", return_value=[]):
                assessment = assess_window(facts)
            self.assertIn("NOT EVALUATED", assessment["reply"])
            self.assertEqual(contexts, [])
            chain.invoke.assert_not_called()

            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)), \
                 patch("ui.main.assess_window", return_value={"reply": "observed result"}) as model:
                client = TestClient(app, headers={"Authorization": "Bearer test"})
                response = client.post("/api/chat", json={"message": "investigate 172.20.0.3",
                    "source_kind": "live", "as_of": NOW.isoformat(), "use_llm": True,
                    "time_window_minutes": 1})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue(response.json()["encryption_unverified"])
                self.assertIn("assumed, not observed", response.json()["formatted_flows"][0])
                self.assertEqual(model.call_args.args[0], analysis.combined_facts)

    def test_dispatch_runs_two_hosts_and_retains_pending_on_saturation(self):
        release = threading.Event()
        both_started = threading.Event()
        started = []
        lock = threading.Lock()

        def work(spool, host, *args):
            with lock:
                started.append(host)
                if len(started) == 2:
                    both_started.set()
            if not release.wait(5):
                raise TimeoutError("test did not release workers")

        with patch("amx_processor.triage_host", side_effect=work), ThreadPoolExecutor(max_workers=2) as executor:
            dispatch = make_dispatch(executor, Mock(), Mock(), "run", pending_limit=2)
            try:
                dispatch("one", [], [], NOW, NOW)
                dispatch("two", [], [], NOW, NOW)
                self.assertTrue(both_started.wait(5))
                with self.assertLogs("amx-processor", level="INFO") as logs:
                    dispatch("one", [], [], NOW, NOW)
                    dispatch("three", [], [], NOW, NOW)
                self.assertTrue(any("already pending" in line for line in logs.output))
                self.assertTrue(any("backlog full" in line for line in logs.output))
                self.assertCountEqual(started, ["one", "two"])
            finally:
                release.set()

    def test_processor_dispatches_unverified_facts_with_provenance(self):
        env = {
            "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
            "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
        }
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, env, clear=True):
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            rows = []
            for i in range(3):
                raw = dict(record(), id="upload-session", seq_num=str(i),
                           src_ip="172.20.0.3", dst_ip="10.0.1.254",
                           dst_port="18080", protocol="6", app_name="Unknown tcp", src_bytes="4000000",
                           dst_bytes="100",
                           start_time=(NOW - timedelta(seconds=40 - i * 10)).strftime("%Y:%m:%d %H:%M:%S.%f"),
                           end_time=(NOW - timedelta(seconds=39 - i * 10)).strftime("%Y:%m:%d %H:%M:%S.%f"))
                raw.pop("ssl_protocol_version")
                rows.append(raw)
            spool.store(rows, seen=NOW.timestamp() - 1)
            dispatched = []
            result = poll_window(spool, store, now=NOW.timestamp(),
                                 dispatch=lambda host, facts, sessions, start, end:
                                 dispatched.append(facts))
            self.assertEqual(result["triggered"], 0)
            self.assertEqual(dispatched, [])
            analysis = analyze(store, "172.20.0.3", "live", NOW - timedelta(seconds=60), NOW)
            fact = analysis.combined_facts[0]
            self.assertEqual(fact["encryption_status"], "unverified")
            self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
            self.assertEqual(fact["severity"], "NONE")
            self.assertIn("unobserved_encryption", fact["abstention_reason_codes"])

    def test_dispatch_skips_acknowledged_revision_but_retries_failures(self):
        session = ("key", "generation", 1)
        with patch("amx_processor.triage_host", side_effect=[True, False, True]) as work, \
             ThreadPoolExecutor(max_workers=1) as executor:
            dispatch = make_dispatch(executor, Mock(), Mock(), "run")
            dispatch("host", [], [session], NOW, NOW)
            executor.submit(lambda: None).result()
            with self.assertLogs("amx-processor", level="INFO") as logs:
                dispatch("host", [], [session], NOW, NOW)
            self.assertTrue(any("No new session revisions" in line for line in logs.output))
            self.assertEqual(work.call_count, 1)
            revised = ("key", "generation", 2)
            dispatch("host", [], [revised], NOW, NOW)
            executor.submit(lambda: None).result()
            dispatch("host", [], [revised], NOW, NOW)
            executor.submit(lambda: None).result()
            self.assertEqual(work.call_count, 3)

    def test_zero_duration_container_flows_are_ingested_without_inventing_rates(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            rows = [
                dict(record(), id=f"container-{i}", src_ip=f"172.20.0.{i}",
                     dst_ip="10.0.1.254", start_time="2025:01:01 00:00:50.000",
                     end_time="2025:01:01 00:00:50.000")
                for i in (3, 4)
            ]
            spool.store(rows, seen=NOW.timestamp() - 1)
            result = poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
            self.assertEqual((result["records"], result["invalid"], result["hosts"]), (2, 0, 2))
            for i in (3, 4):
                ip = f"172.20.0.{i}"
                analysis = analyze(store, ip, "live", NOW - timedelta(seconds=60), NOW)
                self.assertEqual(analysis.evidence[0].record.dst_ip, "10.0.1.254")
                self.assertIsNone(analysis.evidence[0].record.duration)
                self.assertIsNone(analysis.evidence[0].record.tx_rate)
                self.assertIsNone(analysis.combined_facts[0]["tx_rate"])
                self.assertIsNone(analysis.combined_facts[0]["flags"]["extreme_behavioral_deviation"])
                self.assertIn(
                    "extreme_behavioral_deviation",
                    analysis.combined_facts[0]["unavailable_checks"],
                )

    def test_zero_duration_does_not_contribute_to_rate_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(os.path.join(directory, "engine.sqlite"))
            zero = dict(record(), start_time="2025:01:01 00:00:50.000",
                        end_time="2025:01:01 00:00:50.000")
            point = normalize_record(json.dumps(zero).encode())
            history = [
                MetadataRecord(
                    record_id=f"history-{i}", src_ip=point.src_ip, dst_ip=point.dst_ip,
                    dst_port=443, protocol="TLS 1.3", started_at=NOW - timedelta(minutes=3),
                    ended_at=NOW - timedelta(minutes=2), tx_bytes=60, rx_bytes=10,
                )
                for i in range(4)
            ]
            store.ingest(MetadataBatch(exporter_id="baseline", source_kind="live",
                                       counter_mode="delta", records=[*history, point]))
            analysis = analyze(store, point.src_ip, "live", NOW, NOW + timedelta(minutes=1))
            self.assertEqual(analysis.baseline.status, "not_evaluated")
            self.assertIsNone(analysis.baseline.tx_rate_mean)

    def test_peer_expansion_without_mature_history_does_not_trigger(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            history = [
                MetadataRecord(
                    record_id=str(n), src_ip="2001:db8::1", dst_ip="2001:db8::%x" % (n + 10),
                    dst_port=443, protocol="TLS 1.3", started_at=NOW - timedelta(minutes=10 - n),
                    ended_at=NOW - timedelta(minutes=9 - n), tx_bytes=10, rx_bytes=10,
                )
                for n in range(3)
            ]
            store.ingest(MetadataBatch(exporter_id="baseline", source_kind="live",
                                       counter_mode="delta", records=history))
            spool.store([record(dst="2001:db8::20"), dict(record(dst="2001:db8::21"), id="flow-2")],
                        seen=NOW.timestamp() - 10)
            result = poll_window(spool, store, now=NOW.timestamp())
            self.assertEqual(result["triggered"], 0)
            analysis = analyze(store, "2001:db8::1", "live", NOW - timedelta(seconds=60), NOW)
            self.assertEqual(len(analysis.combined_facts), 2)
            self.assertTrue(all(fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
                                for fact in analysis.combined_facts))
            self.assertTrue(all(fact["severity"] == "NONE" for fact in analysis.combined_facts))

    def test_session_window_aggregates_nonoverlapping_interval_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            baseline = MetadataRecord(
                record_id="baseline", src_ip="2001:db8::1", dst_ip="2001:db8::9",
                dst_port=443, protocol="TLS 1.3", started_at=NOW - timedelta(minutes=3),
                ended_at=NOW - timedelta(minutes=2), tx_bytes=10, rx_bytes=10,
            )
            store.ingest(MetadataBatch(exporter_id="baseline", source_kind="live",
                                       counter_mode="delta", records=[baseline]))
            later = dict(record(seq="2", end="2025:01:01 00:00:55.000"),
                         start_time="2025:01:01 00:00:50.000", src_bytes="300")
            spool.store([record(), later], seen=NOW.timestamp() - 1)
            assess = Mock()
            with patch("amx_processor.analyze", wraps=analyze) as analyzer:
                poll_window(spool, store, assess=assess, now=NOW.timestamp())
            session = analyzer.call_args.kwargs["current_flows"][0].record
            self.assertEqual((session.tx_bytes, session.rx_bytes), (400, 20))
            self.assertEqual(session.duration, 15)
            assess.assert_not_called()

    def test_delayed_export_uses_receipt_window_without_training_on_itself(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            baseline = MetadataRecord(
                record_id="baseline", src_ip="2001:db8::1", dst_ip="2001:db8::9",
                dst_port=443, protocol="TLS 1.3", started_at=NOW - timedelta(minutes=5),
                ended_at=NOW - timedelta(minutes=4), tx_bytes=10, rx_bytes=10,
            )
            store.ingest(MetadataBatch(exporter_id="baseline", source_kind="live",
                                       counter_mode="delta", records=[baseline]))
            delayed = dict(record(), start_time="2024:12:31 23:58:50.000",
                           end_time="2024:12:31 23:59:00.000")
            spool.store([delayed], seen=NOW.timestamp() - 1)
            computed = []

            def capture(*args, **kwargs):
                analysis = analyze(*args, **kwargs)
                computed.extend(analysis.combined_facts)
                return analysis

            with patch("amx_processor.analyze", side_effect=capture):
                result = poll_window(spool, store, assess=lambda _: {"reply": "ok"},
                                     now=NOW.timestamp())
            self.assertEqual(result["triggered"], 0)
            self.assertEqual(len(computed), 1)
            self.assertEqual(computed[0]["detection_status"], "NOT_EVALUATED")
            self.assertTrue(computed[0]["limitations"]["amx_export_delayed_over_60_seconds"])

    def test_active_window_expiry_and_duplicate_polls(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            store = Store(os.path.join(directory, "engine.sqlite"))
            spool.store([record()], seen=NOW.timestamp() - 10)
            first = poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
            second = poll_window(spool, store, assess=lambda _: {"reply": "ok"}, now=NOW.timestamp())
            self.assertEqual(first["records"], 1)
            self.assertEqual(second["records"], 1)
            with store.connect() as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM metadata").fetchone()[0], 1)
            expired = poll_window(spool, store, assess=lambda _: {"reply": "ok"},
                                  now=NOW.timestamp() + 901)
            self.assertEqual(expired["records"], 0)
            self.assertEqual(spool.stats()["sessions"], 1)


if __name__ == "__main__":
    unittest.main()
