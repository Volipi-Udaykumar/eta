import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from eta_engine import MetadataBatch, MetadataRecord, Store
from eta_processor_runtime import ProcessorAlreadyRunning, ProcessorLock, lock_held, project_processors


ROOT = Path(__file__).resolve().parents[1]
WORKER = """
import sys
from unittest.mock import Mock, patch
import amx_processor
def poll(*args, **kwargs):
    print("POLL", flush=True)
    return {"records": 0}
sys.argv = ["amx_processor.py", "--spool", "unused", "--interval", "0.1"] + sys.argv[1:]
with patch("amx_processor.FlowSpooler", return_value=Mock()), patch("amx_processor.poll_window", side_effect=poll):
    raise SystemExit(amx_processor.main())
"""


class ProcessorRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = Path(self.tmp.name) / "health.sqlite3"
        self.env = {**os.environ, "ETA_DB_PATH": str(self.database)}
        self.workers = []
        self.addCleanup(self.cleanup_workers)

    def cleanup_workers(self):
        for worker in self.workers:
            if worker.poll() is None:
                worker.terminate()
                worker.wait(timeout=10)
            if worker.stdout:
                worker.stdout.close()
            if worker.stderr:
                worker.stderr.close()

    def start_worker(self, *args):
        worker = subprocess.Popen([sys.executable, "-c", WORKER, *args], cwd=ROOT,
                                  env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.workers.append(worker)
        return worker

    def health(self):
        with sqlite3.connect(self.database) as db:
            return db.execute(
                "SELECT instance_id, pid, checked_at, failure_code FROM processor_owner_health"
            ).fetchone()

    def wait_for_health(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.database.exists():
                try:
                    row = self.health()
                    if row:
                        return row
                except sqlite3.OperationalError:
                    pass
            time.sleep(0.05)
        self.fail("Isolated worker did not write its health heartbeat")

    def test_second_worker_cannot_poll_or_overwrite_owner_and_term_releases_lock(self):
        first = self.start_worker()
        row = self.wait_for_health()
        self.assertEqual(row[1], first.pid)
        second = self.start_worker("--once")
        stdout, stderr = second.communicate(timeout=10)
        self.assertEqual(second.returncode, 1)
        self.assertNotIn("POLL", stdout)
        self.assertIn("already running", stderr)
        self.assertEqual(self.health()[:2], row[:2])
        self.assertTrue(lock_held(self.database))
        first.send_signal(signal.SIGTERM)
        first.wait(timeout=10)
        self.assertEqual(first.returncode, 0)
        self.assertFalse(lock_held(self.database))
        next_worker = self.start_worker("--once")
        stdout, stderr = next_worker.communicate(timeout=10)
        self.assertEqual(next_worker.returncode, 0, stderr)
        self.assertIn("POLL", stdout)
        self.assertEqual(self.health()[1], next_worker.pid)
        self.assertFalse(lock_held(self.database))

    def test_concurrent_starts_have_exactly_one_owner(self):
        workers = [self.start_worker(), self.start_worker()]
        owner = self.wait_for_health()
        winner = next(worker for worker in workers if worker.pid == owner[1])
        loser = next(worker for worker in workers if worker.pid != owner[1])
        stdout, stderr = loser.communicate(timeout=10)
        self.assertEqual(loser.returncode, 1)
        self.assertNotIn("POLL", stdout)
        self.assertIn("already running", stderr)
        self.assertIsNone(winner.poll())
        self.assertEqual(self.health()[:2], owner[:2])

    def test_status_excludes_different_project_or_database(self):
        other = Path(self.tmp.name) / "other"
        commands = (
            f"101 {sys.executable} -u {ROOT}/amx_processor.py --spool test\n"
            f"102 {sys.executable} -u {ROOT}/amx_processor.py --spool test\n"
            f"103 {sys.executable} -u {other}/amx_processor.py --spool test\n"
            f"104 {sys.executable} -c amx_processor.py\n"
        )
        with patch("eta_processor_runtime.subprocess.check_output", return_value=commands), \
                patch("eta_processor_runtime.process_directory", return_value=ROOT), \
                patch("eta_processor_runtime.process_database", side_effect=lambda pid, _: (
                    self.database if pid != 102 else other / "data/eta.sqlite3").resolve()):
            workers = project_processors(ROOT, self.database)
        self.assertEqual([worker["pid"] for worker in workers], [101])

    def test_status_recognizes_lock_owner_started_outside_project_directory(self):
        with ProcessorLock(self.database) as owner:
            command = f"{owner.pid} {sys.executable} -u {ROOT}/amx_processor.py --spool test"
            with patch("eta_processor_runtime.subprocess.check_output", return_value=command), \
                    patch("eta_processor_runtime.process_directory", return_value=Path(self.tmp.name)), \
                    patch("eta_processor_runtime.process_database") as lookup:
                workers = project_processors(ROOT, self.database)
            self.assertEqual([worker["pid"] for worker in workers], [owner.pid])
            lookup.assert_not_called()

    def test_failure_waits_at_least_poll_interval(self):
        from types import SimpleNamespace
        from amx_processor import CollectorError, poll_loop

        store = Store(str(self.database))
        stop = Mock()
        stop.is_set.side_effect = [False, True]
        args = SimpleNamespace(workers=1, interval=30, once=False)
        with ProcessorLock(self.database) as owner, \
                patch("amx_processor.poll_window", side_effect=CollectorError(
                    "Collector request timed out.", "CONNECTIVITY_FAILED")), \
                self.assertLogs("amx-processor", level="ERROR"):
            self.assertEqual(poll_loop(args, ("host", "jump", "key", "known"), owner,
                                       Mock(), store, "test-run", stop), 0)
        self.assertGreaterEqual(stop.wait.call_args.args[0], 30)
        self.assertEqual(self.health()[3], "CONNECTIVITY_FAILED")

    def test_health_and_owner_update_roll_back_together(self):
        store = Store(str(self.database))
        with ProcessorLock(self.database) as owner:
            store.record_processor_health(True, 30, "ssh", owner=owner)
            before_owner = self.health()
            with store.connect() as db:
                before_health = tuple(db.execute("SELECT * FROM processor_health").fetchone())
                db.execute("""CREATE TRIGGER reject_owner BEFORE UPDATE ON processor_owner_health
                              BEGIN SELECT RAISE(ABORT, 'reject test update'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                store.record_processor_health(False, 30, "ssh", owner=owner,
                                              failure_code="CONNECTIVITY_FAILED")
            self.assertEqual(self.health(), before_owner)
            with store.connect() as db:
                self.assertEqual(tuple(db.execute("SELECT * FROM processor_health").fetchone()), before_health)

    def test_non_owner_health_write_rejected_and_canonical_alias_shares_lock(self):
        store = Store(str(self.database))
        alias = Path(self.tmp.name) / "alias"
        alias.symlink_to(self.database.parent, target_is_directory=True)
        with ProcessorLock(self.database) as owner:
            store.record_processor_health(True, 30, "ssh", owner=owner)
            before = self.health()
            with self.assertRaises(ProcessorAlreadyRunning):
                with ProcessorLock(alias / self.database.name):
                    pass
            with self.assertRaises(ProcessorAlreadyRunning):
                store.record_processor_health(False, 30, "ssh")
            self.assertEqual(self.health(), before)
        with self.assertRaises(ProcessorAlreadyRunning):
            store.record_processor_health(False, 30, "ssh", owner=owner)
        self.assertEqual(self.health(), before)

    def test_timeout_preserves_success_and_api_rows_with_independent_liveness(self):
        from fastapi.testclient import TestClient
        from types import SimpleNamespace
        from ui.main import app
        from amx_processor import RemoteSpool

        store = Store(str(self.database))
        now = datetime.now(timezone.utc)
        point = MetadataRecord(record_id="retained-live", src_ip="192.0.2.1", dst_ip="192.0.2.2",
                               dst_port=443, protocol="HTTPS", tx_bytes=100, rx_bytes=10,
                               started_at=now - timedelta(hours=1),
                               ended_at=now - timedelta(minutes=59), tls_version="TLS 1.3")
        store.ingest(MetadataBatch(exporter_id="fixture", source_kind="live",
                                   counter_mode="delta", records=[point]))
        store.ingest(MetadataBatch(exporter_id="fixture", source_kind="demo",
                                   counter_mode="delta", records=[point]))
        with ProcessorLock(self.database) as owner:
            with patch("eta_engine.utc_now", return_value=now - timedelta(seconds=10)):
                store.record_processor_health(True, 30, "ssh", owner=owner)
            spool = RemoteSpool("collector", "jump", "sentinel-secret", "known")
            with patch("amx_processor.subprocess.run", side_effect=subprocess.TimeoutExpired(
                    ["sentinel-secret"], 60)):
                with self.assertRaises(OSError) as raised:
                    spool.request({"operation": "snapshot"})
            with patch("eta_engine.utc_now", return_value=now):
                store.record_processor_health(False, 30, "ssh", owner=owner,
                                              failure_code=raised.exception.code)
            with store.connect() as db:
                success = db.execute("SELECT last_success_at FROM processor_health").fetchone()[0]
            self.assertEqual(success, (now - timedelta(seconds=10)).isoformat())
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)), \
                    patch.dict(os.environ, {"ETA_API_TOKEN": "test-token"}):
                response = TestClient(app).get("/api/live/flows", headers={"Authorization": "Bearer test-token"})
            self.assertEqual(response.status_code, 200)
            health = response.json()["poller_health"]
            self.assertEqual(health["status"], "error")
            self.assertEqual(health["failure_code"], "CONNECTIVITY_FAILED")
            self.assertEqual(health["processor"]["status"], "running")
            self.assertEqual(health["last_success_at"], success)
            self.assertIn("network administrator", health["message"])
            self.assertNotIn("sentinel-secret", response.text)
            self.assertEqual([flow["record_id"] for flow in response.json()["flow_records"]], ["retained-live"])
            self.assertEqual(response.json()["analysis_status"], "not_evaluated")
