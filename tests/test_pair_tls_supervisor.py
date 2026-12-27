import os
import json
import select
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import pair_tls_supervisor as supervisor


class PairSupervisorTests(unittest.TestCase):
    def test_failure_thresholds(self):
        policy = supervisor.FailurePolicy()
        self.assertTrue(policy.record(False))

        policy = supervisor.FailurePolicy()
        for _ in range(98):
            self.assertFalse(policy.record(True))
        self.assertFalse(policy.record(False))
        self.assertFalse(policy.record(False))
        self.assertTrue(policy.record(False))

        policy = supervisor.FailurePolicy()
        for _ in range(300):
            self.assertFalse(policy.record(True))
        for _ in range(4):
            self.assertFalse(policy.record(False))
        self.assertTrue(policy.record(False))

    def test_container_client_watchdog_stops_curl_on_input_eof(self):
        with tempfile.TemporaryDirectory() as temporary:
            fake = Path(temporary) / "curl"
            fake.write_text("#!/bin/sh\ncat <&3 >/dev/null\necho $$\nexec sleep 30\n")
            fake.chmod(0o700)
            command = supervisor.curl_command(
                "victim_gen_1", "10.0.1.87", 18101, "1.3", 200, "GET",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                123, "/tmp/lab-ca.crt", True,
            )
            shell = command[-1]
            self.assertIn("--cacert /proc/self/fd/3", shell)
            self.assertNotIn("--insecure", shell)
            process = subprocess.Popen(
                ["sh", "-c", shell], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
                env={**os.environ, "PATH": temporary + os.pathsep + os.environ["PATH"]},
            )
            try:
                self.assertTrue(process.stdout.readline().strip().isdigit())
                process.stdin.close()
                self.assertNotEqual(process.wait(timeout=4), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)
                if not process.stdin.closed:
                    process.stdin.close()
                process.stdout.close()
                process.stderr.close()

    def test_host_curl_fallback_uses_namespace_and_ca(self):
        command = supervisor.curl_command(
            "victim_gen_1", "10.0.1.87", 18101, "1.3", 1400, "POST",
            "unused", 123, "/tmp/lab-ca.crt", False,
        )
        self.assertEqual(command[:5], ["nsenter", "-t", "123", "-n", "curl"])
        self.assertIn("/tmp/lab-ca.crt", command)
        self.assertIn("--data-binary", command)
        self.assertNotIn("--insecure", command)

    def test_unexpected_client_error_stops_supervisor(self):
        worker = object.__new__(supervisor.Supervisor)
        worker.args = types.SimpleNamespace(start_at=0, duration=30, interval=1, count=1)
        worker.host = supervisor.HOSTS["traffic"]
        worker.stop = threading.Event()
        worker.lock = threading.Lock()
        worker.policy = supervisor.FailurePolicy()
        worker.reason = "running"
        with mock.patch.object(supervisor.Supervisor, "run_client", side_effect=RuntimeError("failed")), \
                mock.patch.object(supervisor.Supervisor, "record") as record:
            worker.worker(1)
        self.assertTrue(worker.stop.is_set())
        self.assertEqual(worker.policy.failed, 1)
        record.assert_called_once()

    def test_dry_run_rejects_more_than_eight_hours(self):
        command = [
            sys.executable, str(ROOT / "scripts/pair_tls_supervisor.py"), "--dry-run",
            "--state", "/tmp/unused-pair-test", "--role", "traffic",
            "--ca", "/tmp/ca", "--cert", "/tmp/cert", "--key", "/tmp/key",
        ]
        valid = subprocess.run(command + ["--max-seconds", "28800"],
                               capture_output=True, text=True, timeout=5)
        self.assertEqual(valid.returncode, 0)
        self.assertEqual(json.loads(valid.stdout)["max_seconds"], 28800)
        invalid = subprocess.run(command + ["--max-seconds", "28801"],
                                 capture_output=True, text=True, timeout=5)
        self.assertNotEqual(invalid.returncode, 0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux parent-death signal")
    def test_guarded_child_exits_when_parent_is_killed(self):
        child = (
            "import os,signal,sys;"
            "sys.path.insert(0,sys.argv[1]);"
            "from pair_tls_endpoint import parent_death_guard;"
            "parent_death_guard(int(sys.argv[2]));"
            "print('READY',flush=True);"
            "signal.pause()"
        )
        parent = (
            "import os,signal,subprocess,sys;"
            "subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2],str(os.getpid())]);"
            "signal.pause()"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", parent, child, str(ROOT / "scripts")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            readable, _, _ = select.select([process.stdout], [], [], 5)
            self.assertTrue(readable, "child did not start")
            self.assertEqual(process.stdout.readline().strip(), b"READY")
            process.kill()
            process.wait(timeout=3)
            readable, _, _ = select.select([process.stdout], [], [], 5)
            self.assertTrue(readable, "child kept output pipe open")
            self.assertEqual(process.stdout.read(), b"")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)
            process.stdout.close()
            process.stderr.close()


if __name__ == "__main__":
    unittest.main()
