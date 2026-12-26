import os
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from eta_processor_runtime import ProcessorLock


ROOT = Path(__file__).resolve().parents[1]


class LocalDemoControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "workspace path"
        self.root.mkdir()
        for directory in ("scripts", "deploy", ".venv/bin"):
            (self.root / directory).mkdir(parents=True)
        shutil.copy(ROOT / "scripts/eta-demo.sh", self.root / "scripts/eta-demo.sh")
        shutil.copy(ROOT / "scripts/verify_demo_process.py", self.root / "scripts/verify_demo_process.py")
        shutil.copy(ROOT / "eta_processor_runtime.py", self.root / "eta_processor_runtime.py")
        (self.root / ".venv/bin/python").symlink_to(ROOT / ".venv/bin/python")
        (self.root / "uvicorn.py").write_text(
            "import http.server, sys\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            " def do_GET(self):\n"
            "  self.send_response(200 if self.path == '/health' else 404)\n"
            "  self.end_headers()\n"
            " def log_message(self, *args): pass\n"
            "http.server.HTTPServer(('127.0.0.1', int(sys.argv[-1])), Handler).serve_forever()\n"
        )
        (self.root / "amx_processor.py").write_text(
            "import time\nwhile True: time.sleep(1)\n"
        )
        (self.root / "deploy/run_local_demo.sh").write_text(
            '#!/bin/bash\nexec "$PWD/.venv/bin/python" -u amx_processor.py --spool test\n'
        )
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.env = {**os.environ, "ETA_DEMO_PORT": str(port), "ETA_API_TOKEN": "test-token"}
        self.env["ETA_DB_PATH"] = str(self.root / "data/eta.sqlite3")
        self.addCleanup(self.stop)

    def command(self, action):
        return subprocess.run(
            ["bash", str(self.root / "scripts/eta-demo.sh"), action],
            env=self.env, cwd=self.root, text=True, capture_output=True, timeout=50,
        )

    def stop(self):
        self.command("stop")

    def test_help_and_invalid(self):
        self.assertEqual(self.command("help").returncode, 0)
        self.assertEqual(self.command("invalid").returncode, 2)

    def test_start_idempotent_status_and_stop(self):
        first = self.command("start")
        self.assertEqual(first.returncode, 0, first.stderr)
        state = self.root / ".run/eta-demo"
        before = [(state / f"{name}.pid").read_text() for name in ("api", "processor")]
        self.assertIn("processor: running", first.stdout)
        self.assertEqual(self.command("start").returncode, 0)
        self.assertEqual(before, [(state / f"{name}.pid").read_text() for name in ("api", "processor")])
        self.assertIn("processor: running", self.command("status").stdout)
        self.assertEqual(self.command("stop").returncode, 0)
        self.assertIn("api: stopped", self.command("status").stdout)

    def test_restart_replaces_owned_processes(self):
        self.assertEqual(self.command("start").returncode, 0)
        pidfile = self.root / ".run/eta-demo/api.pid"
        old = pidfile.read_text()
        result = self.command("restart")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(old, pidfile.read_text())

    def test_status_preserves_uninspectable_pid(self):
        state = self.root / ".run/eta-demo"
        state.mkdir(parents=True)
        (state / "api.pid").write_text("99999999\nnot-a-real-start-time\n")
        result = self.command("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("api: PID-file ownership unverified", result.stdout)
        self.assertTrue((state / "api.pid").exists())

    def test_reused_pid_is_not_signaled(self):
        state = self.root / ".run/eta-demo"
        state.mkdir(parents=True)
        (state / "api.pid").write_text(f"{os.getpid()}\nnot-a-real-start-time\n")
        result = self.command("stop")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to signal", result.stderr)
        status = self.command("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("PID-file ownership unverified", status.stdout)
        self.assertIn("Processor database:", status.stdout)
        (state / "api.pid").unlink()

    def test_occupied_port_listener_is_not_stopped(self):
        listener = subprocess.Popen(
            [str(ROOT / ".venv/bin/python"), "-c",
             "import socket,sys,time; s=socket.socket(); "
             "s.bind(('127.0.0.1',int(sys.argv[1]))); s.listen(); print('ready',flush=True); "
             "time.sleep(60)", self.env["ETA_DEMO_PORT"]],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(listener.stdout.readline().strip(), "ready")
            result = self.command("start")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("refusing to stop", result.stderr)
            self.assertIsNone(listener.poll())
        finally:
            if listener.poll() is None:
                listener.terminate()
                listener.wait(timeout=5)
            listener.stdout.close()
            listener.stderr.close()

    def test_external_processor_with_differently_cased_path_is_not_duplicated(self):
        alias = self.root.parent / self.root.name.upper()
        if not alias.exists():
            alias.symlink_to(self.root, target_is_directory=True)
            self.addCleanup(alias.unlink)
        process = subprocess.Popen(
            [str(alias / ".venv/bin/python"), "-u", "amx_processor.py", "--spool", "test"],
            cwd=alias, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            result = self.command("start")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"Verified processor PID {process.pid}:", result.stdout)
            self.assertFalse((self.root / ".run/eta-demo/processor.pid").exists())
            self.assertIsNone(process.poll())
        finally:
            process.terminate()
            process.wait(timeout=5)

    def test_failed_processor_stops_only_new_api(self):
        (self.root / "amx_processor.py").write_text(
            'import sys\nprint("processor failed", file=sys.stderr)\nsys.exit(1)\n'
        )
        result = self.command("start")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Processor start failed", result.stderr)
        self.assertIn("processor failed", result.stderr)
        status = self.command("status")
        self.assertIn("api: stopped", status.stdout)
        self.assertIn("processor: stopped", status.stdout)

    def test_status_reports_all_verified_workers_but_not_unrelated_process(self):
        workers = []
        try:
            for _ in range(2):
                workers.append(subprocess.Popen(
                    [str(self.root / ".venv/bin/python"), "-u", "amx_processor.py", "--spool", "test"],
                    cwd=self.root, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                ))
            unrelated = subprocess.Popen(
                [str(ROOT / ".venv/bin/python"), "-c", "import time; time.sleep(60)"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            workers.append(unrelated)
            result = self.command("status")
            self.assertEqual(result.returncode, 0, result.stderr)
            for worker in workers[:2]:
                self.assertIn(f"Verified processor PID {worker.pid}:", result.stdout)
            self.assertNotIn(f"Verified processor PID {unrelated.pid}:", result.stdout)
            self.assertIn("multiple verified processors", result.stdout)
            start = self.command("start")
            self.assertEqual(start.returncode, 0, start.stderr)
            self.assertFalse((self.root / ".run/eta-demo/processor.pid").exists())
        finally:
            for worker in workers:
                worker.terminate()
                worker.wait(timeout=5)

    def test_held_lock_prevents_start_despite_stale_pid_file(self):
        state = self.root / ".run/eta-demo"
        state.mkdir(parents=True)
        (state / "processor.pid").write_text("99999999\nnot-a-real-start-time\n")
        with ProcessorLock(self.env["ETA_DB_PATH"]):
            result = self.command("start")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Processor lock: held", result.stdout)
            self.assertFalse((state / "processor.pid").exists())

    def test_status_reports_stale_collector_and_last_live_record(self):
        database = self.root / "live.sqlite3"
        with sqlite3.connect(database) as db:
            db.execute("CREATE TABLE metadata (source_kind TEXT, received_at TEXT)")
            db.execute("INSERT INTO metadata VALUES ('live', '2026-01-01T00:00:00+00:00')")
            db.execute("CREATE TABLE processor_health (id INTEGER, checked_at TEXT, last_success_at TEXT, successful INTEGER, interval_seconds REAL)")
            old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            db.execute("INSERT INTO processor_health VALUES (1, ?, ?, 1, 30)", (old, old))
        self.env["ETA_DB_PATH"] = str(database)
        result = self.command("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Latest live record received: 2026-01-01", result.stdout)
        self.assertIn("Collector poll: stale", result.stdout)

    def test_missing_token_does_not_stop_existing_listener(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", int(self.env["ETA_DEMO_PORT"])))
            sock.listen()
            self.env.pop("ETA_API_TOKEN")
            self.env["ETA_API_TOKEN_FILE"] = str(self.root / "missing-token")
            result = self.command("start")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No API token configured", result.stderr)
            self.assertIn("refusing to stop", result.stderr)
            self.assertEqual(sock.getsockname()[1], int(self.env["ETA_DEMO_PORT"]))

    def test_start_and_stop_without_token(self):
        self.env.pop("ETA_API_TOKEN")
        self.env["ETA_API_TOKEN_FILE"] = str(self.root / "missing-token")
        result = self.command("start")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No API token configured", result.stderr)
        self.assertIn("processor: running", result.stdout)
        self.assertEqual(self.command("stop").returncode, 0)
        self.assertIn("api: stopped", self.command("status").stdout)


if __name__ == "__main__":
    unittest.main()
