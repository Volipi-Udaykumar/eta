import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DemoControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.root / "deploy").mkdir()
        (self.root / "deploy" / "docker-demo-current-known-hosts").touch()
        self.key = self.root / "key"
        self.key.touch()
        self.log = self.root / "calls"
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "ETA_DEMO_SSH_KEY": str(self.key),
            "TEST_LOG": str(self.log),
        }
        self.env.pop("ETA_DEMO_KNOWN_HOSTS", None)
        self.executable("sudo", '#!/bin/sh\n[ "$1" != -A ] || shift\nexec "$@"\n')
        self.executable(
            "systemctl",
            '#!/bin/sh\n'
            'echo "$*" >> "$TEST_LOG"\n'
            'case "$1" in\n'
            'show) [ "${TEST_SHOW_FAIL:-0}" = 0 ] || exit 1; echo "${TEST_LOAD_STATE:-not-found}";;\n'
            'stop) [ "${TEST_STOP_FAIL:-0}" = 0 ] || exit 1;;\n'
            'is-active) exit 0;;\n'
            'status) exit "${TEST_STATUS_CODE:-0}";;\n'
            'esac\n',
        )
        self.executable(
            "ssh",
            '#!/bin/bash\n'
            'for arg in "$@"; do last="$arg"; done\n'
            'case "$last" in\n'
            '*traffic_personas.sh*) exit 0;;\n'
            '*systemctl\\ show*) exec bash -c "$last";;\n'
            '10.0.1.87|10.0.1.254) TEST_HOST="$last" exec bash -s -- "$last";;\n'
            '*) echo "Unexpected SSH command" >&2; exit 1;;\n'
            'esac\n',
        )

    def executable(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)
        return path

    def run_control(self, **env):
        return subprocess.run(
            ["bash", str(self.root / "demo_ctl.sh"), "stop"],
            env={**self.env, **env}, text=True, capture_output=True, timeout=15,
        )

    def test_missing_listener_is_idempotent(self):
        shutil.copy(ROOT / "demo_ctl.sh", self.root)
        for _ in range(2):
            result = self.run_control()
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("stop eta-demo-https.service", self.log.read_text())

    def test_failed_show_with_not_found_status_still_stops_other_components(self):
        shutil.copy(ROOT / "demo_ctl.sh", self.root)
        result = self.run_control(TEST_SHOW_FAIL="1", TEST_STATUS_CODE="4")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already stopped", result.stdout)
        self.assertNotIn("stop eta-demo-https.service", self.log.read_text())

    def test_stop_processor_is_local_and_idempotent(self):
        shutil.copy(ROOT / "demo_ctl.sh", self.root)
        for _ in range(2):
            result = subprocess.run(
                ["bash", str(self.root / "demo_ctl.sh"), "stop-processor"],
                env=self.env, text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("already stopped", result.stdout)
        self.assertFalse(self.log.exists(), "processor-only stop must not contact demo hosts")

    def test_processor_launcher_uses_configured_ssh_and_scope(self):
        shutil.copy(ROOT / "deploy" / "run_local_demo.sh", self.root / "deploy")
        python = self.root / ".venv" / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nprintf "scope=%s\\n" "${ETA_LIVE_SOURCE_CIDR:-}"\nprintf "projection=%s\\n" "$ETA_PURE_LIVE_DB"\nprintf "session=%s\\n" "$ETA_LIVE_SESSION_DB"\n')
        python.chmod(0o755)
        result = subprocess.run(
            ["bash", str(self.root / "deploy" / "run_local_demo.sh"), "processor"],
            env={**self.env, "ETA_COLLECTOR_SSH_HOST": "operator@collector.test",
                 "ETA_COLLECTOR_SSH_JUMP": "operator@jump.test", "ETA_COLLECTOR_SSH_KEY": "/test/key",
                 "ETA_COLLECTOR_SSH_KNOWN_HOSTS": "/test/known", "ETA_LIVE_SOURCE_CIDR": "192.0.2.0/24",
                 "ETA_PURE_LIVE_DB": "/test/pure.sqlite3", "ETA_LIVE_SESSION_DB": "/test/session.sqlite3"},
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in ("operator@collector.test", "operator@jump.test", "/test/key",
                         "/test/known", "scope=192.0.2.0/24", "projection=/test/pure.sqlite3", "session=/test/session.sqlite3"):
            self.assertIn(expected, result.stdout)

        env = {**self.env, "ETA_LIVE_SOURCE_CIDR": "192.0.2.0/24"}
        env.pop("ETA_PURE_LIVE_DB", None)
        result = subprocess.run(["bash", str(self.root / "deploy" / "run_local_demo.sh"), "processor"],
                                env=env, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"projection={self.root}/data/pure-live.sqlite3", result.stdout)
        self.assertIn(f"session={self.root}/data/live-sessions.sqlite3", result.stdout)
        env.pop("ETA_API_TOKEN", None)
        env["ETA_API_TOKEN_FILE"] = str(self.root / "nonexistent-token")
        result = subprocess.run(["bash", str(self.root / "deploy" / "run_local_demo.sh"), "api"],
                    env=env, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"session={self.root}/data/live-sessions.sqlite3", result.stdout)
        self.assertIn("protected API actions remain unavailable", result.stderr)

    def test_listener_stop_and_query_failures_are_reported(self):
        shutil.copy(ROOT / "demo_ctl.sh", self.root)
        for env in (
            {"TEST_LOAD_STATE": "loaded", "TEST_STOP_FAIL": "1"},
            {"TEST_SHOW_FAIL": "1"},
            {"TEST_LOAD_STATE": "error"},
        ):
            result = self.run_control(**env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Stop was incomplete", result.stderr)

    def test_repair_uses_launcher_then_checks_both_listener_bindings(self):
        shutil.copy(ROOT / "fix_listeners_and_processor.sh", self.root)
        control = self.root / "demo_ctl.sh"
        control.write_text('#!/bin/sh\necho "control $1" >> "$TEST_LOG"\n')
        self.executable("sleep", '#!/bin/sh\necho "sleep $1" >> "$TEST_LOG"\n')
        self.executable(
            "ss",
            '#!/bin/sh\n'
            'echo "LISTEN 0 64 ${TEST_BIND_HOST:-$TEST_HOST}:18080 0.0.0.0:* users:((python3))"\n',
        )
        result = subprocess.run(
            ["bash", str(self.root / "fix_listeners_and_processor.sh")],
            env=self.env, text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.log.read_text().splitlines()
        self.assertEqual(lines[:3], ["control stop", "sleep 45", "control start"])
        self.assertEqual(lines.count("is-active --quiet eta-demo-https.service"), 2)
        failure = subprocess.run(
            ["bash", str(self.root / "fix_listeners_and_processor.sh")],
            env={**self.env, "TEST_BIND_HOST": "127.0.0.1"},
            text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("no listener bound to 10.0.1.87:18080", failure.stderr)


if __name__ == "__main__":
    unittest.main()
