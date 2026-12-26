import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class FMNetworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        self.bin = directory / "bin"
        self.bin.mkdir()
        self.calls = directory / "openstack-calls"
        self.remote = directory / "remote-checks"
        key = directory / "key"
        known = directory / "known"
        key.touch()
        known.touch()
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "ETA_DEMO_SSH_KEY": str(key),
            "ETA_DEMO_KNOWN_HOSTS": str(known),
            "TEST_CALLS": str(self.calls),
            "TEST_REMOTE": str(self.remote),
        }
        self.executable("ssh", '#!/bin/sh\ncat >> "$TEST_REMOTE"\nexit "${TEST_SSH_FAIL:-0}"\n')
        self.executable(
            "openstack",
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >> "$TEST_CALLS"\n'
            'case "$*" in\n'
            '*"port list"*) echo "${TEST_PORT:-11111111-1111-1111-1111-111111111111}";;\n'
            "*\"port show\"*) echo '{\"security_group_ids\":[\"22222222-2222-2222-2222-222222222222\"]}';;\n"
            '*"security group rule list"*) [ "${TEST_RULE_FAIL:-0}" = 0 ] || exit 1; echo rules;;\n'
            '*"router list"*) echo routers;;\n'
            '*) echo unexpected >&2; exit 1;;\n'
            "esac\n",
        )

    def executable(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)

    def run_script(self, **env):
        return subprocess.run(
            ["bash", str(ROOT / "fix_fm_and_network.sh")],
            env={**self.env, **env}, text=True, capture_output=True, timeout=15,
        )

    def test_inspects_each_path_and_reports_no_changes(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("Security group 22222222"), 4)
        self.assertIn("No FM or OpenStack configuration was changed", result.stdout)
        self.assertIn("do not verify packet delivery", result.stdout)
        self.assertIn("TCP 11443", result.stdout)
        self.assertIn("10.0.3.8 data port", result.stdout)
        self.assertIn("ALL groups", result.stdout)
        calls = self.calls.read_text().splitlines()
        self.assertIn("port list --fixed-ip ip-address=10.0.3.8 -f value -c ID", calls)
        self.assertTrue(all(
            call.startswith(("port list ", "port show ", "security group rule list ", "router list "))
            for call in calls
        ))
        remote = self.remote.read_text()
        self.assertIn("LimitNOFILESoft", remote)
        self.assertIn('exit "$agent_status"', remote)
        self.assertNotIn("systemctl restart", remote)
        self.assertNotIn("systemctl start ", remote)

    def test_failed_agent_inspection_is_not_reported_as_success(self):
        result = self.run_script(TEST_SSH_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("workload inspection failed", result.stderr)
        self.assertIn("Port for 10.0.3.8", result.stdout)

    def test_inactive_agent_still_collects_routes_and_returns_failure(self):
        self.executable(
            "systemctl",
            '#!/bin/sh\ncase "$1" in\n'
            'show) echo ActiveState=failed;;\n'
            'is-active) exit 1;;\n'
            '*) exit 2;;\nesac\n',
        )
        self.executable("ip", '#!/bin/sh\nprintf "ip %s\\n" "$*"\n')
        self.executable("cat", '#!/bin/sh\nprintf "00:00:00:00:00:01\\n"\n')
        script = (ROOT / "fix_fm_and_network.sh").read_text()
        remote = script.split("<<'REMOTE'\n", 1)[1].split("\nREMOTE", 1)[0]
        remote = remote.replace('"/sys/class/net/$bridge/bridge"', '"$TEST_BRIDGE"')
        result = subprocess.run(
            ["bash", "-s", "--", "test-bridge"], input=remote,
            env={**self.env, "TEST_BRIDGE": self.tmp.name},
            text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent is not active", result.stderr)
        self.assertIn("route get 10.0.3.8", result.stdout)
        self.assertIn("route get 10.0.3.179", result.stdout)

    def test_ambiguous_port_or_failed_rule_query_is_reported(self):
        for env in (
            {"TEST_PORT": "11111111-1111-1111-1111-111111111111\n22222222-2222-2222-2222-222222222222"},
            {"TEST_RULE_FAIL": "1"},
        ):
            result = self.run_script(**env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ERROR:", result.stderr)


if __name__ == "__main__":
    unittest.main()
