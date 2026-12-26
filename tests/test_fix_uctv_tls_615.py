import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class UCTVEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        bin_dir = directory / "bin"
        bin_dir.mkdir()
        key = directory / "key"
        known = directory / "known"
        key.touch()
        known.touch()
        self.log = directory / "calls"
        ssh = bin_dir / "ssh"
        ssh.write_text(
            "#!/bin/bash\n"
            "host=\n"
            'for arg in "$@"; do case "$arg" in ubuntu@10.0.1.*) host="$arg";; esac; done\n'
            'for arg in "$@"; do mode="$arg"; done\n'
            'echo "$host $mode" >> "$TEST_LOG"\n'
            'cat >/dev/null\n'
            'if [[ "$host $mode" == "${TEST_FAIL:-none}" ]]; then exit 1; fi\n'
        )
        ssh.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "ETA_DEMO_SSH_KEY": str(key),
            "ETA_DEMO_KNOWN_HOSTS": str(known),
            "TEST_LOG": str(self.log),
        }

    def run_script(self, *args, **env):
        return subprocess.run(
            ["bash", str(ROOT / "fix_uctv_tls_615.sh"), *args],
            env={**self.env, **env}, text=True, capture_output=True, timeout=15,
        )

    def test_requires_explicit_apply(self):
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())

    def test_preflights_both_before_sequential_changes(self):
        result = self.run_script("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().splitlines(), [
            "ubuntu@10.0.1.87 preflight",
            "ubuntu@10.0.1.254 preflight",
            "ubuntu@10.0.1.87 apply",
            "ubuntu@10.0.1.254 apply",
        ])

    def test_failure_does_not_continue_to_other_agent(self):
        result = self.run_script("--apply", TEST_FAIL="ubuntu@10.0.1.87 apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("ubuntu@10.0.1.254 apply", self.log.read_text())


if __name__ == "__main__":
    unittest.main()
