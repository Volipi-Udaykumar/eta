import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HOSTS = ("10.0.1.87", "10.0.1.254")


class UCTVFileLimitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        self.log = self.directory / "calls"
        for name in ("key", "known"):
            (self.directory / name).touch()
        for host in HOSTS:
            dropin = self.directory / host / "dropin"
            dropin.mkdir(parents=True)
            (dropin / "override.conf").write_text(
                '[Service]\nEnvironment="KEEP_SETTING=yes"\n'
                "Restart=on-failure\nLimitNOFILE=1024\nLimitNOFILESoft=1024\n"
            )
        scripts = {
            "ssh": """#!/usr/bin/env python3
import os, subprocess, sys
from pathlib import Path
host = next(a.split("@")[1] for a in sys.argv[1:] if a.startswith("ubuntu@10.0.1."))
mode = sys.argv[-1]
root = Path(os.environ["TEST_DIRECTORY"]) / host
with open(os.environ["TEST_LOG"], "a") as f:
    f.write(host + " " + mode + "\\n")
source = sys.stdin.read().replace("/etc/systemd/system/uctv.service.d", str(root / "dropin"))
source = source.replace("/proc/", str(root / "proc") + "/")
result = subprocess.run(["bash", "-s", "--", mode], input=source, text=True,
                        env={**os.environ, "MOCK_ROOT": str(root), "MOCK_HOST": host})
sys.exit(result.returncode)
""",
            "systemctl": """#!/usr/bin/env python3
import os, re, sys
from pathlib import Path
root = Path(os.environ["MOCK_ROOT"])
args = sys.argv[1:]
if args[0] == "show":
    prop = args[args.index("-p") + 1]
    if prop == "LoadState":
        print("loaded")
    elif prop == "MainPID":
        print("43210")
    elif prop in ("LimitNOFILE", "LimitNOFILESoft"):
        text = (root / "dropin" / "override.conf").read_text()
        pairs = re.findall(r"^LimitNOFILE=(\\d+):(\\d+)$", text, re.M)
        if not pairs:
            sys.exit("Mock: missing canonical directive")
        print("1024" if os.environ.get("TEST_BAD_EFFECTIVE") else
              pairs[-1][prop == "LimitNOFILE"])
    else:
        sys.exit("Mock: unsupported property " + prop)
elif args[0] == "restart":
    with open(os.environ["TEST_LOG"], "a") as f:
        f.write(os.environ["MOCK_HOST"] + " restart\\n")
    proc = root / "proc" / "43210"
    proc.mkdir(parents=True, exist_ok=True)
    soft = "1024" if os.environ.get("TEST_BAD_PROCESS") else "524288"
    (proc / "limits").write_text("Max open files  " + soft + "  524288  files\\n")
elif args[0] not in ("daemon-reload", "is-active"):
    sys.exit("Mock: unsupported systemctl operation")
""",
            "chmod": "#!/bin/bash\nexit 0\n",
            "chown": "#!/bin/bash\nexit 0\n",
        }
        for name, text in scripts.items():
            path = bin_dir / name
            path.write_text(text)
            path.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "ETA_DEMO_SSH_KEY": str(self.directory / "key"),
            "ETA_DEMO_KNOWN_HOSTS": str(self.directory / "known"),
            "TEST_DIRECTORY": str(self.directory),
            "TEST_LOG": str(self.log),
        }

    def run_script(self, *args, **env):
        return subprocess.run(
            ["bash", str(ROOT / "fix_uctv_fd_limit.sh"), *args],
            env={**self.env, **env}, text=True, capture_output=True, timeout=20,
        )

    def test_requires_explicit_apply_before_ssh(self):
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())

    def test_preserves_other_settings_and_reapplication_is_idempotent(self):
        for _ in range(2):
            result = self.run_script("--apply")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for host in HOSTS:
            dropin = self.directory / host / "dropin"
            text = (dropin / "override.conf").read_text()
            self.assertIn('Environment="KEEP_SETTING=yes"', text)
            self.assertIn("Restart=on-failure", text)
            self.assertEqual(text.count("LimitNOFILE=524288:524288"), 1)
            self.assertNotIn("LimitNOFILESoft=", text)
            self.assertEqual(len(list(dropin.glob("override.conf.eta-fd-backup.*"))), 1)
        self.assertEqual(self.log.read_text().splitlines()[:6], [
            "10.0.1.87 preflight", "10.0.1.254 preflight",
            "10.0.1.87 apply", "10.0.1.87 restart",
            "10.0.1.254 apply", "10.0.1.254 restart",
        ])

    def test_conflicting_effective_limit_prevents_restart(self):
        result = self.run_script("--apply", TEST_BAD_EFFECTIVE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Not restarting", result.stderr)
        self.assertNotIn("restart", self.log.read_text())
        self.assertNotIn("10.0.1.254 apply", self.log.read_text())

    def test_process_limit_mismatch_fails_even_with_correct_systemd_properties(self):
        result = self.run_script("--apply", TEST_BAD_PROCESS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Running process does not have", result.stderr)
        self.assertNotIn("10.0.1.254 apply", self.log.read_text())


if __name__ == "__main__":
    unittest.main()
