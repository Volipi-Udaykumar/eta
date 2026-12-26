import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FAKE = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
if name in ("ping", "ssh"):
    sys.exit(0)
call = args[:2]
if call == ["subnet", "list"]:
    rows = [{"Subnet": "10.0.1.0/24", "Network": "network-1"}]
    if os.environ.get("AMBIGUOUS"):
        rows.append({"Subnet": "10.0.0.0/16", "Network": "network-2"})
    print(json.dumps(rows))
elif call == ["server", "list"]:
    print(json.dumps([{"Name": "ubuntu-docker-uday-do-not-delete"}]
                     if os.environ.get("DUPLICATE") else []))
elif call == ["port", "list"]:
    if "--server" in args:
        print(json.dumps([{"ID": "port-1"}] if not os.environ.get("MISSING_PORT") else []))
    else:
        print(json.dumps([{"ID": "occupied"}] if os.environ.get("OCCUPIED") else []))
elif call in (["image", "show"], ["flavor", "show"], ["keypair", "show"]):
    print("available-id")
elif call == ["server", "create"]:
    with open(os.environ["CALLS"], "a") as out:
        out.write(json.dumps(args) + "\\n")
    if os.environ.get("FAIL_SECOND") and args[-1].startswith("ubuntu-victim"):
        sys.exit(1)
    print("id-" + args[-1])
elif call == ["server", "show"]:
    print("ERROR" if os.environ.get("SERVER_ERROR") else "ACTIVE")
else:
    raise SystemExit("Unexpected command: " + repr(args))
"""


class LaunchVMsTests(unittest.TestCase):
    def run_launcher(self, **overrides):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            fake = path / "fake"
            fake.write_text(FAKE)
            fake.chmod(0o755)
            for name in ("openstack", "ping", "ssh"):
                (path / name).symlink_to(fake)
            key = path / "key"
            key.touch()
            calls = path / "calls"
            env = dict(os.environ, PATH=f"{path}:{os.environ['PATH']}",
                       SSH_KEY=str(key), SSH_JUMP="", CALLS=str(calls), **overrides)
            result = subprocess.run(["bash", str(ROOT / "launch_vms.sh")],
                                    text=True, capture_output=True, env=env, timeout=30)
            invoked = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
            return result, invoked

    def test_creates_exact_addresses_and_checks_connectivity(self):
        result, calls = self.run_launcher()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertIn("net-id=network-1,v4-fixed-ip=10.0.1.87", calls[0])
        self.assertIn("net-id=network-1,v4-fixed-ip=10.0.1.254", calls[1])
        self.assertIn("ping=true SSH=true", result.stdout)

    def test_preflight_rejects_ambiguous_network_duplicate_or_occupied_ip(self):
        for flag in ("AMBIGUOUS", "DUPLICATE", "OCCUPIED"):
            with self.subTest(flag=flag):
                result, calls = self.run_launcher(**{flag: "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_partial_creation_is_reported_without_deleting(self):
        result, calls = self.run_launcher(FAIL_SECOND="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 2)
        self.assertIn("Retained instance: ubuntu-docker-uday-do-not-delete", result.stderr)

    def test_error_state_and_wrong_fixed_ip_fail(self):
        for flag in ("SERVER_ERROR", "MISSING_PORT"):
            with self.subTest(flag=flag):
                result, calls = self.run_launcher(**{flag: "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
