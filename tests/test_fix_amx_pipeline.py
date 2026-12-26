import gzip
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from amx_processor import poll_window
from amx_receiver import FlowSpooler, validate_batch
from eta_engine import Store


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "fix_amx_pipeline.sh"


class AmxPipelineScriptTests(unittest.TestCase):
    def test_inspect_lists_only_the_verified_collectors_groups(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            openstack = path / "openstack"
            openstack.write_text("""#!/usr/bin/env bash
case "$*" in
    "port list "*) echo "20a08e63-ba43-416c-8355-ededddbd8e42";;
    "port show "*) printf '%s\\n' "$MOCK_PORT";;
    "security group rule list "*) echo "ingress rules for ${*: -1}";;
    *) exit 1;;
esac
""")
            openstack.chmod(0o755)
            group = "2b6f1f0f-867b-40cb-99c0-359ba08ae673"
            env = {
                **os.environ,
                "PATH": f"{path}:/usr/bin:/bin",
                "MOCK_PORT": json.dumps({
                    "device_id": "b5973299-a4f8-4696-85a6-61eb7a8a6e5e",
                    "security_group_ids": [group],
                }),
            }
            result = subprocess.run(
                ["bash", str(SCRIPT), "inspect"], env=env, text=True,
                capture_output=True, timeout=15, check=True,
            )
            self.assertIn("Security group: " + group, result.stdout)
            env["MOCK_PORT"] = json.dumps({
                "device_id": "different-device",
                "security_group_ids": [group],
            })
            result = subprocess.run(
                ["bash", str(SCRIPT), "inspect"], env=env, text=True,
                capture_output=True, timeout=15,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("ingress rules for", result.stdout)

    def test_synthetic_record_round_trips_through_processor(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            curl = path / "curl"
            curl.write_text("""#!/usr/bin/env bash
for arg in "$@"; do
    case "$arg" in @*) cp "${arg#@}" "$CAPTURE";; esac
done
printf 200
""")
            curl.chmod(0o755)
            ca, auth, capture = path / "ca", path / "auth", path / "capture.gz"
            ca.touch()
            auth.touch()
            env = {**os.environ, "PATH": f"{path}:/usr/bin:/bin", "CAPTURE": str(capture)}
            result = subprocess.run(
                ["bash", str(SCRIPT), "synthetic", str(ca), str(auth), "172.20.3.254"],
                env=env, text=True, capture_output=True, timeout=15, check=True,
            )
            match = re.search(r"Synthetic record ID: ([0-9a-f]{64})", result.stdout)
            self.assertIsNotNone(match)
            records, malformed = validate_batch(capture.read_bytes(), "gzip", "application/json")
            self.assertEqual(malformed, 0)
            self.assertEqual(json.loads(gzip.decompress(capture.read_bytes()))[0]["generator"],
                             "eta-hunter-synthetic-check")
            with patch.dict(os.environ, {
                "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
                "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
            }, clear=True):
                spool = FlowSpooler(str(path / "spool.sqlite"))
                store = Store(str(path / "eta.sqlite"))
                spool.store(records)
                self.assertEqual(poll_window(spool, store, now=time.time())["records"], 1)
                with store.connect() as db:
                    saved = db.execute("SELECT record_json FROM metadata").fetchone()
                self.assertEqual(json.loads(saved[0])["record_id"], match.group(1))

    def test_synthetic_rejects_out_of_scope_source_without_posting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            ca, auth = path / "ca", path / "auth"
            ca.touch()
            auth.touch()
            result = subprocess.run(
                ["bash", str(SCRIPT), "synthetic", str(ca), str(auth), "192.0.2.1"],
                text=True, capture_output=True, timeout=15,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unused IP in 172.20.0.0/22", result.stderr)


if __name__ == "__main__":
    unittest.main()
