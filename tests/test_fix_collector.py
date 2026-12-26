import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class CollectorDiagnosticTests(unittest.TestCase):
    def run_diagnostic(self, strict_ok, expected_service=True):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            commands = {
                "ssh": """#!/usr/bin/env bash
for arg in "$@"; do last="$arg"; done
if [[ "$last" == true ]]; then exit "$MOCK_STRICT"; fi
exec bash -s -- "$last"
""",
                "systemctl": """#!/usr/bin/env bash
case "$*" in
  *--property=ActiveState*) echo failed ;;
  *--property=ExecStart*) echo "$MOCK_COMMAND" ;;
  *--property=User*) echo eta-amx ;;
  *--property=MainPID*) echo 0 ;;
  *is-active*) exit 0 ;;
  *) exit 1 ;;
esac
""",
                "sudo": """#!/usr/bin/env bash
[[ "$1" == -A ]] && shift
case "$*" in
  "systemctl restart eta-amx-receiver.service") echo restart >> "$MOCK_LOG" ;;
  "-u eta-amx "*) cat >/dev/null; echo "Records seen in the last 5 minutes: 1" ;;
  "iptables -S "*) exit 0 ;;
  "ufw status verbose") exit 0 ;;
  *) exit 1 ;;
esac
""",
                "ss": "#!/usr/bin/env bash\necho 'LISTEN 0 128 192.168.89.148:8443 0.0.0.0:*'\n",
                "ip": "#!/usr/bin/env bash\necho 'route available'\n",
                "ufw": "#!/usr/bin/env bash\nexit 0\n",
                "iptables": "#!/usr/bin/env bash\nexit 0\n",
            }
            for name, body in commands.items():
                command = path / name
                command.write_text(body)
                command.chmod(0o755)
            log = path / "events"
            key = path / "key"
            key.touch()
            env = {
                **os.environ,
                "PATH": f"{path}:/usr/bin:/bin",
                "ETA_DEMO_SSH_KEY": str(key),
                "MOCK_STRICT": "0" if strict_ok else "1",
                "MOCK_COMMAND": (
                    "/usr/bin/python3 /opt/eta-amx/amx_receiver.py"
                    if expected_service else "/usr/bin/other-service"
                ),
                "MOCK_LOG": str(log),
            }
            result = subprocess.run(
                ["bash", str(ROOT / "fix_collector.sh")],
                env=env, text=True, capture_output=True, timeout=15,
            )
            return result, log.read_text() if log.exists() else ""

    def test_failed_verified_receiver_is_restarted(self):
        result, events = self.run_diagnostic(strict_ok=True)
        self.assertIn("restart", events)
        self.assertIn("Restarted the failed ETA receiver.", result.stdout)

    def test_failed_receiver_is_not_restarted_without_strict_ssh(self):
        result, events = self.run_diagnostic(strict_ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, "")
        self.assertIn("refusing restart", result.stdout)

    def test_unexpected_service_is_not_restarted(self):
        result, events = self.run_diagnostic(strict_ok=True, expected_service=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(events, "")
        self.assertIn("service identity differs", result.stdout)


if __name__ == "__main__":
    unittest.main()
