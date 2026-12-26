import http.client
import io
import json
import os
import pty
import shlex
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from examples import docker_demo_victim
from examples.docker_demo_victim import SinkHandler

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def forbid_network_sockets(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Network sockets are forbidden in this test file")

    for operation in ("bind", "connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, operation, forbidden)


class MemoryInput(io.BytesIO):
    def __init__(self, data, read_sizes):
        super().__init__(data)
        self.read_sizes = read_sizes

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


class MemoryConnection:
    def __init__(self, request=b"", read_sizes=None):
        self.input = MemoryInput(request, read_sizes if read_sizes is not None else [])
        self.output = bytearray()

    def makefile(self, mode, *args, **kwargs):
        return self.input

    def sendall(self, data):
        self.output.extend(data)


def memory_http_request(request, limit=docker_demo_victim.MAX_UPLOAD_BYTES, read_sizes=None):
    server = object.__new__(docker_demo_victim.DemoServer)
    server.allowed_source = "192.0.2.1"
    server.max_upload_bytes = limit
    connection = MemoryConnection(request, read_sizes)
    docker_demo_victim.DemoHandler(connection, ("192.0.2.1", 1234), server)
    response = http.client.HTTPResponse(MemoryConnection(bytes(connection.output)))
    response.begin()
    return response, bytes(connection.output)


def memory_tls_exchange(server_context, client_context, request):
    server_in, server_out, client_in, client_out = (ssl.MemoryBIO() for _ in range(4))
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    client = client_context.wrap_bio(client_in, client_out, server_side=False, server_hostname="localhost")
    completed = set()
    while len(completed) < 2:
        for name, endpoint in (("client", client), ("server", server)):
            if name not in completed:
                try:
                    endpoint.do_handshake()
                    completed.add(name)
                except ssl.SSLWantReadError:
                    pass
        server_in.write(client_out.read())
        client_in.write(server_out.read())
    assert client.cipher() is not None
    client.write(request)
    server_in.write(client_out.read())
    plaintext = bytearray()
    while len(plaintext) < len(request):
        plaintext.extend(server.read(min(65536, len(request) - len(plaintext))))
    _, response = memory_http_request(bytes(plaintext))
    server.write(response)
    client_in.write(server_out.read())
    received = bytearray()
    while len(received) < len(response):
        received.extend(client.read(len(response) - len(received)))
    parsed = http.client.HTTPResponse(MemoryConnection(bytes(received)))
    parsed.begin()
    return parsed


FAKE_DOCKER = r"""#!/usr/bin/env python3
import fcntl, json, os, sys
from pathlib import Path

path = Path(os.environ["DEMO_FAKE_STATE"])
lock = open(str(path) + ".lock", "w")
fcntl.flock(lock, fcntl.LOCK_EX)
state = json.loads(path.read_text())
args = sys.argv[1:]
if args[:1] == ["--host"]:
    state.setdefault("docker_hosts", []).append(args[1])
    args = args[2:]
state["calls"].append(args)
containers = state["containers"]
def save():
    path.write_text(json.dumps(state))
def name_for(value):
    return value.removeprefix("id-")
if args[:2] == ["context", "show"]:
    print("default")
elif args[:2] == ["context", "inspect"]:
    print(os.environ.get("DEMO_DOCKER_ENDPOINT", "unix:///var/run/docker.sock"))
elif args[:1] == ["info"]:
    print(os.environ.get("DEMO_DAEMON_NAME", "test-docker-host"))
elif args[:2] == ["network", "inspect"]:
    if args[2] not in state["networks"]:
        save()
        raise SystemExit(1)
    print(state["networks"][args[2]])
elif args[:2] == ["network", "ls"]:
    print("\n".join(state["networks"]))
elif args[:2] == ["network", "create"]:
    state["networks"][args[-1]] = args[args.index("--subnet") + 1]
    print(args[-1])
elif args[:2] == ["ps", "-q"]:
    print("\n".join("id-" + name for name, item in containers.items() if item["running"]))
elif args[:3] == ["container", "ls", "-a"]:
    if "{{.ID}}|" in args[-1]:
        print("\n".join("id-" + name + "|" + name for name in containers))
    else:
        print("\n".join(containers))
elif args[:2] == ["container", "ls"]:
    print("\n".join(name for name, item in containers.items() if item["running"]))
elif args[:2] == ["image", "inspect"]:
    print("image")
elif args[0] == "inspect" and "{{range .NetworkSettings.Networks}}" in args[args.index("--format") + 1]:
    for value in args[args.index("--format") + 2:]:
        name = name_for(value)
        item = containers[name]
        print("id-{}|/{}|{}|{}".format(name, name, str(item["running"]).lower(),
                                       " ".join(item.get("ips", []))))
elif args[0] == "inspect":
    name = name_for(args[-1])
    item = containers[name]
    template = args[args.index("--format") + 1]
    if template == "{{.HostConfig.MemorySwap}}":
        print(item.get("swap", 67108864))
    elif ".Config.Hostname" in template and ".State.Running" in template:
        print("/{}|{}|{}|{}".format(name, item.get("hostname", name), item.get("inventory_label", "<no value>"),
                                     str(item["running"]).lower()))
    elif ".Config.Hostname" in template:
        print("{}|{}".format(item.get("hostname", name), item.get("inventory_label", "<no value>")))
    elif "{{.Name}}" in template:
        print("id-{}|/{}|{}|{}".format(name, name, item.get("image", "alpine:latest"),
                                    item.get("mounts", 0)))
    elif "HostConfig.Memory" in template:
        image = item.get("image", "alpine:latest")
        network = item.get("network", "eta-victim-traffic" if name.startswith("victim_gen_") else "eta-traffic")
        expected = "eta-victim-traffic" if '"eta-victim-traffic"' in template else "eta-traffic"
        print('id-{}|{}|["sh","-c","while :; do sleep 3600; done"]|33554432|100000000|16|unless-stopped|1|{}|{}'.format(
            name, image, "yes" if expected == network else "no", item.get("mounts", 0)))
    elif "State.Running" in template:
        print(str(item["running"]).lower())
    else:
        number = int(name.rsplit("-", 1)[-1]) if name.startswith("eta-") else int(name.split("_")[-1])
        network = item.get("network", "eta-victim-traffic" if name.startswith("victim_gen_") else "eta-traffic")
        print("172.{}.0.{}".format(21 if network == "eta-victim-traffic" else 20, number + 1))
elif args[0] == "run":
    if "--name" in args:
        name = args[args.index("--name") + 1]
        containers[name] = {"running": True, "network": args[args.index("--network") + 1],
                            "hostname": args[args.index("--hostname") + 1] if "--hostname" in args else name,
                            "inventory_label": "true" if "eta.inventory=true" in args else None}
        print("id-" + name)
    elif os.environ.get("DEMO_FAIL_PROBE"):
        save()
        raise SystemExit(1)
elif args[0] == "start":
    containers[name_for(args[1])]["running"] = True
elif args[0] == "rm":
    del containers[name_for(args[-1])]
    print(args[-1])
elif args[:2] == ["container", "rm"]:
    del containers[name_for(args[-1])]
    print(args[-1])
elif args[0] == "update":
    pass
elif args[0] == "exec":
    if any("ETA_WORKER_HEALTH" in arg for arg in args):
        if os.environ.get("DEMO_FAIL_WORKER_HEALTH"):
            print("failed")
            save()
            raise SystemExit(1)
        print("running")
    if args[2:] == ["test", "-d", "/tmp/eta-load-test.lock"]:
        save()
        raise SystemExit(0 if containers[name_for(args[1])].get("reserved", False) else 1)
    if args[2:] == ["ps", "aux"]:
        if os.environ.get("DEMO_PS_AUX_FAIL"):
            save()
            raise SystemExit(1)
        print(containers[name_for(args[1])].get("processes", "PID COMMAND\n1 sh"))
    if args[2:] == ["ps"]:
        print(containers[name_for(args[1])].get("processes", "PID COMMAND\n1 sh"))
    if any("command -v curl" in arg or 'command -v "$1"' in arg for arg in args):
        if os.environ.get("DEMO_CURL_MISSING"):
            save()
            raise SystemExit(1)
        if os.environ.get("DEMO_PREPARED_TOOLS") == "":
            save()
            raise SystemExit(1)
        print(os.environ.get("DEMO_PREPARED_TOOLS", "curl"))
    if os.environ.get("DEMO_FAIL_DETACH") and "--detach" in args:
        save()
        raise SystemExit(1)
    if os.environ.get("DEMO_TIMEOUT_INSTALL_ONCE") and "apk" in args and not state.get("timed_out"):
        state["timed_out"] = True
        save()
        raise SystemExit(143)
    if os.environ.get("DEMO_FAIL_INSTALL") and "apk" in args:
        save()
        raise SystemExit(137)
    if os.environ.get("DEMO_FAIL_PREFLIGHT") and "timeout" not in args and args[-1] == "C":
        save()
        raise SystemExit(1)
else:
    raise SystemExit("Unexpected docker arguments: " + repr(args))
save()
"""


class DockerDemoScriptsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        docker = directory / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        for name, result in (("hostname", "test-docker-host"), ("uname", "Linux")):
            program = directory / name
            program.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(result)}\n")
            program.chmod(0o755)
        for name in ("curl", "ssh", "scp", "nc", "dig", "wget"):
            program = directory / name
            program.write_text("#!/bin/sh\necho 'Unexpected network-capable command' >&2\nexit 97\n")
            program.chmod(0o755)
        self.state = directory / "state.json"
        self.env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                    "DEMO_FAKE_STATE": str(self.state)}
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "ETA_CONTAINER_ALIAS", "ETA_PILOT_NETWORK"):
            self.env.pop(key, None)

    def prepare(self, containers):
        self.state.write_text(json.dumps({"containers": containers, "calls": [],
                                         "networks": {"eta-traffic": "172.20.0.0/22"}}))

    def run_script(self, script, *args, input_text=""):
        return subprocess.run(
            ["bash", str(ROOT / "examples" / script), *args],
            input=input_text, text=True, capture_output=True, env=self.env,
        )

    def state_data(self):
        return json.loads(self.state.read_text())

    def test_verify_threat_matches_exact_ip_across_networks_and_shows_processes(self):
        self.prepare({
            "traffic_gen_1": {"running": True, "ips": ["172.20.0.9", "172.20.0.90"],
                              "processes": "PID COMMAND\n1 sh\n2 curl https://example.test"},
            "victim_gen_2": {"running": True, "ips": ["172.21.0.3"]},
            "stopped": {"running": False, "ips": ["172.20.0.91"]},
        })
        result = self.run_script("verify_threat.sh", "172.20.0.90")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("matches Container: traffic_gen_1", result.stdout)
        self.assertIn("Container ID: id-traffic_gen_1", result.stdout)
        self.assertIn("curl https://example.test", result.stdout)
        self.assertIn(["exec", "id-traffic_gen_1", "ps", "aux"], self.state_data()["calls"])
        result = self.run_script("verify_threat.sh", "172.21.0.3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("matches Container: victim_gen_2", result.stdout)

    def test_verify_threat_rejects_invalid_missing_and_ambiguous_ips(self):
        self.prepare({
            "one": {"running": True, "ips": ["172.20.0.9"]},
            "two": {"running": True, "ips": ["172.20.0.9"]},
        })
        for ip in ("172.20.4.1", "172.21.0.256", "172.20.00.9", "10.0.0.9"):
            result = self.run_script("verify_threat.sh", ip)
            self.assertEqual(result.returncode, 2, ip)
        result = self.run_script("verify_threat.sh", "172.20.0.90")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No running container", result.stderr)
        result = self.run_script("verify_threat.sh", "172.20.0.9")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("multiple running containers", result.stderr)
        self.assertFalse(any(call[0] == "exec" for call in self.state_data()["calls"]))

    def test_verify_threat_falls_back_to_basic_ps(self):
        self.prepare({"one": {"running": True, "ips": ["172.20.0.9"],
                              "processes": "PID COMMAND\n1 sh"}})
        self.env["DEMO_PS_AUX_FAIL"] = "1"
        result = self.run_script("verify_threat.sh", "172.20.0.9")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trying the container's basic ps", result.stderr)
        self.assertIn("PID COMMAND", result.stdout)
        self.assertIn(["exec", "id-one", "ps"], self.state_data()["calls"])

    def test_verify_threat_highlights_process_commands_on_terminal(self):
        self.prepare({"one": {"running": True, "ips": ["172.20.0.9"],
                              "processes": "PID COMMAND\n1 sh\n2 curl https://example.test"}})
        self.env.pop("NO_COLOR", None)
        master, slave = pty.openpty()
        try:
            result = subprocess.run(
                ["bash", str(ROOT / "examples" / "verify_threat.sh"), "172.20.0.9"],
                stdout=slave, stderr=subprocess.PIPE, env=self.env, timeout=10,
            )
            output = os.read(master, 65536).decode()
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn("\033[01;31m", output)
        self.assertIn("curl", output)

    def test_create_missing_then_reuse_and_start_existing(self):
        self.prepare({"traffic_gen_1": {"running": False}})
        result = self.run_script("docker_traffic_demo.sh", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        state = self.state_data()
        self.assertEqual(set(state["containers"]), {"traffic_gen_1", "traffic_gen_2"})
        self.assertTrue(state["containers"]["traffic_gen_1"]["running"])
        self.assertEqual(sum(call[0] == "run" for call in state["calls"]), 1)
        requests = [call for call in state["calls"] if call[0] == "exec" and len(call) > 2 and
                    call[2] == "curl"]
        self.assertEqual(len(requests), 2)
        self.assertTrue(all(call[-1] == "https://10.0.1.18:18080/" for call in requests))
        self.assertEqual(sum(call[0] == "exec" for call in state["calls"]), 4)

    def test_simple_traffic_installs_curl_with_restored_resource_limits(self):
        self.prepare({"traffic_gen_1": {"running": True}})
        self.env["DEMO_CURL_MISSING"] = "1"
        result = self.run_script("docker_traffic_demo.sh", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.state_data()["calls"]
        self.assertTrue(any("apk" in call and "curl" in call for call in calls))
        updates = [call for call in calls if call[0] == "update"]
        self.assertEqual([call[1:5] for call in updates],
                         [["--memory", "128m", "--memory-swap", "256m"],
                          ["--memory", "32m", "--memory-swap", "64m"]])

    def test_foreign_container_blocks_creation_and_deletion(self):
        self.prepare({"traffic_gen_1": {"running": True, "image": "not-alpine"}})
        result = self.run_script("docker_traffic_demo.sh", "2")
        self.assertNotEqual(result.returncode, 0)
        result = self.run_script("docker_demo_remove.sh", input_text="DELETE\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] in {"run", "rm"} for call in self.state_data()["calls"]))

    def test_removal_requires_confirmation_and_targets_only_checked_ids(self):
        self.prepare({"traffic_gen_1": {"running": True}, "traffic_gen_100": {"running": True},
                      "traffic_gen_101": {"running": True}, "other": {"running": True}})
        cancelled = self.run_script("docker_demo_remove.sh", input_text="no\n")
        self.assertNotEqual(cancelled.returncode, 0)
        self.assertEqual(len(self.state_data()["containers"]), 4)
        result = self.run_script("docker_demo_remove.sh", input_text="DELETE\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        state = self.state_data()
        self.assertEqual(set(state["containers"]), {"traffic_gen_101", "other"})
        self.assertEqual([call[-1] for call in state["calls"] if call[0] == "rm"],
                         ["id-traffic_gen_1", "id-traffic_gen_100"])

    def test_application_demo_preflights_before_launch_and_rejects_collisions(self):
        self.prepare({"alert_gen_20": {"running": True}, "other": {"running": True}})
        result = self.run_script("run_malicious_hosts.sh", "1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] == "run" for call in self.state_data()["calls"]))
        self.prepare({})
        self.env["DEMO_FAIL_PROBE"] = "1"
        result = self.run_script("run_malicious_hosts.sh", "1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state_data()["containers"], {})
        del self.env["DEMO_FAIL_PROBE"]
        result = self.run_script("run_malicious_hosts.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(self.state_data()["containers"]), {f"alert_gen_{i}" for i in range(1, 31)})
        launches = [call for call in self.state_data()["calls"] if call[0] == "run" and "--name" in call]
        self.assertEqual(len(launches), 30)
        for call in launches:
            self.assertEqual(call[-1], "30")
            self.assertIn("--read-only", call)
            self.assertEqual(call[call.index("--restart") + 1], "no")
            self.assertIn("10.0.1.18", call[-3])
            self.assertIn("--tmpfs", call)
        directory = Path(self.tmp.name)
        fake_curl = directory / "curl"
        fake_curl.write_text("#!/usr/bin/env python3\n"
                             "from pathlib import Path\n"
                             "import json, os, sys\n"
                             "args = sys.argv[1:]\n"
                             "size = 0\n"
                             "if '--data-binary' in args:\n"
                             "    payload = args[args.index('--data-binary') + 1][1:]\n"
                             "    size = Path(payload).stat().st_size\n"
                             "row = {'args': args, 'size': size}\n"
                             "with Path(os.environ['DEMO_CURL_LOG']).open('a') as f: f.write(json.dumps(row)+'\\n')\n"
                             "if size: raise SystemExit(int(os.environ.get('DEMO_TRANSFER_FAIL', '0')))\n")
        fake_sleep = directory / "sleep"
        fake_sleep.write_text("#!/bin/sh\nexit 0\n")
        for fake in (fake_curl, fake_sleep):
            fake.chmod(0o755)
        curl_log = directory / "curl.log"
        env = {**self.env, "DEMO_CURL_LOG": str(curl_log), "TMPDIR": str(directory)}
        worker = launches[0][-3]
        result = subprocess.run(["bash", "-ec", worker, "sh", "30"], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        requests = [json.loads(line) for line in curl_log.read_text().splitlines()]
        self.assertEqual(sorted(row["size"] for row in requests), [0] * 30 + [1048576] * 30)
        for row in requests:
            self.assertIn(row["args"][-1], ("https://10.0.1.18/", "https://10.0.1.18/upload"))
            self.assertIn("--insecure", row["args"])
            if row["size"]:
                payload = row["args"][row["args"].index("--data-binary") + 1][1:]
                self.assertFalse(Path(payload).exists(), "temporary upload data must be removed")
        result = subprocess.run(["bash", "-ec", worker, "sh", "1"],
            env={**env, "DEMO_TRANSFER_FAIL": "1"}, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HTTPS upload failed", result.stderr)
        self.prepare({})
        result = self.run_script("run_malicious_hosts.sh", "31")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state_data()["calls"], [])

    def test_victim_sink_limits_bytes_and_refuses_other_sources(self):
        request = Mock()
        request.recv.return_value = b"x" * 8192
        with patch.object(docker_demo_victim, "ALLOWED_SOURCE", "192.0.2.10"):
            SinkHandler(request, ("192.0.2.10", 1234), Mock())
        self.assertEqual(request.recv.call_count, 8)
        request = Mock()
        with patch.object(docker_demo_victim, "ALLOWED_SOURCE", "192.0.2.10"):
            SinkHandler(request, ("192.0.2.1", 1234), Mock())
        request.recv.assert_not_called()

    def prepare_load_group(self, count=12, selected_count=10):
        self.prepare({**{f"traffic_gen_{i}": {"running": True} for i in range(1, count + 1)},
                      "other": {"running": True}, "traffic_gen_301": {"running": True},
                      "traffic_gen_01": {"running": True}, "traffic_gen_50": {"running": False}})
        shuffle = Path(self.tmp.name) / "shuf"
        shuffle.write_text("#!/usr/bin/env python3\nimport sys\n"
                           f"assert sys.argv[1:] in ([], ['-n', '{selected_count}'])\n"
                           "rows = sys.stdin.read().splitlines()[::-1]\n"
                           "if len(sys.argv) > 1: rows = rows[:int(sys.argv[2])]\n"
                           "print('\\n'.join(rows))\n")
        shuffle.chmod(0o755)

    def test_personas_select_thirty_guarded_hosts_and_detach_balanced_profiles(self):
        self.prepare_load_group(count=35, selected_count=30)
        result = self.run_script("traffic_personas.sh", "--legacy", "--ids", "6-35",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.state_data()["calls"]
        workers = [call for call in calls if call[0] == "exec" and "--detach" in call]
        self.assertEqual(len(workers), 30)
        self.assertEqual({call[call.index("--user") + 2] for call in workers},
                         {f"id-traffic_gen_{i}" for i in range(6, 36)})
        profiles = [call[-4] for call in workers]
        self.assertEqual({p: profiles.count(p) for p in set(profiles)},
                         {"A": 8, "B": 8, "C": 7, "D": 7})
        self.assertEqual([int(call[-2]) for call in workers if call[-4] == "D"],
                         list(range(0, 84, 12)))
        self.assertEqual(sum(call[0] == "update" for call in calls), 60)
        self.assertEqual(len([line for line in result.stdout.splitlines()
                              if "/30]" in line]), 30)

    def test_personas_fail_before_launch_and_restore_install_limits(self):
        self.prepare_load_group(count=29, selected_count=30)
        result = self.run_script("traffic_personas.sh", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] in {"update", "exec"} for call in self.state_data()["calls"]))
        self.prepare_load_group(count=30, selected_count=30)
        self.env["DEMO_FAIL_INSTALL"] = "1"
        result = self.run_script("traffic_personas.sh", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        calls = self.state_data()["calls"]
        updates = [call for call in calls if call[0] == "update"]
        self.assertEqual(updates[-1][1:5], ["--memory", "32m", "--memory-swap", "64m"])
        self.assertFalse(any("--detach" in call for call in calls))
        del self.env["DEMO_FAIL_INSTALL"]
        self.prepare_load_group(count=30, selected_count=30)
        self.env["DEMO_FAIL_DETACH"] = "1"
        result = self.run_script("traffic_personas.sh", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        releases = [call for call in self.state_data()["calls"]
                    if call[0] == "exec" and "rmdir /tmp/eta-load-test.lock" in call[-1]]
        self.assertEqual(len(releases), 30)
        self.assertNotIn("background launches accepted", result.stdout)

    def test_persona_workers_bound_uploads_and_https_bursts_report_errors(self):
        self.prepare_load_group(count=30, selected_count=30)
        result = self.run_script("traffic_personas.sh", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertEqual(result.returncode, 0, result.stderr)
        launch = next(call for call in self.state_data()["calls"] if "--detach" in call)
        directory = Path(self.tmp.name)
        # Isolate the worker lock path; execute the actual shell body, not Docker.
        worker = launch[-5].replace("/tmp/eta-load-test.lock", str(directory / "worker-lock"))
        for command, body in {
            "sleep": "exit 0",
            "date": "echo 1000",
            "curl": 'case "$*" in\n'
                    '  *--upload-file*) test "$(wc -c < "$TEST_PAYLOAD")" -eq 1048576 || exit 9\n'
                    '    echo upload >> "$TEST_OPERATIONS" ;;\n'
                    '  *) echo request >> "$TEST_OPERATIONS" ;;\n'
                    'esac\nexit "${TEST_CURL_EXIT:-0}"',
        }.items():
            path = directory / command
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o755)
        operations = directory / "operations"
        lock = directory / "worker-lock"
        env = {**self.env, "TEST_OPERATIONS": str(operations),
               "TEST_PAYLOAD": str(lock / "dummy.bin"), "ETA_DEMO_PORT": "18080"}
        for profile, operation, expected in (("C", "upload", 30), ("D", "request", 60)):
            lock.mkdir()
            operations.write_text("")
            result = subprocess.run(["sh", "-ec", worker, "sh", profile, "test-host", "0"],
                                    env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = operations.read_text().splitlines()
            self.assertEqual(len(rows), expected)
            self.assertEqual(set(rows), {operation})
            self.assertFalse(lock.exists(), "worker must remove payload and reservation")
        lock.mkdir()
        result = subprocess.run(["sh", "-ec", worker, "sh", "C", "test-host", "0"],
                                env={**env, "TEST_CURL_EXIT": "7"}, text=True, capture_output=True)
        self.assertEqual(result.returncode, 7)
        self.assertNotIn("COMPLETE", result.stdout)
        self.assertFalse(lock.exists())
        clock = directory / "clock"
        clock.write_text("1000")
        (directory / "date").write_text(
            '#!/bin/sh\nnow=$(cat "$TEST_CLOCK")\necho "$now"\n'
            'echo "$((now + 6))" > "$TEST_CLOCK"\n')
        (directory / "cut").write_text(
            '#!/bin/sh\nn=$(cat "$TEST_CLOCK")\n'
            'echo "$((n + 6))" > "$TEST_CLOCK"\necho "$n"\n')
        (directory / "cut").chmod(0o755)
        lock.mkdir()
        result = subprocess.run(["sh", "-ec", worker, "sh", "B", "test-host", "0"],
                                env={**env, "TEST_CLOCK": str(clock)}, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missed five-second HTTPS slot", result.stderr)
        self.assertFalse(lock.exists())

    def test_worker_health_failure_is_not_reported_as_success(self):
        self.prepare_load_group(count=30, selected_count=30)
        self.env["DEMO_FAIL_WORKER_HEALTH"] = "1"
        result = self.run_script("traffic_personas.sh", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Worker health check failed", result.stderr)
        self.assertNotIn("Worker health: 30 running", result.stdout)

    def test_personas_reject_legacy_plaintext_mode(self):
        self.prepare({})
        result = self.run_script("traffic_personas.sh", "--http", "--target", "10.0.1.18")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Plaintext HTTP mode is not supported", result.stderr)
        self.assertEqual(self.state_data()["calls"], [])

    def test_synthetic_generators_use_https_without_raw_tcp_or_dns_tools(self):
        for name in ("traffic_personas.sh", "docker_traffic_demo.sh",
                     "orchestrate_load_test.sh"):
            source = (ROOT / "examples" / name).read_text()
            with self.subTest(script=name):
                self.assertIn("https://", source)
                self.assertNotIn("http://", source)
                self.assertNotRegex(source, r"\bnc\b|\bdig\b")
        source = (ROOT / "examples" / "orchestrate_load_test.sh").read_text()
        self.assertIn("HTTPS request bursts (:18080; not DNS)", source)
    def test_cleanup_is_confirmed_and_only_removes_unmounted_victim_nodes(self):
        self.prepare({"victim-node-1": {"running": True, "image": "alpine"},
                      "victim-node-2": {"running": False}, "victim_gen_1": {"running": True},
                      "other": {"running": True}})
        result = self.run_script("cleanup_victim_nodes.sh", input_text="no\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.state_data()["containers"]), 4)
        result = self.run_script("cleanup_victim_nodes.sh", input_text="DELETE\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(self.state_data()["containers"]), {"victim_gen_1", "other"})
        self.prepare({"victim-node-1": {"running": True},
                      "victim-node-2": {"running": True, "mounts": 1}})
        result = self.run_script("cleanup_victim_nodes.sh", "--yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[:2] == ["container", "rm"] for call in self.state_data()["calls"]))

    def test_victim_creation_is_idempotent_and_enforces_new_network_limits(self):
        self.prepare({})
        result = self.run_script("create_victim_containers.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        state = self.state_data()
        self.assertEqual(len(state["containers"]), 100)
        self.assertEqual(state["networks"]["eta-victim-traffic"], "172.21.0.0/22")
        runs = [call for call in state["calls"] if call[0] == "run"]
        self.assertEqual(len(runs), 100)
        for call in runs:
            self.assertEqual(call[call.index("--network") + 1], "eta-victim-traffic")
            self.assertEqual(call[call.index("--memory") + 1], "32m")
            self.assertEqual(call[call.index("--memory-swap") + 1], "64m")
            self.assertEqual(call[call.index("--pids-limit") + 1], "16")
            self.assertEqual(call[call.index("--cpus") + 1], ".1")
        state["calls"] = []
        state["containers"]["victim_gen_1"]["running"] = False
        self.state.write_text(json.dumps(state))
        result = self.run_script("create_victim_containers.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call[0] == "run" for call in self.state_data()["calls"]))
        self.assertTrue(self.state_data()["containers"]["victim_gen_1"]["running"])
        state = self.state_data()
        state["calls"] = []
        state["networks"]["eta-victim-traffic"] = "172.20.0.0/22"
        self.state.write_text(json.dumps(state))
        result = self.run_script("create_victim_containers.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] in {"run", "start"} for call in self.state_data()["calls"]))
        self.prepare({"victim_gen_1": {"running": False, "swap": 0}})
        state = self.state_data()
        state["networks"]["eta-victim-traffic"] = "172.21.0.0/22"
        self.state.write_text(json.dumps(state))
        result = self.run_script("create_victim_containers.sh", "2")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] in {"run", "start"} for call in self.state_data()["calls"]))

    def test_inventory_pilot_creation_names_and_label_without_traffic(self):
        for alias, network in (("a", "eta-traffic"), ("b", "eta-victim-traffic")):
            with self.subTest(alias=alias):
                self.prepare({})
                self.env.update(ETA_CONTAINER_ALIAS=alias, ETA_PILOT_NETWORK=network)
                result = self.run_script("create_victim_containers.sh", "50")
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = self.state_data()["calls"]
                runs = [call for call in calls if call[0] == "run"]
                self.assertEqual(len(runs), 50)
                for number, call in enumerate(runs, 1):
                    name = f"eta-{alias}-{number:02d}"
                    self.assertEqual(call[call.index("--name") + 1], name)
                    self.assertEqual(call[call.index("--hostname") + 1], name)
                    self.assertIn("eta.inventory=true", call)
                self.assertFalse(any(call[0] == "exec" for call in calls))

    def test_inventory_pilot_refuses_existing_mismatches_before_changing_containers(self):
        self.env.update(ETA_CONTAINER_ALIAS="a", ETA_PILOT_NETWORK="eta-traffic")
        for containers in (
            {"traffic_gen_1": {"running": True}},
            {"eta-a-01": {"running": True, "hostname": "wrong", "inventory_label": "true"}},
        ):
            with self.subTest(containers=containers):
                self.prepare(containers)
                result = self.run_script("create_victim_containers.sh", "50")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(call[0] in {"run", "start"} for call in self.state_data()["calls"]))

    def prepare_pilot_selection(self, alias, numbers):
        network = "eta-traffic" if alias == "a" else "eta-victim-traffic"
        self.prepare({
            f"eta-{alias}-{number:02d}": {
                "running": True, "network": network, "hostname": f"eta-{alias}-{number:02d}",
                "inventory_label": "true",
            } for number in numbers
        })
        state = self.state_data()
        state["networks"]["eta-victim-traffic"] = "172.21.0.0/22"
        self.state.write_text(json.dumps(state))
        return (["--target", "10.0.1.87", "--docker-host", "10.0.1.87"] if alias == "b" else [])

    def test_pilot_selection_dry_run_exact_names_on_both_hosts(self):
        readme = (ROOT / "README.md").read_text().splitlines()
        for alias in ("a", "b"):
            with self.subTest(alias=alias):
                self.prepare_pilot_selection(alias, (1, 50))
                lines = [line.strip() for line in readme
                         if f"--dry-run --instance-alias {alias} " in line]
                self.assertEqual(len(lines), 1)
                command = shlex.split(lines[0])
                self.assertEqual(command[:4], ["sudo", "-A", "bash", "examples/traffic_personas.sh"])
                hostname_var = f"$ETA_INSTANCE_{alias.upper()}_HOSTNAME"
                self.assertIn(hostname_var, command)
                args = ["test-docker-host" if arg == hostname_var else arg for arg in command[4:]]
                result = self.run_script("traffic_personas.sh", *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([line.strip() for line in result.stdout.splitlines()
                                  if line.startswith("  ")],
                                 [f"eta-{alias}-01", f"eta-{alias}-50"])
                state = self.state_data()
                self.assertFalse(any(call[0] in {"exec", "update", "run"} for call in state["calls"]))
                self.assertTrue(state["docker_hosts"])
                self.assertEqual(set(state["docker_hosts"]), {"unix:///var/run/docker.sock"})

    def test_pilot_selection_legacy_requires_explicit_ids(self):
        self.prepare({"traffic_gen_1": {"running": True}, "traffic_gen_50": {"running": True}})
        result = self.run_script("traffic_personas.sh", "--dry-run", "--legacy", "--ids", "1,50",
                                 "--expected-count", "2", "--expected-hostname", "test-docker-host")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("  traffic_gen_1\n", result.stdout)
        self.assertIn("  traffic_gen_50\n", result.stdout)
        self.assertFalse(any(call[0] == "exec" for call in self.state_data()["calls"]))
        self.prepare({"traffic_gen_1": {"running": True}})
        result = self.run_script("traffic_personas.sh", "--dry-run", "--ids", "1",
                                 "--expected-count", "1", "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state_data()["calls"], [])

    def test_pilot_selection_rejects_missing_stopped_foreign_and_wrong_alias(self):
        for failure in ("missing", "stopped", "label", "hostname", "foreign", "wrong_alias"):
            with self.subTest(failure=failure):
                self.prepare_pilot_selection("a", (1, 50))
                state = self.state_data()
                if failure == "missing":
                    del state["containers"]["eta-a-50"]
                elif failure == "stopped":
                    state["containers"]["eta-a-50"]["running"] = False
                elif failure == "label":
                    state["containers"]["eta-a-50"]["inventory_label"] = "false"
                elif failure == "hostname":
                    state["containers"]["eta-a-50"]["hostname"] = "wrong"
                elif failure == "foreign":
                    state["containers"]["eta-a-50"]["image"] = "foreign-image"
                self.state.write_text(json.dumps(state))
                alias = "b" if failure == "wrong_alias" else "a"
                result = self.run_script(
                    "traffic_personas.sh", "--dry-run", "--instance-alias", alias,
                    "--ids", "1,50", "--expected-count", "2", "--expected-hostname", "test-docker-host",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(call[0] in {"exec", "update", "run"}
                                     for call in self.state_data()["calls"]))

    def test_pilot_selection_rejects_invalid_input_and_nonlocal_context(self):
        for ids, count in (("1,01", "2"), ("1-51", "51"), ("1-3", "2"), ("1,,2", "2")):
            with self.subTest(ids=ids):
                self.prepare_pilot_selection("a", (1, 2, 3))
                result = self.run_script("traffic_personas.sh", "--dry-run", "--instance-alias", "a",
                                         "--ids", ids, "--expected-count", count,
                                         "--expected-hostname", "test-docker-host")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.state_data()["calls"], [])
        self.prepare_pilot_selection("a", (1,))
        self.env["DEMO_DOCKER_ENDPOINT"] = "ssh://other-host"
        result = self.run_script("traffic_personas.sh", "--dry-run", "--instance-alias", "a",
                                 "--ids", "1", "--expected-count", "1",
                                 "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] in {"exec", "update", "run"} for call in self.state_data()["calls"]))
        del self.env["DEMO_DOCKER_ENDPOINT"]
        for setting, value in (("DOCKER_CONTEXT", "other"), ("DOCKER_HOST", "ssh://other-host"),
                               ("DEMO_DAEMON_NAME", "other-host")):
            with self.subTest(setting=setting):
                self.prepare_pilot_selection("a", (1,))
                self.env[setting] = value
                result = self.run_script("traffic_personas.sh", "--dry-run", "--instance-alias", "a",
                                         "--ids", "1", "--expected-count", "1",
                                         "--expected-hostname", "test-docker-host")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(call[0] in {"exec", "update", "run"}
                                     for call in self.state_data()["calls"]))
                del self.env[setting]
        self.prepare_pilot_selection("a", (1,))
        result = self.run_script("traffic_personas.sh", "--dry-run", "--instance-alias", "a",
                                 "--ids", "1", "--expected-count", "1",
                                 "--expected-hostname", "wrong-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state_data()["calls"], [])

    def test_pilot_selection_stub_dispatches_only_explicit_verified_targets(self):
        self.prepare_pilot_selection("a", range(1, 31))
        shuffle = Path(self.tmp.name) / "shuf"
        shuffle.write_text("#!/bin/sh\ncat\n")
        shuffle.chmod(0o755)
        result = self.run_script(
            "traffic_personas.sh", "--prepared-only", "--instance-alias", "a",
            "--ids", "1-30", "--expected-count", "30", "--expected-hostname", "test-docker-host",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.state_data()["calls"]
        workers = [call for call in calls if call[0] == "exec" and "--detach" in call]
        self.assertEqual(len(workers), 30)
        self.assertEqual({call[call.index("--user") + 2] for call in workers},
                         {f"id-eta-a-{number:02d}" for number in range(1, 31)})
        self.assertFalse(any(call[0] == "update" for call in calls))

    def test_pilot_selection_legacy_stub_dispatches_only_explicit_targets(self):
        self.prepare({f"traffic_gen_{number}": {"running": True} for number in range(1, 31)})
        shuffle = Path(self.tmp.name) / "shuf"
        shuffle.write_text("#!/bin/sh\ncat\n")
        shuffle.chmod(0o755)
        result = self.run_script(
            "traffic_personas.sh", "--prepared-only", "--legacy", "--ids", "1-30",
            "--expected-count", "30", "--expected-hostname", "test-docker-host",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        workers = [call for call in self.state_data()["calls"] if call[0] == "exec" and "--detach" in call]
        self.assertEqual({call[call.index("--user") + 2] for call in workers},
                         {f"id-traffic_gen_{number}" for number in range(1, 31)})

    def test_pilot_selection_rejected_live_request_never_dispatches(self):
        for failure in ("missing", "label", "stopped"):
            with self.subTest(failure=failure):
                self.prepare_pilot_selection("a", range(1, 31))
                state = self.state_data()
                if failure == "missing":
                    del state["containers"]["eta-a-30"]
                elif failure == "label":
                    state["containers"]["eta-a-30"]["inventory_label"] = "false"
                else:
                    state["containers"]["eta-a-30"]["running"] = False
                self.state.write_text(json.dumps(state))
                result = self.run_script(
                    "traffic_personas.sh", "--prepared-only", "--instance-alias", "a",
                    "--ids", "1-30", "--expected-count", "30", "--expected-hostname", "test-docker-host",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(call[0] in {"exec", "update", "run"}
                                     for call in self.state_data()["calls"]))

    def test_target_selects_correct_pool_and_passes_safe_worker_configuration(self):
        legacy = ("--legacy", "--ids", "1-30", "--expected-count", "30",
                  "--expected-hostname", "test-docker-host")
        for target, prefix in (("10.0.1.254", "traffic_gen"), ("10.0.1.142", "victim_gen"),
                               ("10.0.1.87", "victim_gen")):
            self.prepare_load_group(count=35, selected_count=30)
            state = self.state_data()
            state["containers"].update({f"victim_gen_{i}": {"running": True} for i in range(1, 36)})
            state["networks"]["eta-victim-traffic"] = "172.21.0.0/22"
            self.state.write_text(json.dumps(state))
            result = self.run_script("traffic_personas.sh", "--target", target, *legacy)
            self.assertEqual(result.returncode, 0, result.stderr)
            launches = [call for call in self.state_data()["calls"] if "--detach" in call]
            self.assertEqual(len(launches), 30)
            for call in launches:
                self.assertTrue(call[call.index("--user") + 2].startswith("id-" + prefix + "_"))
                self.assertIn("ETA_DEMO_TARGET=" + target, call)
                self.assertIn("ETA_DEMO_PORT=18080", call)
                self.assertNotIn("ETA_DEMO_RESOLVERS", " ".join(call))
                self.assertEqual(call[-1], "https")
                self.assertIn('https://$target:$port/', call[-5])
                self.assertNotIn("http://", call[-5])
            result = self.run_script("traffic_personas.sh", "--https", "--target", target, "--listener-command")
            self.assertIn("--self-signed", result.stdout)
            peer = "10.0.1.87" if target == "10.0.1.254" else "10.0.1.254"
            self.assertIn(f"--bind-ip {target} --allow-source {peer}", result.stdout)
        result = self.run_script("traffic_personas.sh", "--target", "10.0.1.254",
                                 "--docker-host", "10.0.1.87", "--listener-command")
        self.assertIn("--bind-ip 10.0.1.254 --allow-source 10.0.1.87", result.stdout)
        result = self.run_script("traffic_personas.sh", "--target", "10.0.1.87",
                                 "--docker-host", "10.0.1.142")
        self.assertEqual(result.returncode, 2)
        self.prepare_load_group(count=30, selected_count=30)
        clock = Path(self.tmp.name) / "date-calls"
        date = Path(self.tmp.name) / "date"
        date.write_text("#!/bin/sh\ncount=0\n"
                        '[ ! -f "$TEST_DATE_CALLS" ] || count=$(cat "$TEST_DATE_CALLS")\n'
                        'count=$((count + 1)); echo "$count" > "$TEST_DATE_CALLS"\n'
                        'if [ "$count" -le 2 ]; then echo 1999999999; else echo 2000000000; fi\n')
        date.chmod(0o755)
        self.env["TEST_DATE_CALLS"] = str(clock)
        result = self.run_script("traffic_personas.sh", "--target", "10.0.1.254",
                                 "--start-at", "2000000000", *legacy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("waiting for shared epoch 2000000000", result.stdout)
        self.assertEqual(sum("--detach" in call for call in self.state_data()["calls"]), 30)
        self.prepare({})
        result = self.run_script("traffic_personas.sh", "--target", "203.0.113.8", *legacy)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.state_data()["calls"], [])
        result = self.run_script("traffic_personas.sh", "--target", "10.0.1.254",
                                 "--start-at", "1000000000", *legacy)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.state_data()["calls"], [])

    def test_prepared_only_selects_balanced_hosts_without_installing(self):
        self.prepare_load_group(count=35, selected_count=30)
        result = self.run_script("traffic_personas.sh", "--https", "--prepared-only",
                                 "--target", "10.0.1.254", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.state_data()["calls"]
        workers = [call for call in calls if "--detach" in call]
        self.assertEqual(len(workers), 30)
        self.assertEqual(len({call[call.index("--user") + 2] for call in workers}), 30)
        self.assertEqual({profile: sum(call[-4] == profile for call in workers)
                          for profile in "ABCD"}, {"A": 8, "B": 8, "C": 7, "D": 7})
        self.assertFalse(any("apk" in call for call in calls))
        self.prepare_load_group(count=35, selected_count=30)
        self.env["DEMO_PREPARED_TOOLS"] = ""
        result = self.run_script("traffic_personas.sh", "--https", "--prepared-only",
                                 "--target", "10.0.1.254", "--legacy", "--ids", "1-30",
                                 "--expected-count", "30", "--expected-hostname", "test-docker-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("curl is no longer available", result.stderr)
        self.assertFalse(any("--detach" in call for call in self.state_data()["calls"]))

    def test_encrypted_uploads_stream_and_periodic_worker_stops_on_missed_slot(self):
        self.prepare_load_group(count=30, selected_count=30)
        result = self.run_script("traffic_personas.sh", "--https", "--target", "10.0.1.254",
                                 "--legacy", "--ids", "1-30", "--expected-count", "30",
                                 "--expected-hostname", "test-docker-host")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.state_data()["calls"]
        launches = [call for call in calls if "--detach" in call]
        self.assertEqual(len(launches), 30)
        self.assertTrue(all(call[-1] == "https" for call in launches))
        directory = Path(self.tmp.name)
        lock = directory / "encrypted-lock"
        uptime = directory / "uptime"
        worker = launches[0][-5].replace("/tmp/eta-load-test.lock", str(lock)).replace("/proc/uptime", str(uptime))
        calls_log = directory / "curl-calls"
        curl = directory / "curl"
        curl.write_text("#!/bin/sh\n"
                        'printf "%s\\n" "$*" >> "$TEST_CURL_LOG"\n'
                        'printf "X-ETA-Max-Upload-Bytes: 10485760\\r\\n"\n'
                        'case "$*" in *--upload-file*) test "$(wc -c < "$TEST_PAYLOAD")" -eq 1048576;; esac\n')
        curl.chmod(0o755)
        env = {**self.env, "ETA_DEMO_TARGET": "192.0.2.10", "ETA_DEMO_PORT": "18080",
               "TEST_CURL_LOG": str(calls_log), "TEST_PAYLOAD": str(lock / "dummy.bin")}
        preflight = next(arg for call in calls for arg in call
                         if "HTTPS listener must advertise a 10-MiB upload cap" in arg)
        preflight = preflight.replace("/tmp/eta-load-test.lock", str(lock))
        for profile in ("A", "B", "C", "D"):
            result = subprocess.run(
                ["sh", "-ec", preflight, "sh", profile, "192.0.2.10", "18080"],
                env=env, text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, (profile, result.stderr))
            self.assertTrue(lock.exists())
            (lock / "persona").unlink()
            lock.rmdir()
        preflight_calls = calls_log.read_text().splitlines()
        self.assertEqual(len(preflight_calls), 5)
        self.assertTrue(all("https://192.0.2.10:18080/" in call for call in preflight_calls))
        calls_log.write_text("")
        lock.mkdir()
        upload = subprocess.run(["sh", "-ec", worker, "sh", "C", "host", "0", "https"],
                                env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(upload.returncode, 0, upload.stderr)
        rows = calls_log.read_text().splitlines()
        self.assertEqual(len(rows), 30)
        self.assertTrue(all("--upload-file" in row and "--insecure" in row and
                            "https://192.0.2.10:18080/upload" in row for row in rows))
        self.assertFalse(lock.exists())
        calls_log.write_text("")
        cut = directory / "cut"
        cut.write_text('#!/bin/sh\nn=$(cat "$TEST_CLOCK")\necho "$((n + 6))" > "$TEST_CLOCK"\necho "$n"\n')
        cut.chmod(0o755)
        clock = directory / "clock"
        clock.write_text("1000")
        lock.mkdir()
        beacon = subprocess.run(["sh", "-ec", worker, "sh", "B", "host", "0", "https"],
                                env={**env, "TEST_CLOCK": str(clock)}, text=True,
                                capture_output=True, timeout=10)
        self.assertNotEqual(beacon.returncode, 0)
        self.assertIn("missed five-second HTTPS slot", beacon.stderr)
        self.assertIn("https://192.0.2.10:18080/", calls_log.read_text())
        self.assertFalse(lock.exists())

    def test_go_live_wrapper_validates_exact_pool_count_and_preserves_default(self):
        directory = Path(self.tmp.name)
        key, known = directory / "key", directory / "known"
        key.touch()
        known.touch()
        calls = directory / "wrapper-calls"
        ssh = directory / "ssh"
        ssh.write_text(
            "#!/usr/bin/env python3\n"
            "import os, shlex, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "command = sys.argv[-1]\n"
            'with open(os.environ["TEST_WRAPPER_LOG"], "a") as log:\n'
            '    log.write(command + "\\n")\n'
            'if "bash -s --" in command:\n'
            '    body = sys.stdin.read().replace("/home/ubuntu/eta-demo/docker_demo_common.sh", '
            'os.environ["TEST_COMMON_SCRIPT"])\n'
            '    result = subprocess.run(["bash", "-s", "--", *shlex.split(command)[-3:]], '
            "input=body, text=True)\n"
            "    raise SystemExit(result.returncode)\n"
            'if command == "date +%s": print(int(time.time()))\n'
        )
        python = directory / "python3"
        python.write_text(
            '#!/bin/sh\nif [ "$1" = "-" ]; then cat >/dev/null; exit 0; fi\n'
            f"exec {shlex.quote(sys.executable)} \"$@\"\n"
        )
        for name in ("systemctl", "ss", "ip", "shuf", "systemd-run"):
            program = directory / name
            program.write_text("#!/bin/sh\nexit 0\n")
            program.chmod(0o755)
        ssh.chmod(0o755)
        python.chmod(0o755)
        env = {**self.env, "ETA_DEMO_SSH_KEY": str(key),
               "ETA_DEMO_KNOWN_HOSTS": str(known), "TEST_WRAPPER_LOG": str(calls),
               "TEST_COMMON_SCRIPT": str(ROOT / "examples/docker_demo_common.sh")}
        env.pop("ETA_DEMO_CONTAINER_COUNT", None)

        def prepare_pools(count):
            self.prepare({f"{prefix}_{index}": {"running": True}
                          for prefix in ("traffic_gen", "victim_gen")
                          for index in range(1, count + 1)})
            state = self.state_data()
            state["networks"]["eta-victim-traffic"] = "172.21.0.0/22"
            self.state.write_text(json.dumps(state))

        prepare_pools(50)
        result = subprocess.run(
            ["bash", str(ROOT / "examples/start_demo.sh"), "--check"],
            env={**env, "ETA_DEMO_CONTAINER_COUNT": "50"}, input="",
            text=True, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("10.0.1.87: 50 guarded running nodes", result.stdout)
        self.assertIn("10.0.1.254: 50 guarded running nodes", result.stdout)
        self.assertFalse(any(call[0] in {"run", "start", "rm", "update"}
                             for call in self.state_data()["calls"]))
        state = self.state_data()
        state["containers"]["traffic_gen_51"] = {"running": True}
        self.state.write_text(json.dumps(state))
        result = subprocess.run(
            ["bash", str(ROOT / "examples/start_demo.sh"), "--check"],
            env={**env, "ETA_DEMO_CONTAINER_COUNT": "50"}, input="",
            text=True, capture_output=True, timeout=60,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Expected exactly 50 running traffic_gen_* containers; found 51",
                      result.stderr)
        prepare_pools(100)
        result = subprocess.run(
            ["bash", str(ROOT / "examples/start_demo.sh"), "--check"],
            env=env, input="", text=True, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("100 guarded running nodes", result.stdout)

    def test_go_live_wrapper_rejects_invalid_pool_counts_before_ssh(self):
        directory = Path(self.tmp.name)
        key, known = directory / "key", directory / "known"
        key.touch()
        known.touch()
        calls = directory / "wrapper-calls"
        ssh = directory / "ssh"
        ssh.write_text(f'#!/bin/sh\necho called >> {shlex.quote(str(calls))}\n')
        ssh.chmod(0o755)
        for count in ("29", "101", "050", "fifty"):
            with self.subTest(count=count):
                result = subprocess.run(
                    ["bash", str(ROOT / "examples/start_demo.sh"), "--check"],
                    env={**self.env, "ETA_DEMO_SSH_KEY": str(key),
                         "ETA_DEMO_KNOWN_HOSTS": str(known),
                         "ETA_DEMO_CONTAINER_COUNT": count},
                    input="", text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("must be an integer from 30 to 100", result.stderr)
        self.assertFalse(calls.exists())

    def test_go_live_wrapper_checks_both_vms_before_start_and_cleans_failed_partial_launch(self):
        directory = Path(self.tmp.name)
        key, known = directory / "key", directory / "known"
        key.touch()
        known.touch()
        calls = directory / "wrapper-calls"
        ssh = directory / "ssh"
        ssh.write_text(
            "#!/bin/sh\n"
            'printf "ssh %s\\n" "$*" >> "$TEST_WRAPPER_LOG"\n'
            'case "$*" in *"ubuntu@10.0.1.87"*"date +%s"*) '
            '[ "${TEST_SLOW_CLOCK:-0}" != 1 ] || sleep 6;; esac\n'
            'case "$*" in *"date +%s"*) now=$(date +%s); '
            'echo "$((now + ${TEST_CLOCK_OFFSET:-0}))"; exit 0;; esac\n'
            'case "$*" in *"ubuntu@10.0.1.254"*"systemd-run"*"--bind-ip 10.0.1.254"*) exit 7;; esac\n'
            "exit 0\n"
        )
        scp = directory / "scp"
        scp.write_text('#!/bin/sh\nprintf "scp %s\\n" "$*" >> "$TEST_WRAPPER_LOG"\n')
        python = directory / "python3"
        python.write_text("#!/bin/sh\nexit 0\n")
        for program in (ssh, scp, python):
            program.chmod(0o755)
        env = {**self.env, "ETA_DEMO_SSH_KEY": str(key),
               "ETA_DEMO_KNOWN_HOSTS": str(known), "TEST_WRAPPER_LOG": str(calls),
               "TEST_SLOW_CLOCK": "1"}
        check = subprocess.run(["bash", str(ROOT / "examples/start_demo.sh"), "--check"],
                               env=env, input="", text=True, capture_output=True, timeout=15)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(len([s for s in calls.read_text().splitlines() if s.startswith("ssh ")]), 4)
        self.assertNotIn("systemd-run", calls.read_text())
        skew = subprocess.run(["bash", str(ROOT / "examples/start_demo.sh"), "--check"],
                              env={**env, "TEST_SLOW_CLOCK": "0", "TEST_CLOCK_OFFSET": "30"},
                              input="", text=True, capture_output=True, timeout=15)
        self.assertNotEqual(skew.returncode, 0)
        self.assertIn("clock differs", skew.stderr)
        calls.write_text("")
        result = subprocess.run(["bash", str(ROOT / "examples/start_demo.sh")],
                                env={**env, "TEST_SLOW_CLOCK": "0"}, input="", text=True,
                                capture_output=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        lines = calls.read_text().splitlines()
        self.assertEqual(sum("systemd-run" in line for line in lines), 2)
        self.assertTrue(any("ubuntu@10.0.1.87 sudo -A systemctl stop eta-demo-https.service" in line
                            for line in lines), (result.stderr, lines))
        self.assertFalse(any("--start-at" in line for line in lines))

    def test_load_orchestrator_selects_running_group_and_splits_profiles(self):
        self.prepare_load_group()
        result = self.run_script("orchestrate_load_test.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.state_data()["calls"]
        installs = [call for call in calls if call[0] == "exec" and "apk" in call]
        self.assertEqual(len(installs), 10)
        expected = {f"id-traffic_gen_{i}" for i in range(3, 13)}
        self.assertEqual({call[3] for call in installs}, expected)
        self.assertEqual([call[-1] for call in installs], ["curl"] * 10)
        workers = [call for call in calls if call[0] == "exec" and "1900" in call]
        self.assertEqual(len(workers), 10)
        self.assertEqual({call[3]: call[-3] for call in workers},
                         dict(zip([call[3] for call in installs], ["A"] * 3 + ["B"] * 4 + ["C"] * 3)))
        announcements = [line for line in result.stdout.splitlines()
                         if line.startswith("[SIMULATION ")]
        self.assertEqual(len(announcements), 10)
        workers_by_id = {call[3]: call for call in workers}
        for index, (line, install) in enumerate(zip(announcements, installs), start=1):
            call = workers_by_id[install[3]]
            name = call[3].removeprefix("id-")
            ip = f"172.20.0.{int(name.split('_')[-1]) + 1}"
            self.assertIn(f"[SIMULATION {index}/10] Infecting {name} ({ip})", line)
            self.assertIn({"A": "HTTPS keepalives", "B": "HTTPS uploads",
                          "C": "HTTPS request bursts"}[call[-3]], line)
            self.assertEqual(call[-2], f"{name} ({ip})")
            self.assertEqual(call[-1], "60")
        self.assertIn("10 hosts total = 3 HTTPS keepalive + 4 HTTPS upload + 3 HTTPS burst",
                      result.stdout)
        self.prepare_load_group()
        result = self.run_script("orchestrate_load_test.sh", "--stage")
        self.assertEqual(result.returncode, 0, result.stderr)
        stage_workers = [call for call in self.state_data()["calls"] if call[0] == "exec" and "1900" in call]
        self.assertEqual(len(stage_workers), 10)
        self.assertTrue(all(call[-1] == "2" for call in stage_workers))
        self.assertIn("Keepalive sleep: 2s", result.stdout)
        self.prepare_load_group()
        self.env["DEMO_TIMEOUT_INSTALL_ONCE"] = "1"
        result = self.run_script("orchestrate_load_test.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("retrying once", result.stderr)
        self.assertEqual(sum(call[0] == "exec" and "apk" in call for call in self.state_data()["calls"]), 11)
        del self.env["DEMO_TIMEOUT_INSTALL_ONCE"]
        self.assertFalse(any(call[0] in {"run", "start", "rm"} for call in calls))
        for i in range(3, 13):
            self.assertIn(f"traffic_gen_{i}", result.stdout)
            self.assertIn(f"172.20.0.{i + 1}", result.stdout)
        self.prepare_load_group(count=9)
        result = self.run_script("orchestrate_load_test.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] == "exec" for call in self.state_data()["calls"]))
        self.prepare_load_group()
        self.env["DEMO_FAIL_INSTALL"] = "1"
        result = self.run_script("orchestrate_load_test.sh")
        self.assertNotEqual(result.returncode, 0)
        updates = [call for call in self.state_data()["calls"] if call[0] == "update"]
        self.assertEqual(len(updates), 2)
        self.assertEqual(updates[-1][1:5], ["--memory", "32m", "--memory-swap", "64m"])
        self.assertFalse(any("1900" in call for call in self.state_data()["calls"]))
        del self.env["DEMO_FAIL_INSTALL"]
        self.prepare_load_group()
        self.env["DEMO_FAIL_PREFLIGHT"] = "1"
        result = self.run_script("orchestrate_load_test.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any("1900" in call for call in self.state_data()["calls"]))
        self.assertNotIn("[SIMULATION ", result.stdout)
        del self.env["DEMO_FAIL_PREFLIGHT"]
        self.prepare_load_group()
        state = self.state_data()
        state["containers"]["traffic_gen_12"]["image"] = "foreign-image"
        self.state.write_text(json.dumps(state))
        result = self.run_script("orchestrate_load_test.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] == "exec" for call in self.state_data()["calls"]))

    def test_load_workers_are_bounded_report_failures_and_clean_up(self):
        self.prepare_load_group()
        result = self.run_script("orchestrate_load_test.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        workers = [call for call in self.state_data()["calls"] if call[0] == "exec" and "1900" in call]
        worker = workers[0][workers[0].index("-ec") + 1]
        directory = Path(self.tmp.name)
        fake_program = """#!/bin/sh
program="${0##*/}"
size=0
for arg do
    case "$arg" in
        @*) file="${arg#@}"; [ ! -f "$file" ] || size=$(wc -c < "$file");;
    esac
done
printf '%s|%s|%s\\n' "$program" "$*" "$size" >> "$LOAD_CALL_LOG"
[ "${LOAD_FAIL_PROGRAM:-}" != "$program" ]
"""
        for program in ("curl", "sleep"):
            path = directory / program
            path.write_text(fake_program)
            path.chmod(0o755)
        for profile in ("A", "B", "C"):
            temp = directory / profile
            temp.mkdir()
            log = directory / f"{profile}.jsonl"
            env = {**self.env, "TMPDIR": str(temp), "LOAD_CALL_LOG": str(log)}
            host = "traffic_gen_42 (172.20.0.43)"
            result = subprocess.run(["bash", "-ec", worker, "sh", profile, host], env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            progress = [line for line in result.stdout.splitlines() if "Iteration " in line]
            self.assertEqual(len(progress), 30)
            self.assertTrue(all(line.startswith(f"[{host} | Profile {profile}]") for line in progress))
            self.assertIn(f"[{host}] COMPLETE:", result.stdout)
            calls = [line.split("|", 2) for line in log.read_text().splitlines()]
            if profile == "A":
                requests = [call for call in calls if call[0] == "curl"]
                self.assertEqual(len(requests), 30)
                self.assertTrue(all("https://10.0.1.18:18080/" in call[1] for call in requests))
                self.assertTrue(all("--insecure" in call[1] for call in requests))
                self.assertTrue(all(call[2] == "0" for call in requests))
                self.assertEqual(sum(call[:2] == ["sleep", "60"] for call in calls), 29)
            elif profile == "B":
                requests = [call for call in calls if call[0] == "curl"]
                self.assertEqual(len(requests), 30)
                self.assertTrue(all(int(call[2]) == 1048576 for call in requests))
                self.assertTrue(all("https://10.0.1.18:18080/upload" in call[1]
                                    for call in requests))
                self.assertTrue(all("--insecure" in call[1] for call in requests))
            else:
                requests = [call for call in calls if call[0] == "curl"]
                self.assertEqual(len(requests), 300)
                self.assertTrue(all("https://10.0.1.18:18080/" in call[1] for call in requests))
                self.assertTrue(all("--insecure" in call[1] for call in requests))
                self.assertEqual(sum(call[:2] == ["sleep", "0.1"] for call in calls), 300)
            self.assertEqual(list(temp.iterdir()), [])
        result = subprocess.run(["bash", "-ec", worker, "sh", "B", host],
            env={**env, "LOAD_FAIL_PROGRAM": "curl"}, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("30 failed operations", result.stderr)
        self.assertIn(f"[{host}] HTTPS upload failed", result.stderr)
        self.assertNotIn("COMPLETE:", result.stdout)
        self.assertEqual(list(temp.iterdir()), [])


class HTTPSDemoTests(unittest.TestCase):
    def test_self_signed_option_generates_and_cleans_certificate(self):
        with patch("sys.argv", ["listener", "--port", "18080", "--self-signed"]), \
             patch.object(docker_demo_victim, "serve_http") as serve:
            def inspect(args, context):
                self.assertTrue(Path(args.cert).exists())
                self.assertTrue(Path(args.key).exists())
                self.assertEqual(Path(args.key).stat().st_mode & 0o777, 0o600)
                self.assertIsInstance(context, ssl.SSLContext)
                self.cert = args.cert
            serve.side_effect = inspect
            docker_demo_victim.main()
            self.assertFalse(Path(self.cert).exists())

    def test_listener_accepts_only_its_configured_peer_and_validates_vm_pairs(self):
        server = object.__new__(docker_demo_victim.DemoServer)
        server.allowed_source = "192.0.2.10"
        self.assertTrue(server.verify_request(None, ("192.0.2.10", 1234)))
        self.assertFalse(server.verify_request(None, ("192.0.2.11", 1234)))
        self.assertFalse(server.verify_request(None, ("192.0.2.1", 1234)))
        for bind, peer in (("10.0.1.254", "10.0.1.142"), ("10.0.1.142", "10.0.1.254"),
                           ("10.0.1.254", "10.0.1.87"), ("10.0.1.87", "10.0.1.254")):
            with patch("sys.argv", ["listener", "--port", "18080", "--bind-ip", bind,
                                   "--allow-source", peer]), \
                 patch.object(docker_demo_victim, "serve_http") as serve:
                docker_demo_victim.main()
                args = serve.call_args.args[0]
                self.assertEqual((args.bind_ip, args.allow_source), (bind, peer))
        errors = io.StringIO()
        with patch("sys.argv", ["listener", "--bind-ip", "10.0.1.142", "--allow-source", "10.0.1.142"]), \
             patch("sys.stderr", errors), self.assertRaises(SystemExit) as failure:
            docker_demo_victim.main()
        self.assertEqual(failure.exception.code, 2)
        self.assertIn("opposite lab VM", errors.getvalue())

    def test_dns_responder_is_test_zone_only_nonrecursive_and_bounded(self):
        question = b"\x04test\x04demo\x07invalid\x00" + struct.pack("!HH", 1, 1)
        packet = struct.pack("!6H", 123, 0x0100, 1, 0, 0, 0) + question
        connection, server = Mock(), Mock()
        server.allow_reply.return_value = True
        with patch.object(docker_demo_victim, "ALLOWED_SOURCE", "192.0.2.10"):
            docker_demo_victim.DNSHandler((packet, connection), ("192.0.2.10", 1234), server)
        response = connection.sendto.call_args.args[0]
        self.assertEqual(struct.unpack("!6H", response[:12]), (123, 0x8103, 1, 0, 0, 0))
        self.assertLessEqual(len(response), len(packet))
        connection.reset_mock()
        with patch.object(docker_demo_victim, "ALLOWED_SOURCE", "192.0.2.10"):
            docker_demo_victim.DNSHandler((packet, connection), ("192.0.2.1", 1234), server)
        connection.sendto.assert_not_called()
        other = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        packet = struct.pack("!6H", 124, 0, 1, 0, 0, 0) + other
        with patch.object(docker_demo_victim, "ALLOWED_SOURCE", "192.0.2.10"):
            docker_demo_victim.DNSHandler((packet, connection), ("192.0.2.10", 1234), server)
        self.assertEqual(struct.unpack("!6H", connection.sendto.call_args.args[0][:12])[1], 0x8005)
        server.allow_reply.return_value = False
        connection.reset_mock()
        with patch.object(docker_demo_victim, "ALLOWED_SOURCE", "192.0.2.10"):
            docker_demo_victim.DNSHandler((packet, connection), ("192.0.2.10", 1234), server)
        connection.sendto.assert_not_called()

    def test_self_signed_tls_get_upload_and_upload_limit(self):
        server = object.__new__(docker_demo_victim.DemoServer)
        server.context = Mock()
        connection = Mock()
        address = ("192.0.2.10", 1234)
        with patch.object(docker_demo_victim.HTTPServer, "get_request", return_value=(connection, address)):
            wrapped, actual_address = server.get_request()
        connection.settimeout.assert_called_once_with(10)
        server.context.wrap_socket.assert_called_once_with(
            connection, server_side=True, do_handshake_on_connect=False,
        )
        self.assertIs(wrapped, server.context.wrap_socket.return_value)
        self.assertEqual(actual_address, address)
        with tempfile.TemporaryDirectory() as directory:
            cert, key = str(Path(directory) / "cert.pem"), str(Path(directory) / "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(cert, key)
            client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client_context.check_hostname = False
            client_context.verify_mode = ssl.CERT_NONE
            request = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
            self.assertEqual(memory_tls_exchange(server_context, client_context, request).status, 204)
            length = docker_demo_victim.MAX_UPLOAD_BYTES
            request = (f"POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: {length}\r\n\r\n".encode()
                       + b"x" * length)
            self.assertEqual(memory_tls_exchange(server_context, client_context, request).status, 204)
            request = f"POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: {length + 1}\r\n\r\n".encode()
            self.assertEqual(memory_tls_exchange(server_context, client_context, request).status, 413)

    def test_port_443_cannot_start_without_certificate(self):
        errors = io.StringIO()
        with patch("sys.argv", ["listener", "--port", "443"]), \
             patch("sys.stderr", errors), self.assertRaises(SystemExit) as failure:
            docker_demo_victim.main()
        self.assertEqual(failure.exception.code, 2)
        self.assertIn("port 443 requires HTTPS", errors.getvalue())

    def test_http_listener_accepts_streamed_ten_mib_only_when_enabled(self):
        limit = 10 * docker_demo_victim.MAX_UPLOAD_BYTES
        response, _ = memory_http_request(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n", limit)
        self.assertEqual(response.getheader("X-ETA-Max-Upload-Bytes"), "10485760")
        request = (f"POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: {limit}\r\n\r\n".encode()
                   + b"x" * limit)
        read_sizes = []
        self.assertEqual(memory_http_request(request, limit, read_sizes)[0].status, 204)
        self.assertEqual(sum(read_sizes), limit)
        self.assertLessEqual(max(read_sizes), 65536)
        self.assertEqual(memory_http_request(request)[0].status, 413)
        request = f"POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: {limit + 1}\r\n\r\n".encode()
        self.assertEqual(memory_http_request(request, limit)[0].status, 413)


if __name__ == "__main__":
    unittest.main()
