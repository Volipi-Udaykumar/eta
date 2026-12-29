import argparse
import contextlib
import http.client
import io
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from scripts import lab_metadata_test_server as dns_server
from scripts import pair_tls_endpoint as endpoint
from scripts import pair_tls_profiles as profiles
from scripts import pair_tls_supervisor as supervisor


class ProfileTests(unittest.TestCase):
    def test_seed_phases_and_normal_traffic(self):
        for profile in profiles.PROFILES:
            baseline, test = profiles.PROFILES[profile]
            for role in ("traffic", "victim"):
                for pair in range(1, 11):
                    tls, dns = profiles.schedule(profile, 42, role, pair)
                    self.assertEqual((tls, dns), profiles.schedule(profile, 42, role, pair))
                    self.assertEqual({entry.phase for entry in tls}, {"baseline", "test"})
                    self.assertEqual({entry.phase for entry in dns}, {"baseline", "test"})
                    self.assertTrue(all(0 <= entry.offset < baseline + test for entry in tls + dns))
                    normal = [entry for entry in tls if entry.behaviour in ("normal", "periodic")]
                    self.assertTrue(all(500 <= entry.upload <= 5000 and
                                        2048 <= entry.reply <= 40960 for entry in normal))
                    self.assertGreater(len({entry.upload for entry in normal}), 1)
                    self.assertGreater(len({entry.reply for entry in normal}), 1)
            self.assertNotEqual(profiles.schedule(profile, 42, "traffic", 6),
                                profiles.schedule(profile, 43, "traffic", 6))
            self.assertNotEqual(profiles.schedule(profile, 42, "traffic", 6),
                                profiles.schedule(profile, 42, "victim", 6))

    def test_behaviour_schedule_and_cadences(self):
        for profile in ("short", "long", "day"):
            baseline, test = profiles.PROFILES[profile]
            periodic, _ = profiles.schedule(profile, 12, "traffic", 1)
            self.assertEqual([entry.offset for entry in periodic], list(range(0, baseline + test, 60)))
            regular, dns = profiles.schedule(profile, 12, "victim", 1)
            self.assertTrue(all(30 <= b.offset - a.offset <= 90 for a, b in zip(regular, regular[1:])))
            self.assertTrue(all(75 <= b.offset - a.offset <= 105 for a, b in zip(dns, dns[1:])))
            bulk, _ = profiles.schedule(profile, 12, "traffic", 2)
            bulk = [entry for entry in bulk if entry.behaviour == "bulk-upload"]
            self.assertEqual(len(bulk), 3)
            self.assertTrue(all(entry.phase == "test" and entry.upload == 5 * 1024 * 1024
                                and entry.reply == 200 for entry in bulk))
            changed, _ = profiles.schedule(profile, 12, "traffic", 3)
            self.assertTrue(all(entry.behaviour == "cipher-change" for entry in changed
                                if entry.phase == "test"))
            _, long_dns = profiles.schedule(profile, 12, "traffic", 4)
            long_dns = [entry for entry in long_dns if entry.behaviour == "long-dns-label"]
            self.assertEqual(len(long_dns), 40)
            self.assertEqual(len({entry.name for entry in long_dns}), 40)
            self.assertTrue(all(entry.phase == "test" and len(entry.name.split(".")[0]) == 35
                                and entry.name.endswith(".example.com") for entry in long_dns))
            large, _ = profiles.schedule(profile, 12, "traffic", 5)
            self.assertTrue(all(5000 <= entry.upload <= 50000 and entry.upload % 10 == 0
                                for entry in large if entry.phase == "test"))

    def test_hard_profile_covers_every_container_once(self):
        self.assertEqual(len(profiles.HARD), 20)
        for (role, pair), (case, kind, expected, _) in profiles.HARD.items():
            tls, dns = profiles.schedule("hard", 42, role, pair)
            self.assertEqual(bool(expected), kind == "attack")
            self.assertTrue(all(0 <= event.service <= 10 and event.upload <= 5 * 1024 * 1024
                                and event.reply <= 5 * 1024 * 1024 for event in tls))
            if kind == "attack" and case not in ("beacon-5", "beacon-10", "beacon-20", "beacon-slow"):
                self.assertFalse([event for event in tls + dns
                                  if event.phase == "baseline" and event.behaviour == case])
        self.assertEqual(len(profiles.labels("hard", "traffic", 10, 42, 0)["cases"]), 20)

    def test_absolute_periodic_schedule_does_not_drift(self):
        class FakeClock:
            value = 1000.0
            def monotonic(self):
                return self.value
            def wait(self, seconds):
                self.value += seconds
                return False
            def is_set(self):
                return False

        clock = FakeClock()
        worker = object.__new__(supervisor.Supervisor)
        worker.profile_ready = threading.Event()
        worker.profile_ready.set()
        worker.args = argparse.Namespace(profile="short")
        worker.stop = threading.Event()
        worker.start_monotonic = 1000.0
        seen = []

        def client(_pair, _number, event):
            seen.append((event.offset, clock.value))
            clock.value += 9
            return True

        events = profiles.schedule("short", 7, "traffic", 1)[0][:3]
        with mock.patch.object(supervisor.time, "monotonic", clock.monotonic), \
                mock.patch.object(worker, "stop", clock), \
                mock.patch.object(worker, "run_client", side_effect=client), \
                mock.patch.object(worker, "apply_result", return_value=False):
            worker.profile_worker(1, events)
        self.assertEqual(seen, [(0, 1000), (60, 1060), (120, 1120)])

    def test_labels_and_summary(self):
        document = profiles.labels("short", "traffic", 10, 4, 1000)
        self.assertEqual(document["phases"]["baseline"]["end"], document["phases"]["test"]["start"])
        self.assertTrue(any(label["container"] == "traffic_gen_4" and
                            label["behaviour"] == "long-dns-label" and label["phase"] == "test"
                            for label in document["labels"]))
        self.assertFalse(any(label["behaviour"] == "long-dns-label" and label["phase"] == "baseline"
                             for label in document["labels"]))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "attempts.jsonl"
            (path.parent / "labels.json").write_text(json.dumps(document))
            empty = supervisor.summarize(path.parent)
            self.assertEqual(empty["traffic_gen_10"]["test"], {"attempted": 0, "succeeded": 0})
            entries = [
                {"container": "traffic_gen_1", "phase": "baseline", "result": "success"},
                {"container": "traffic_gen_1", "phase": "baseline", "result": "failure"},
                {"container": "traffic_gen_1", "phase": "test", "result": "success"},
            ]
            path.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
            result = supervisor.summarize(path.parent)
            self.assertEqual(result["traffic_gen_1"]["baseline"], {"attempted": 2, "succeeded": 1})
            self.assertEqual(result["traffic_gen_1"]["test"], {"attempted": 1, "succeeded": 1})

    def test_profile_limits_and_outer_timeout(self):
        base = [sys.executable, str(ROOT / "scripts/pair_tls_supervisor.py"), "--dry-run",
                "--state", "/tmp/unused-pair-test", "--role", "traffic", "--pairs", "10",
                "--profile", "long", "--seed", "42", "--ca", "/tmp/ca",
                "--cert", "/tmp/cert", "--key", "/tmp/key"]
        valid = subprocess.run(base + ["--max-seconds", "28800"], capture_output=True, text=True, timeout=5)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(json.loads(valid.stdout)["duration"], 435 * 60)
        for maximum in ("26100", "28801"):
            result = subprocess.run(base + ["--max-seconds", maximum], capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
        with tempfile.TemporaryDirectory() as temporary:
            args = ["pair_tls_supervisor.py", "--start", "--state", str(Path(temporary) / "run"),
                    "--role", "traffic", "--pairs", "10", "--profile", "short", "--seed", "42",
                    "--ca", "/tmp/ca", "--cert", "/tmp/cert", "--key", "/tmp/key",
                    "--max-seconds", "6300", "--start-at", "1120"]
            with mock.patch.object(sys, "argv", args), mock.patch.object(supervisor.time, "time", return_value=1000), \
                    mock.patch.object(supervisor, "validate_tls_files"), \
                    mock.patch.object(supervisor.subprocess, "Popen") as popen, contextlib.redirect_stdout(io.StringIO()):
                popen.return_value.pid = 12
                supervisor.main()
            self.assertEqual(popen.call_args.args[0][:5],
                             ["timeout", "--foreground", "--signal=TERM", "--kill-after=5s", "6295s"])

    def test_cleanup_kills_a_stuck_child(self):
        worker = object.__new__(supervisor.Supervisor)
        worker.lock = threading.Lock()
        child = mock.Mock()
        child.poll.return_value = None
        child.wait.side_effect = [subprocess.TimeoutExpired("child", 2), 0]
        child.returncode = -9
        worker.client_processes = set()
        worker.children = [child]
        worker.child_commands = {child: ("service", "start")}
        worker.command = mock.Mock()
        worker.record = mock.Mock()
        with mock.patch.object(supervisor.time, "monotonic", side_effect=[0, 0, 2, 2]):
            worker.terminate_children()
        child.terminate.assert_called_once()
        child.kill.assert_called_once()
        self.assertEqual(child.wait.call_args_list, [mock.call(timeout=2), mock.call(timeout=1)])

    def test_service_lifetimes_and_profile_ports(self):
        worker = object.__new__(supervisor.Supervisor)
        worker.args = argparse.Namespace(profile="long", role="traffic", pairs=10, seed=7,
                                         max_seconds=28800, cert="/tmp/cert", key="/tmp/key")
        worker.host = supervisor.HOSTS["traffic"]
        worker.stop = threading.Event()
        worker.containers = {}
        addresses = [(100 + number, f"172.20.0.{number + 1}") for number in range(1, 11)]
        with mock.patch.object(supervisor.socket, "socket"), \
                mock.patch.object(worker, "inspect", side_effect=addresses), \
                mock.patch.object(worker, "has_container_curl", return_value=True), \
                mock.patch.object(worker, "spawn") as spawn:
            worker.start_services(mock.Mock())
        calls = spawn.call_args_list
        self.assertEqual(len(calls), 21)
        dns_command = calls[0].args[1]
        self.assertEqual(dns_command[dns_command.index("--max-seconds") + 1], "28800")
        for number in range(1, 11):
            server_command = calls[2 * number - 1].args[1]
            forward_command = calls[2 * number].args[1]
            self.assertEqual(server_command[server_command.index("--observe-port") + 1],
                             str(18200 + number))
            self.assertEqual(forward_command[forward_command.index("--port") + 1], str(18200 + number))
            self.assertIn("--parent", server_command)
            self.assertIn("--parent", forward_command)

    def test_worker_error_stops_run(self):
        worker = object.__new__(supervisor.Supervisor)
        worker.stop = threading.Event()
        with mock.patch.object(worker, "profile_worker", side_effect=OSError("disk unavailable")):
            worker.profile_task(1, [])
        self.assertTrue(worker.stop.is_set())
        self.assertIn("disk unavailable", worker.reason)

    def test_dns_zone_is_nonrecursive_and_probes_are_not_queries(self):
        def question(name):
            encoded = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
            return struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + encoded + b"\0" + struct.pack("!HH", 1, 1)
        packet = question("a" * 35 + ".example.com")
        response, _, _, result = dns_server.dns_response(packet, "example.com", "10.0.1.87")
        self.assertEqual(result, "NOERROR")
        self.assertEqual(struct.unpack("!H", response[6:8])[0], 1)
        self.assertEqual(socket.inet_ntoa(response[-4:]), "10.0.1.87")
        self.assertEqual(dns_server.dns_response(question("outside.test"), "example.com")[3], "REFUSED")
        with self.assertRaises(ValueError):
            supervisor.dns_exchange("8.8.8.8", "www.example.com")
        with self.assertRaises(ValueError):
            supervisor.dns_exchange("10.0.1.87", "outside.test")

    def test_dns_query_targets_only_lab_responder(self):
        class FakeSocket:
            packet = b""
            destination = None
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                pass
            def settimeout(self, _seconds):
                pass
            def sendto(self, packet, destination):
                self.packet, self.destination = packet, destination
            def recvfrom(self, _size):
                response = dns_server.dns_response(self.packet, "example.com", "10.0.1.87")[0]
                return response, self.destination

        fake = FakeSocket()
        with mock.patch.object(supervisor.socket, "socket", return_value=fake):
            sent, received = supervisor.dns_exchange("10.0.1.87", "www.example.com")
        self.assertEqual(fake.destination, ("10.0.1.87", 53))
        self.assertEqual(sent, len(fake.packet))
        self.assertGreater(received, sent)

    def test_dns_query_is_not_sent_without_probe_confirmation(self):
        worker = object.__new__(supervisor.Supervisor)
        worker.host = supervisor.HOSTS["traffic"]
        worker.args = argparse.Namespace(seed=42)
        worker.containers = {1: (123, True)}
        worker.command = mock.Mock()
        worker.record_attempt = mock.Mock()
        event = profiles.Attempt(0, "baseline", "normal-dns", "dns", name="www.example.com")
        with mock.patch.object(supervisor, "verify_dns", side_effect=RuntimeError("wrong responder")) as verify, \
                mock.patch.object(worker, "tracked_command") as query:
            self.assertFalse(worker.run_dns(1, event))
        verify.assert_called_once_with("10.0.1.254", "ETA-PAIR-DNS-42", "10.0.1.87")
        query.assert_not_called()
        worker.record_attempt.assert_called_once()

    def test_dns_responder_echoes_probe_and_answers_locally(self):
        limits = dns_server.Limits("127.0.0.1", 10, 10)
        server = dns_server.ThreadedUDPServer(("127.0.0.1", 0), limits)
        server.extra_zone = "example.com"
        server.answer_address = "127.0.0.1"
        server.probe_token = b"ETA-PAIR-DNS-42"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(server.probe_token, server.server_address)
                self.assertEqual(client.recv(512), server.probe_token)
                name = b"\x03www\x07example\x03com\x00"
                query = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
                client.sendto(query, server.server_address)
                response = client.recv(512)
                self.assertEqual(struct.unpack("!H", response[2:4])[0] & 15, 0)
                self.assertEqual(socket.inet_ntoa(response[-4:]), "127.0.0.1")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_cipher_change_keeps_tls_version_and_streams_random_upload(self):
        command = supervisor.curl_command(
            "traffic_gen_3", "10.0.1.254", 18203, "1.3", 2048, "POST",
            "CA", 123, "/tmp/ca", True, 5242880, True)
        shell = command[-1]
        self.assertIn("head -c 5242880 /dev/urandom", shell)
        self.assertIn("--tlsv1.3 --tls-max 1.3", shell)
        self.assertIn("--tls13-ciphers", shell)
        self.assertIn("--data-binary @-", shell)
        self.assertNotIn("--insecure", shell)

    def test_profile_upload_pipeline_transfers_five_mebibytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            fake = Path(temporary) / "curl"
            fake.write_text("#!/bin/sh\ncat <&3 >/dev/null\nwc -c\n")
            fake.chmod(0o700)
            command = supervisor.curl_command(
                "traffic_gen_2", "10.0.1.254", 18202, "1.2", 200, "POST",
                "CA", 123, "/tmp/ca", True, 5242880)
            process = subprocess.Popen(
                ["sh", "-c", command[-1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
                env={**os.environ, "PATH": temporary + os.pathsep + os.environ["PATH"]})
            assert process.stdin is not None and process.stdout is not None and process.stderr is not None
            try:
                self.assertEqual(process.wait(timeout=10), 0)
                self.assertEqual(int(process.stdout.read().strip()), 5242880)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)
                process.stdin.close()
                process.stdout.close()
                process.stderr.close()


class LocalTLSProfileTests(unittest.TestCase):
    def test_real_curl_changes_client_hello_and_randomizes_replies(self):
        with tempfile.TemporaryDirectory() as temporary:
            pki = Path(temporary) / "pki"
            subprocess.run(
                [sys.executable, str(ROOT / "scripts/create_live_tls_pki.py"),
                 "--server-ip", "127.0.0.1", "--output", str(pki)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(pki / "server.crt", pki / "server.key")
            hellos = []

            def capture(_conn, direction, _version, content_type, message_type, data):
                if direction == "read" and content_type == 22 and message_type == 1:
                    position = 4 + 2 + 32
                    position += 1 + data[position]
                    length = int.from_bytes(data[position:position + 2], "big")
                    hellos.append(data[position + 2:position + 2 + length])

            setattr(context, "_msg_callback", capture)
            with mock.patch.object(endpoint, "set_maxseg"):
                server = endpoint.TLSServer(("127.0.0.1", 0), context, "127.0.0.1")
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
            thread.start()
            try:
                port = server.server_address[1]
                for changed in (False, True):
                    command = supervisor.curl_command(
                        "traffic_gen_3", "127.0.0.1", port, "1.3", 2048, "POST",
                        "", 123, str(pki / "lab-ca.crt"), False, 3000, changed)
                    process = subprocess.Popen(
                        ["sh", "-c", command[-1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, text=True)
                    assert process.stdin is not None and process.stdout is not None and process.stderr is not None
                    try:
                        self.assertEqual(process.wait(timeout=15), 0, process.stderr.read())
                        fields = process.stdout.read().split()
                        self.assertEqual(fields[:4], ["200", "0", "3000", "2048"])
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=3)
                        process.stdin.close()
                        process.stdout.close()
                        process.stderr.close()
                self.assertEqual(len(hellos), 2)
                self.assertNotEqual(hellos[0], hellos[1])
                client_context = ssl.create_default_context(cafile=str(pki / "lab-ca.crt"))
                replies = []
                for _ in range(2):
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                        with client_context.wrap_socket(raw, server_hostname="eta-sink.test") as tls:
                            tls.sendall(b"GET / HTTP/1.1\r\nHost: eta-sink.test\r\n"
                                        b"X-ETA-Response-Size: 1024\r\n"
                                        b"X-ETA-Random-Response: 1\r\nConnection: close\r\n\r\n")
                            response = http.client.HTTPResponse(tls)
                            response.begin()
                            replies.append(response.read())
                self.assertEqual([len(body) for body in replies], [1024, 1024])
                self.assertNotEqual(replies[0], replies[1])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
