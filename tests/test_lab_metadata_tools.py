import ast
import importlib.util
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


ROOT = Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "scripts/lab_metadata_test_server.py"
RUNNER_PATH = Path(os.environ.get("LAB_METADATA_TEST_RUNNER", ROOT / "scripts/lab_metadata_test_run.sh"))
SPEC = importlib.util.spec_from_file_location("lab_metadata_test_server", SERVER_PATH)
if SPEC is None or SPEC.loader is None:
    raise ImportError("Cannot load the lab metadata test server")
SERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVER)


def question(name, query_type=1):
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", query_type, 1)


class LabMetadataServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.cert = Path(cls.temporary.name) / "server.crt"
        cls.key = Path(cls.temporary.name) / "server.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(cls.key), "-out", str(cls.cert), "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.limits = SERVER.Limits("127.0.0.1", 50, 20)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert), str(self.key))
        self.tls = SERVER.ThreadedHTTPServer(("127.0.0.1", 0), context, self.limits)
        self.dns = SERVER.ThreadedUDPServer(("127.0.0.1", 0), self.limits)
        self.threads = []
        for server in (self.tls, self.dns):
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            self.threads.append(thread)

    def tearDown(self):
        for server in (self.tls, self.dns):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=3)

    def query(self, name, query_type=1):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            client.sendto(question(name, query_type), self.dns.server_address)
            return client.recv(1024)

    def test_python_36_syntax(self):
        ast.parse(SERVER_PATH.read_text(encoding="utf-8"), feature_version=(3, 6))

    def test_dns_noerror_a_ttl_and_non_recursive(self):
        response = self.query("ok1.eta-sink.test")
        ident, flags, questions, answers, authority, additional = struct.unpack("!6H", response[:12])
        self.assertEqual((ident, flags & 15, questions, answers, flags & 0x80), (0x1234, 0, 1, 1, 0))
        self.assertEqual(struct.unpack("!I", response[-10:-6])[0], 60)
        self.assertEqual(socket.inet_ntoa(response[-4:]), "10.0.1.254")

    def test_dns_other_type_nxdomain_and_refused(self):
        for name, query_type, expected in (("ok8.eta-sink.test", 28, 0),
                                           ("missing.eta-sink.test", 1, 3),
                                           ("outside.test", 1, 5)):
            with self.subTest(name=name):
                response = self.query(name, query_type)
                self.assertEqual(struct.unpack("!H", response[2:4])[0] & 15, expected)
                self.assertEqual(struct.unpack("!H", response[6:8])[0], 0)

    def test_wrong_client_is_rejected(self):
        self.limits.client = "127.0.0.2"
        with self.assertRaises(socket.timeout):
            self.query("ok1.eta-sink.test")
        self.assertEqual(self.limits.count, 0)

    def test_rate_and_request_limits(self):
        limits = SERVER.Limits("127.0.0.1", 1, 1)
        self.assertTrue(limits.accept(("127.0.0.1", 10001), "DNS"))
        self.assertFalse(limits.accept(("127.0.0.1", 10002), "DNS"))
        self.assertFalse(limits.stop.is_set())
        limits.complete()
        self.assertTrue(limits.stop.is_set())

    def test_tls_verified_get_and_rejected_path(self):
        context = ssl.create_default_context(cafile=str(self.cert))
        for path, expected in (("/", b"204"), ("/other", b"404")):
            with socket.create_connection(self.tls.server_address, timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as client:
                    client.sendall(("GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".format(path)).encode())
                    self.assertIn(expected, client.recv(1024).split(b"\r\n", 1)[0])

    def test_server_automatically_stops(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("127.0.0.1", 0))
            tls_port = tcp.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            dns_port = udp.getsockname()[1]
        result = subprocess.run([sys.executable, str(SERVER_PATH), "--bind", "127.0.0.1",
                                 "--tls-port", str(tls_port), "--dns-port", str(dns_port),
                                 "--client", "127.0.0.1", "--cert", str(self.cert), "--key", str(self.key),
                                 "--max-seconds", "1"], capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)


class LabMetadataRunnerTests(unittest.TestCase):
    def test_dry_run_is_bounded(self):
        result = subprocess.run(["bash", str(RUNNER_PATH), "--dry-run"], check=True,
                                capture_output=True, text=True, timeout=5)
        self.assertIn("10 verified TLS", result.stdout)
        self.assertIn("8 A queries", result.stdout)
        self.assertNotIn("--insecure", RUNNER_PATH.read_text(encoding="utf-8"))

    def run_failure_scenario(self, scenario):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            folder = Path(directory)
            calls = folder / "calls"
            requests = folder / "requests"
            (folder / "hostname").write_text("#!/bin/sh\necho ubuntu-docker-uday-do-not-delete\n")
            (folder / "sleep").write_text("#!/bin/sh\nexit 0\n")
            (folder / "docker").write_text(
                '#!/bin/sh\nprintf "%s\\n" "$*" >> "$MOCK_CALLS"\n'
                'case "$1" in\n'
                '  inspect) case "$*" in *State.Running*) echo true;; *) echo 172.20.0.2;; esac;;\n'
                '  exec) case "$*" in\n'
                '    *https://eta-sink.test:18080*)\n'
                '      echo request >> "$MOCK_REQUESTS"\n'
                '      count=$(wc -l < "$MOCK_REQUESTS")\n'
                '      if [ "$MOCK_SCENARIO" = certificate ]; then\n'
                '        echo "000 60 172.20.0.2 41111 10.0.1.254 18080"; exit 60\n'
                '      elif [ "$MOCK_SCENARIO" = first ] || { [ "$MOCK_SCENARIO" = second ] && [ "$count" -eq 2 ]; }; then\n'
                '        echo "500 0 172.20.0.2 41111 10.0.1.254 18080"\n'
                '      else echo "204 0 172.20.0.2 41111 10.0.1.254 18080"; fi;;\n'
                "    *\" nc -u \"*) python3 -c 'import struct,sys; query=sys.stdin.buffer.read(); sys.stdout.buffer.write(query[:2]+struct.pack(\"!5H\",0x8183,1,0,0,0)+query[12:])';;\n"
                '  esac;;\n'
                'esac\n'
            )
            for name in ("hostname", "sleep", "docker"):
                (folder / name).chmod(0o755)
            output = folder / "ground-truth.jsonl"
            env = dict(os.environ, PATH=directory + ":" + os.environ["PATH"],
                       MOCK_CALLS=str(calls), MOCK_REQUESTS=str(requests), MOCK_SCENARIO=scenario)
            result = subprocess.run(["bash", str(RUNNER_PATH), "--run", str(output)],
                                    env=env, capture_output=True, text=True, timeout=30)
            records = [json.loads(line) for line in output.read_text().splitlines()]
            return result, records, calls.read_text().splitlines()

    def test_stops_after_first_unexpected_http_status(self):
        result, records, calls_made = self.run_failure_scenario("first")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["type"], "TLS")
        self.assertIn("500", records[0]["actual"])
        requests = [line for line in calls_made if "https://eta-sink.test:18080" in line]
        self.assertEqual(len(requests), 1, calls_made)
        self.assertFalse(any(" nc -u " in " " + line + " " for line in calls_made), calls_made)

    def test_stops_after_second_tls_request_fails(self):
        result, records, calls_made = self.run_failure_scenario("second")
        self.assertNotEqual(result.returncode, 0)
        requests = [line for line in calls_made if "https://eta-sink.test:18080" in line]
        self.assertEqual(len(requests), 2, calls_made)
        self.assertEqual(len(records), 2)
        self.assertIn("204", records[0]["actual"])
        self.assertIn("500", records[1]["actual"])
        self.assertFalse(any(" nc -u " in " " + line + " " for line in calls_made), calls_made)

    def test_stops_after_certificate_error(self):
        result, records, calls_made = self.run_failure_scenario("certificate")
        self.assertNotEqual(result.returncode, 0)
        requests = [line for line in calls_made if "https://eta-sink.test:18080" in line]
        self.assertEqual(len(requests), 1, calls_made)
        self.assertEqual(len(records), 1)
        self.assertIn("exit=60", records[0]["actual"])
        self.assertFalse(any(" nc -u " in " " + line + " " for line in calls_made), calls_made)

    def test_stops_after_first_wrong_dns_response(self):
        result, records, calls_made = self.run_failure_scenario("dns")
        self.assertNotEqual(result.returncode, 0)
        requests = [line for line in calls_made if "https://eta-sink.test:18080" in line]
        dns_queries = [line for line in calls_made if " nc -u " in " " + line + " "]
        self.assertEqual(len(requests), 10, calls_made)
        self.assertEqual(len(dns_queries), 1, calls_made)
        self.assertEqual(len(records), 11)
        self.assertEqual(records[-1]["type"], "DNS")
        self.assertEqual(records[-1]["expected"], "NOERROR")
        self.assertEqual(records[-1]["actual"], "NXDOMAIN")


if __name__ == "__main__":
    unittest.main()