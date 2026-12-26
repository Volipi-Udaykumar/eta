import ast
import importlib.util
import socket
import socketserver
import unittest
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class LiveTlsScriptSafetyTests(unittest.TestCase):
    def test_client_scripts_use_verified_bounded_http_gets(self):
        common = (ROOT / "scripts/live_tls_probe_lib.sh").read_text(encoding="utf-8")
        for required in ("curl -q", "--http1.1", "--proto '=https'", "--noproxy '*'",
                         "--max-redirs 0", "--cacert", "--connect-timeout 5", "--max-time 15",
                         "date -u", "https://$host:$port$path"):
            with self.subTest(required=required):
                self.assertIn(required, common)
        self.assertNotIn("-k", common)
        self.assertNotIn("--insecure", common)
        self.assertNotIn("--location", common)
        self.assertNotIn("--data", common)

    def test_profiles_are_bounded_and_anomaly_only_is_safe_get_cadence(self):
        normal = (ROOT / "scripts/live_tls_normal.sh").read_text(encoding="utf-8")
        anomaly = (ROOT / "scripts/live_tls_malicious.sh").read_text(encoding="utf-8")
        self.assertIn('"$ca" 5 30', normal)
        self.assertIn('"$ca" 21 3', anomaly)
        self.assertIn("harmless anomalous cadence", anomaly.lower())
        self.assertNotIn("POST", anomaly)
        self.assertNotIn("--data", anomaly)

    def test_server_is_a_bounded_tls_get_sink(self):
        server = (ROOT / "scripts/live_tls_server.py").read_text(encoding="utf-8")
        ast.parse(server)
        for required in ("TLSv1_2", "load_cert_chain", "allowed_client", "max_requests",
                         'def do_GET(self):', 'def do_POST(self):', 'self.send_error(405)',
                         'TLS peer', 'TLS GET 204', 'range(1, 2001)'):
            with self.subTest(required=required):
                self.assertIn(required, server)
        self.assertNotIn("generate_certificate", server)
        self.assertNotIn("subprocess", server)

    def test_copy_helper_never_creates_or_starts_containers(self):
        helper = (ROOT / "scripts/copy_live_tls_tools.sh").read_text(encoding="utf-8")
        self.assertIn("docker cp", helper)
        self.assertNotIn("docker run", helper)
        self.assertNotIn("docker start", helper)
        self.assertIn("--approve-copy", helper)
        self.assertIn("unix:///var/run/docker.sock", helper)
        self.assertIn("BEGIN CERTIFICATE", helper)
        self.assertIn("PRIVATE KEY", helper)
        self.assertIn("for tool in live_tls_probe_lib.sh live_tls_normal.sh live_tls_malicious.sh; do", helper)

    def test_50_client_runner_is_explicit_bounded_and_preflights_all_tls(self):
        runner = (ROOT / "scripts/run_live_tls_traffic_pool.sh").read_text(encoding="utf-8")
        for required in ("--approve-traffic", "clients <= 50", "parallel <= 10",
                         "TLS preflight failed", "HTTP 204, verify=0", "traffic_gen_$n",
                         "wait \"${pids[i]}\"", "live_tls_normal.sh", "live_tls_malicious.sh"):
            with self.subTest(required=required):
                self.assertIn(required, runner)
        self.assertNotIn("docker run", runner)
        self.assertNotIn("docker start", runner)

    def test_scoped_forwarder_passes_bytes_and_filters_sources(self):
        path = ROOT / "scripts/live_tls_tcp_forwarder.py"
        spec = importlib.util.spec_from_file_location("eta_test_forwarder", path)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(self.request.recv(128))

        with socketserver.TCPServer(("127.0.0.1", 0), Echo) as target:
            target_thread = threading.Thread(target=target.serve_forever, daemon=True)
            target_thread.start()
            with module.Forwarder(("127.0.0.1", 0), "127.0.0.1", target.server_address, 1) as forwarder:
                self.assertFalse(forwarder.verify_request(None, ("127.0.0.2", 1000)))
                worker = threading.Thread(target=forwarder.serve_forever, daemon=True)
                worker.start()
                with socket.create_connection(forwarder.server_address, timeout=5) as client:
                    client.sendall(b"opaque bytes")
                    self.assertEqual(client.recv(128), b"opaque bytes")
                forwarder.shutdown()
                worker.join(timeout=5)
                self.assertEqual(forwarder.connections, 1)
            target.shutdown()
            target_thread.join(timeout=5)

    def test_lab_pki_is_private_and_matches_dns_and_ip(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "pki"
            subprocess.run(
                [sys.executable, str(ROOT / "scripts/create_live_tls_pki.py"),
                 "--server-ip", "10.0.1.254", "--hostname", "eta-sink.test",
                 "--output", str(output)],
                check=True, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual((output / "lab-ca.key").stat().st_mode & 0o777, 0o600)
            self.assertEqual((output / "server.key").stat().st_mode & 0o777, 0o600)
            for args in (("-verify_hostname", "eta-sink.test"),
                         ("-verify_ip", "10.0.1.254")):
                subprocess.run(
                    ["openssl", "verify", "-CAfile", str(output / "lab-ca.crt"),
                     *args, str(output / "server.crt")],
                    check=True, capture_output=True, text=True, timeout=10,
                )
            self.assertFalse((output / "server.csr").exists())

    def test_copy_helper_accepts_only_explicit_public_ca_option(self):
        helper = (ROOT / "scripts/copy_live_tls_tools.sh").read_text(encoding="utf-8")
        self.assertIn("--ca-file PUBLIC_CA_CERT", helper)
        self.assertIn("lab-ca.crt", helper)
        self.assertNotIn("lab-ca.key", helper)


if __name__ == "__main__":
    unittest.main()
