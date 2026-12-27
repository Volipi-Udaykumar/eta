import http.client
import importlib.util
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
SPEC = importlib.util.spec_from_file_location("pair_tls_endpoint", ROOT / "scripts/pair_tls_endpoint.py")
if SPEC is None or SPEC.loader is None:
    raise ImportError("unable to load pair TLS endpoint")
endpoint = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(endpoint)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux TCP_MAXSEG behavior")
class PairEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.pki = Path(cls.temp.name) / "pki"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/create_live_tls_pki.py"),
             "--server-ip", "127.0.0.1", "--output", str(cls.pki)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cls.pki / "server.crt", cls.pki / "server.key")
        cls.server = endpoint.TLSServer(("127.0.0.1", 0), context, "127.0.0.1")
        cls.forward = endpoint.Forwarder(("127.0.0.1", 0), "127.0.0.1", cls.server.server_address)
        cls.threads = [
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
            for server in (cls.server, cls.forward)
        ]
        for thread in cls.threads:
            thread.start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.server, cls.forward):
            server.shutdown()
            server.server_close()
        for thread in cls.threads:
            thread.join(timeout=3)
        cls.temp.cleanup()

    def request(self, method, path, size, payload=b"", version=ssl.TLSVersion.TLSv1_3, length=None):
        context = ssl.create_default_context(cafile=str(self.pki / "lab-ca.crt"))
        context.minimum_version = context.maximum_version = version
        with socket.create_connection(self.forward.server_address, timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="eta-sink.test") as tls:
                body_length = len(payload) if length is None else length
                headers = (
                    f"{method} {path} HTTP/1.1\r\nHost: eta-sink.test\r\n"
                    f"X-ETA-Response-Size: {size}\r\nContent-Length: {body_length}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                tls.sendall(headers + payload)
                response = http.client.HTTPResponse(tls)
                response.begin()
                return response.status, response.read(), tls.version()

    def test_six_response_sizes_and_verified_tls_versions(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for size in (200, 1000, 1200, 1300, 1400, 3000):
                with self.subTest(version=version, size=size):
                    status, body, negotiated = self.request("GET", "/", size, version=version)
                    self.assertEqual((status, len(body)), (200, size))
                    self.assertEqual(negotiated, "TLSv1.2" if version == ssl.TLSVersion.TLSv1_2 else "TLSv1.3")

    def test_upload_limit(self):
        status, body, _ = self.request("POST", "/upload", 200, b"x" * endpoint.MAX_BODY)
        self.assertEqual((status, len(body)), (200, 200))
        status, _, _ = self.request("POST", "/upload", 200, length=endpoint.MAX_BODY + 1)
        self.assertEqual(status, 413)

    def test_forwarder_rejects_other_sources(self):
        self.assertFalse(self.forward.verify_request(None, ("127.0.0.2", 1234)))

    def test_listeners_use_requested_mss(self):
        for server in (self.server, self.forward):
            self.assertEqual(server.socket.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG), 1200)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux packet types")
    def test_endpoint_counter_counts_each_direction_once(self):
        observer = endpoint.EndpointObserver("172.20.0.2", "172.20.0.1", "10.0.1.254", 18101)

        def packet(source, destination, source_port, destination_port, payload):
            ip = bytearray(20)
            ip[0] = 0x45
            ip[2:4] = struct.pack("!H", 40 + payload)
            ip[9] = socket.IPPROTO_TCP
            ip[12:16] = socket.inet_aton(source)
            ip[16:20] = socket.inet_aton(destination)
            tcp = bytearray(20)
            tcp[:4] = struct.pack("!HH", source_port, destination_port)
            tcp[12] = 0x50
            return bytes(12) + b"\x08\x00" + ip + tcp + bytes(payload)

        request = packet("172.20.0.2", "10.0.1.254", 40000, 18101, 10)
        reply = packet("10.0.1.254", "172.20.0.2", 18101, 40000, 20)
        observer.record(request, endpoint.PACKET_OUTGOING)
        observer.record(request, endpoint.PACKET_HOST)
        observer.record(reply, endpoint.PACKET_HOST)
        observer.record(reply, endpoint.PACKET_OUTGOING)
        flow = observer.flows[("client", 40000)]
        self.assertEqual((flow["sent_l2"], flow["received_l2"]), (64, 74))
        self.assertEqual((flow["sent_packets"], flow["received_packets"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
