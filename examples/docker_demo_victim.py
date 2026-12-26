"""Short-lived HTTP/HTTPS endpoint for the Docker traffic demo."""

import argparse
import os
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn


ALLOWED_SOURCE = "10.0.1.87"
MAX_UPLOAD_BYTES = 1024 * 1024


class DemoServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address, handler, context=None, max_upload_bytes=MAX_UPLOAD_BYTES,
                 allowed_source=None):
        if max_upload_bytes not in (MAX_UPLOAD_BYTES, 10 * MAX_UPLOAD_BYTES):
            raise ValueError("Upload limit must be 1 MiB or 10 MiB.")
        self.context = context
        self.max_upload_bytes = max_upload_bytes
        self.allowed_source = ALLOWED_SOURCE if allowed_source is None else allowed_source
        super().__init__(address, handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        if self.context is not None:
            # Perform TLS handshakes in request threads rather than blocking new connections.
            connection = self.context.wrap_socket(
                connection, server_side=True, do_handshake_on_connect=False,
            )
        return connection, address

    def verify_request(self, request, client_address):
        return client_address[0] == self.allowed_source


class DemoHandler(BaseHTTPRequestHandler):
    @property
    def allowed_source(self) -> str:
        if not isinstance(self.server, DemoServer):
            raise TypeError("DemoHandler requires DemoServer")
        return self.server.allowed_source

    @property
    def max_upload_bytes(self) -> int:
        if not isinstance(self.server, DemoServer):
            raise TypeError("DemoHandler requires DemoServer")
        return self.server.max_upload_bytes

    def do_GET(self):
        if self.client_address[0] != self.allowed_source:
            self.send_error(403)
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("X-ETA-Max-Upload-Bytes", str(self.max_upload_bytes))
        self.end_headers()

    def do_POST(self):
        if self.client_address[0] != self.allowed_source:
            self.send_error(403)
            return
        if self.path != "/upload":
            self.send_error(404)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1 or not lengths[0].isdigit():
            self.send_error(400, "A single Content-Length is required")
            return
        length = int(lengths[0])
        if not 0 < length <= self.max_upload_bytes:
            self.send_error(413, f"Upload must be between 1 byte and {self.max_upload_bytes} bytes")
            return
        remaining = length
        try:
            while remaining:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    self.send_error(400, "Incomplete upload")
                    return
                remaining -= len(chunk)
        except TimeoutError:
            self.send_error(408, "Upload timed out")
            return
        print(f"Demo upload: received and discarded {length} test bytes via "
              f"{'HTTPS' if isinstance(self.connection, ssl.SSLSocket) else 'HTTP'}.", flush=True)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


class SinkHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.client_address[0] != ALLOWED_SOURCE:
            return
        self.request.settimeout(3)
        total = 0
        try:
            while total < 65536:
                chunk = self.request.recv(min(8192, 65536 - total))
                if not chunk:
                    break
                total += len(chunk)
        except TimeoutError:
            print("TCP demo sink: client timed out.", flush=True)
            return
        print(f"TCP demo sink: received {total} test bytes from {self.client_address[0]}.", flush=True)


class DemoDNSServer(socketserver.UDPServer):
    max_packet_size = 512

    def __init__(self, address, handler):
        self.rate_window = None
        self.reply_count = 0
        super().__init__(address, handler)

    def allow_reply(self):
        window = int(time.monotonic())
        if window != self.rate_window:
            self.rate_window, self.reply_count = window, 0
        self.reply_count += 1
        if self.reply_count == 61:
            print("Demo DNS: rate cap reached; dropping further queries this second.", flush=True)
        return self.reply_count <= 60


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.client_address[0] != ALLOWED_SOURCE:
            return
        data, connection = self.request
        if len(data) < 17:
            print("Demo DNS: rejected short query.", flush=True)
            return
        identifier, flags, questions, _, _, _ = struct.unpack("!6H", data[:12])
        if flags & 0xF800 or questions != 1:
            print("Demo DNS: rejected nonstandard query.", flush=True)
            return
        offset, labels = 12, []
        while offset < len(data) and data[offset]:
            length = data[offset]
            offset += 1
            if length > 63 or offset + length >= len(data):
                print("Demo DNS: rejected invalid query name.", flush=True)
                return
            labels.append(data[offset:offset + length].lower())
            offset += length
        if offset + 5 > len(data):
            print("Demo DNS: rejected incomplete question.", flush=True)
            return
        end = offset + 5
        rcode = 3 if labels[-2:] == [b"demo", b"invalid"] else 5
        if not self.server.allow_reply():
            return
        # Return NXDOMAIN for the test zone, REFUSED otherwise; never recurse or amplify.
        response = struct.pack("!6H", identifier, 0x8000 | (flags & 0x0100) | rcode, 1, 0, 0, 0)
        connection.sendto(response + data[12:end], self.client_address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, choices=(80, 443, 18080), default=18080)
    parser.add_argument("--sink-port", type=int, choices=(4444, 6881))
    parser.add_argument("--dns-port", type=int, choices=(53,), help="Non-recursive demo.invalid test responder")
    parser.add_argument("--minutes", type=int, choices=range(1, 41), default=10)
    parser.add_argument("--max-upload-mib", type=int, choices=(1, 10), default=1,
                        help="Explicit per-request upload cap; default remains 1 MiB")
    parser.add_argument("--bind-ip", choices=("10.0.1.254", "10.0.1.142", "10.0.1.87"), default="10.0.1.254")
    parser.add_argument("--allow-source", choices=("10.0.1.87", "10.0.1.142", "10.0.1.254"),
                        default="10.0.1.87", help="Only the opposite VM's NAT source may connect")
    parser.add_argument("--cert", help="PEM server certificate for HTTPS")
    parser.add_argument("--key", help="PEM private key for HTTPS")
    parser.add_argument("--self-signed", action="store_true",
                        help="Generate an ephemeral lab-only TLS certificate using openssl")
    args = parser.parse_args()
    if (args.bind_ip, args.allow_source) not in {
        ("10.0.1.254", "10.0.1.87"), ("10.0.1.254", "10.0.1.142"),
        ("10.0.1.142", "10.0.1.254"), ("10.0.1.87", "10.0.1.254"),
    }:
        parser.error("Use opposite lab VM addresses: .18 allows .109/.142; .109/.142 allow .18")
    if (args.bind_ip, args.allow_source) != ("10.0.1.254", "10.0.1.87") and (
        args.sink_port or args.dns_port
    ):
        parser.error("Bidirectional bindings support HTTP/HTTPS only, not the legacy TCP/DNS sinks")
    if args.self_signed and (args.cert or args.key):
        parser.error("--self-signed cannot be combined with --cert/--key")
    if bool(args.cert) != bool(args.key) or (args.port == 443 and not (args.cert or args.self_signed)):
        parser.error("Provide both --cert and --key or --self-signed; port 443 requires HTTPS")
    with ExitStack() as stack:
        if args.self_signed:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="eta-demo-tls-"))
            args.cert, args.key = f"{directory}/cert.pem", f"{directory}/key.pem"
            generate_certificate(args.cert, args.key, args.bind_ip)
        run_servers(args)


def generate_certificate(cert: str, key: str, bind_ip: str) -> None:
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=ETA demo listener", "-addext", f"subjectAltName=IP:{bind_ip}",
         "-keyout", key, "-out", cert],
        check=True, stdout=subprocess.DEVNULL, timeout=30,
    )
    os.chmod(key, 0o600)


def run_servers(args):
    context = None
    if args.cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if hasattr(ssl, "TLSVersion"):
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        else:
            # The replacement Ubuntu 18.04 lab images ship Python 3.6.
            context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
        context.load_cert_chain(args.cert, args.key)
    sink = None
    worker = None
    dns = None
    dns_worker = None
    if args.sink_port:
        sink = socketserver.TCPServer(("10.0.1.254", args.sink_port), SinkHandler)
        worker = threading.Thread(target=sink.serve_forever)
        worker.start()
        print(f"Demo byte sink ready on 10.0.1.254:{args.sink_port}.", flush=True)
    try:
        if args.dns_port:
            dns = DemoDNSServer(("10.0.1.254", args.dns_port), DNSHandler)
            dns_worker = threading.Thread(target=dns.serve_forever)
            dns_worker.start()
            print("Demo DNS ready on 10.0.1.254:53; demo.invalid only, no recursion.", flush=True)
        serve_http(args, context)
    finally:
        if dns is not None:
            dns.shutdown()
            dns_worker.join()
            dns.server_close()
        if sink is not None:
            sink.shutdown()
            worker.join()
            sink.server_close()


def serve_http(args, context=None):
    with DemoServer((args.bind_ip, args.port), DemoHandler, context,
                    max_upload_bytes=args.max_upload_mib * MAX_UPLOAD_BYTES,
                    allowed_source=args.allow_source) as server:
        server.timeout = 1
        deadline = time.monotonic() + args.minutes * 60
        scheme = "https" if context else "http"
        print(f"Demo endpoint ready on {scheme}://{args.bind_ip}:{args.port}; "
              f"allowed source {args.allow_source} "
              f"(PID {os.getpid()}); stops in {args.minutes} minutes.",
              flush=True)
        try:
            while time.monotonic() < deadline:
                server.handle_request()
        except KeyboardInterrupt:
            print("\nVictim demo endpoint stopped.", flush=True)


if __name__ == "__main__":
    main()
