#!/usr/bin/env python3
"""Bounded TLS-only HTTP GET sink for an explicitly approved isolated lab."""
from __future__ import annotations

import argparse
import ipaddress
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, handler, context, allowed_client, max_requests):
        self.context = context
        self.allowed_client = ipaddress.ip_address(allowed_client)
        self.max_requests = max_requests
        self.requests = 0
        self.lock = threading.Lock()
        super().__init__(address, handler)
        self.timeout = 1
        self.socket = context.wrap_socket(self.socket, server_side=True)

    def verify_request(self, request, client_address):
        try:
            accepted = ipaddress.ip_address(client_address[0]) == self.allowed_client
        except ValueError:
            accepted = False
        print(f"TLS peer {'allowed' if accepted else 'rejected'} src={client_address[0]}:{client_address[1]}",
              flush=True)
        return accepted

    def count_request(self):
        with self.lock:
            if self.requests >= self.max_requests:
                return False
            self.requests += 1
            return True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if not isinstance(self.server, Server):
            self.send_error(500)
            return
        if self.path != "/" or not self.server.count_request():
            self.send_error(404)
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()
        cipher = self.connection.cipher() if hasattr(self.connection, "cipher") else None
        tls_version = self.connection.version() if hasattr(self.connection, "version") else None
        print(f"TLS GET 204 src={self.client_address[0]}:{self.client_address[1]} "
              f"version={tls_version} cipher={cipher[0] if cipher else 'unknown'}", flush=True)
        if self.server.requests >= self.server.max_requests:
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    def do_POST(self):
        self.send_error(405)

    def log_message(self, format, *args):
        # Do not log request payload or headers.
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="approved server container address")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--client", required=True, help="only allowed client container address")
    parser.add_argument("--cert", required=True, help="owner-issued server certificate PEM")
    parser.add_argument("--key", required=True, help="matching private key PEM")
    parser.add_argument("--max-requests", type=int, default=100, choices=range(1, 2001))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be 1..65535")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server = Server((str(ipaddress.ip_address(args.bind)), args.port), Handler, context,
                    args.client, args.max_requests)
    print("TLS-only GET sink listening; no payload endpoint; UTC startup follows", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
