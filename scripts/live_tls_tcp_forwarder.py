#!/usr/bin/env python3
"""Bounded, source-filtered TCP forwarding for an approved isolated TLS sink.

This forwards TLS bytes without decrypting them or modifying firewall rules.
"""
from __future__ import annotations

import argparse
import ipaddress
import select
import socket
import socketserver
import threading


class Forwarder(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, allowed_client, destination, max_connections):
        self.allowed_client = ipaddress.IPv4Address(allowed_client)
        self.destination = destination
        self.max_connections = max_connections
        self.connections = 0
        self.lock = threading.Lock()
        super().__init__(address, Handler)

    def verify_request(self, request, client_address):
        if ipaddress.IPv4Address(client_address[0]) != self.allowed_client:
            print(f"Rejected TCP source {client_address[0]}", flush=True)
            return False
        with self.lock:
            if self.connections >= self.max_connections:
                return False
            self.connections += 1
        return True


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        if not isinstance(server, Forwarder):
            return
        self.request.settimeout(15)
        try:
            with socket.create_connection(server.destination, timeout=5) as upstream:
                upstream.settimeout(15)
                peers = {self.request: upstream, upstream: self.request}
                while True:
                    readable, _, exceptional = select.select(list(peers), [], list(peers), 15)
                    if exceptional or not readable:
                        break
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        peers[source].sendall(data)
        except (OSError, ValueError) as exc:
            print(f"TCP forward failed: {type(exc).__name__}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--client", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--target-port", required=True, type=int)
    parser.add_argument("--max-connections", type=int, default=100, choices=range(1, 2001))
    args = parser.parse_args()
    if not (1 <= args.port <= 65535 and 1 <= args.target_port <= 65535):
        parser.error("ports must be 1..65535")
    bind = str(ipaddress.IPv4Address(args.bind))
    target = str(ipaddress.IPv4Address(args.target))
    with Forwarder((bind, args.port), args.client, (target, args.target_port), args.max_connections) as server:
        print(f"TCP forwarding {bind}:{args.port} to {target}:{args.target_port}; "
              f"allowed source {args.client}; max connections {args.max_connections}", flush=True)
        server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
