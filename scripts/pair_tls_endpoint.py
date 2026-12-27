#!/usr/bin/env python3
"""TLS sink and byte-preserving forwarder for the isolated container lab."""
from __future__ import annotations

import argparse
import ctypes
import datetime
import ipaddress
import json
import os
import select
import signal
import socket
import socketserver
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MAX_BODY = 5 * 1024 * 1024
PACKET_HOST = 0
PACKET_OUTGOING = 4


def event(kind: str, **fields: object) -> None:
    print(json.dumps({"time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      "event": kind, **fields}, sort_keys=True), flush=True)


def parent_death_guard(expected_parent: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG) failed")
    if os.getppid() != expected_parent:
        raise RuntimeError("supervisor exited before child startup")


def set_maxseg(listener: socket.socket) -> None:
    listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1200)


class EndpointObserver:
    def __init__(self, local: str, gateway: str, remote: str, forward_port: int) -> None:
        self.local = local
        self.gateway = gateway
        self.remote = remote
        self.forward_port = forward_port
        self.flows: dict[tuple[str, int], dict[str, int]] = {}

    def record(self, frame: bytes, packet_type: int) -> None:
        if packet_type not in (PACKET_HOST, PACKET_OUTGOING) or len(frame) < 54:
            return
        offset = 14
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype in (0x8100, 0x88A8) and len(frame) >= 18:
            ethertype = struct.unpack("!H", frame[16:18])[0]
            offset = 18
        if ethertype != 0x0800 or len(frame) < offset + 40:
            return
        ip = frame[offset:]
        header_len = (ip[0] & 15) * 4
        if ip[0] >> 4 != 4 or ip[9] != socket.IPPROTO_TCP or len(ip) < header_len + 20:
            return
        if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:
            return
        source, destination = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        source_port, destination_port = struct.unpack("!HH", ip[header_len:header_len + 4])
        outbound = packet_type == PACKET_OUTGOING
        if (outbound and source == self.local and destination == self.remote
                and destination_port == self.forward_port):
            key = ("client", source_port)
        elif (not outbound and destination == self.local and source == self.remote
              and source_port == self.forward_port):
            key = ("client", destination_port)
        elif (not outbound and destination == self.local and source == self.gateway
              and destination_port == 18080):
            key = ("server", source_port)
        elif (outbound and source == self.local and destination == self.gateway
              and source_port == 18080):
            key = ("server", destination_port)
        else:
            return
        ip_length = struct.unpack("!H", ip[2:4])[0]
        if ip_length < header_len + 20 or len(ip) < ip_length:
            return
        counts = self.flows.setdefault(key, {"sent_l2": 0, "received_l2": 0,
                                             "sent_ip": 0, "received_ip": 0,
                                             "sent_packets": 0, "received_packets": 0})
        direction = "sent" if outbound else "received"
        counts[f"{direction}_l2"] += len(frame)
        counts[f"{direction}_ip"] += ip_length
        counts[f"{direction}_packets"] += 1

    def capture(self, capture: socket.socket, stop: threading.Event) -> None:
        capture.settimeout(0.25)
        try:
            while not stop.is_set():
                try:
                    frame, address = capture.recvfrom(65535)
                except socket.timeout:
                    continue
                self.record(frame, address[2])
        except OSError as exc:
            event("capture_error", error=str(exc))
            stop.set()

    def report(self) -> None:
        for (role, peer_port), counts in self.flows.items():
            event("endpoint_flow", role=role, container_ip=self.local, peer_port=peer_port, **counts)


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address: tuple[str, int], context: ssl.SSLContext,
                 allowed_client: str) -> None:
        self.context = context
        self.allowed_client = str(ipaddress.IPv4Address(allowed_client))
        self.bind_ip = address[0]
        super().__init__(address, TLSHandler)

    def server_bind(self) -> None:
        set_maxseg(self.socket)
        super().server_bind()

    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(10)
        if address[0] != self.allowed_client:
            connection.close()
            raise OSError("unapproved TLS peer")
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except (ssl.SSLError, OSError):
            connection.close()
            raise


class TLSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, uploaded: int) -> None:
        try:
            size = int(self.headers.get("X-ETA-Response-Size", "200"))
        except ValueError:
            self.send_error(400)
            return
        if not 0 <= size <= MAX_BODY:
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.send_header("Connection", "close")
        self.end_headers()
        remaining = size
        random_response = self.headers.get("X-ETA-Random-Response") == "1"
        chunk = b"x" * 65536
        while remaining:
            length = min(remaining, len(chunk))
            part = os.urandom(length) if random_response else chunk[:length]
            self.wfile.write(part)
            remaining -= len(part)
        self.close_connection = True
        if not isinstance(self.server, TLSServer):
            raise TypeError("unexpected TLS server")
        event("server_request", source=self.client_address[0], source_port=self.client_address[1],
              server=self.server.bind_ip, method=self.command, uploaded=uploaded,
              response=size, tls=self.connection.version())

    def do_GET(self) -> None:
        if self.path != "/":
            self.send_error(404)
            return
        self._respond(0)

    def do_POST(self) -> None:
        if self.path != "/upload":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_error(411)
            return
        if not 0 <= length <= MAX_BODY:
            self.send_error(413)
            return
        remaining = length
        while remaining:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                self.close_connection = True
                event("server_incomplete_upload", expected=length, received=length - remaining)
                return
            remaining -= len(chunk)
        self._respond(length)

    def log_message(self, format: str, *args: object) -> None:
        return


class Forwarder(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address: tuple[str, int], client: str, target: tuple[str, int]) -> None:
        self.client = str(ipaddress.IPv4Address(client))
        self.target = target
        super().__init__(address, ForwardHandler)

    def server_bind(self) -> None:
        set_maxseg(self.socket)
        super().server_bind()

    def verify_request(self, request, client_address) -> bool:
        allowed = client_address[0] == self.client
        if not allowed:
            event("forward_rejected", source=client_address[0])
        return allowed


class ForwardHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        if not isinstance(server, Forwarder):
            raise TypeError("unexpected forwarder")
        counts = {"client_to_server": 0, "server_to_client": 0}
        upstream_address = None
        try:
            self.request.settimeout(15)
            with socket.create_connection(server.target, timeout=5) as upstream:
                upstream.settimeout(15)
                upstream_address = upstream.getsockname()
                peers = {self.request: upstream, upstream: self.request}
                while peers:
                    readable, _, exceptional = select.select(list(peers), [], list(peers), 15)
                    if exceptional:
                        raise OSError("forward socket exception")
                    if not readable:
                        raise TimeoutError("forward connection idle")
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            peers.pop(source).shutdown(socket.SHUT_WR)
                            continue
                        peers[source].sendall(data)
                        direction = "client_to_server" if source is self.request else "server_to_client"
                        counts[direction] += len(data)
        except OSError as exc:
            event("forward_error", error=type(exc).__name__)
        finally:
            event("forward_connection", source=self.client_address, listener=server.server_address,
                  target=server.target, upstream=upstream_address, **counts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("server", "forward"))
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--client", required=True)
    parser.add_argument("--parent", required=True, type=int)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--target")
    parser.add_argument("--observe-host")
    parser.add_argument("--observe-port", type=int)
    args = parser.parse_args()
    parent_death_guard(args.parent)
    address = (str(ipaddress.IPv4Address(args.bind)), args.port)
    if args.mode == "server":
        if not args.cert or not args.key or not args.observe_host or not args.observe_port:
            parser.error("server requires TLS files and client observation address")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.cert, args.key)
        server = TLSServer(address, context, args.client)
    else:
        if not args.target:
            parser.error("forward requires --target")
        server = Forwarder(address, args.client, (str(ipaddress.IPv4Address(args.target)), 18080))
    with server:
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        observer = None
        capture = None
        capture_thread = None
        if args.mode == "server":
            observer = EndpointObserver(address[0], args.client,
                                        str(ipaddress.IPv4Address(args.observe_host)), args.observe_port)
            capture = socket.socket(getattr(socket, "AF_PACKET"), socket.SOCK_RAW, socket.htons(3))
            capture.bind(("eth0", 0))
            capture_thread = threading.Thread(target=observer.capture, args=(capture, stop))
            capture_thread.start()
        server.timeout = 0.25
        event("listening", mode=args.mode, address=address,
              tcp_maxseg=server.socket.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))
        try:
            while not stop.is_set():
                server.handle_request()
        finally:
            stop.set()
            if capture_thread is not None and capture is not None and observer is not None:
                capture_thread.join(timeout=3)
                capture.close()
                if capture_thread.is_alive():
                    raise RuntimeError("endpoint capture did not stop")
                observer.report()


if __name__ == "__main__":
    main()
