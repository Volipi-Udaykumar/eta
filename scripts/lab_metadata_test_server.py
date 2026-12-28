#!/usr/bin/env python3
"""Bounded TLS and non-recursive DNS responder for the approved lab."""

import argparse
import datetime
import ipaddress
import json
import signal
import socket
import socketserver
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


ZONE = "eta-sink.test"
ANSWER = "10.0.1.254"


def log_event(client, kind, result, name=None):
    print(json.dumps({"utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      "src_ip": client[0], "src_port": client[1], "type": kind,
                      "name": name, "result": result}, sort_keys=True), flush=True)


def dns_response(packet, extra_zone=None, answer_address=ANSWER):
    if len(packet) < 12:
        raise ValueError("short DNS header")
    ident, flags, questions, answers, authority, additional = struct.unpack("!6H", packet[:12])
    if flags & 0xF800 or questions != 1 or answers or authority:
        raise ValueError("unsupported DNS request")
    offset = 12
    labels = []
    while True:
        if offset >= len(packet):
            raise ValueError("truncated DNS name")
        size = packet[offset]
        offset += 1
        if not size:
            break
        if size > 63 or offset + size > len(packet):
            raise ValueError("invalid DNS label")
        labels.append(packet[offset:offset + size].decode("ascii").lower())
        offset += size
        if offset > 267:
            raise ValueError("DNS name too long")
    if offset + 4 > len(packet):
        raise ValueError("truncated DNS question")
    query_type, query_class = struct.unpack("!HH", packet[offset:offset + 4])
    question = packet[12:offset + 4]
    name = ".".join(labels)
    valid = name in {"ok{}.{}".format(number, ZONE) for number in range(1, 9)}
    extra_valid = extra_zone is not None and (name == extra_zone or name.endswith("." + extra_zone))
    if extra_valid:
        valid = True
        code = 0
    elif name == ZONE or name.endswith("." + ZONE):
        code = 0 if valid else 3
    else:
        code = 5
    has_answer = valid and query_type == 1 and query_class == 1
    response_flags = 0x8000 | (flags & 0x0100) | code
    header = struct.pack("!6H", ident, response_flags, 1, int(has_answer), 0, 0)
    answer = (struct.pack("!HHHIH4s", 0xC00C, 1, 1, 60, 4,
                          socket.inet_aton(answer_address)) if has_answer else b"")
    result = {0: "NOERROR", 3: "NXDOMAIN", 5: "REFUSED"}[code]
    return header + question + answer, name, query_type, result


class Limits:
    def __init__(self, client, maximum, per_second, peer_subnet=None):
        self.client = str(ipaddress.ip_address(client))
        self.peer_subnet = ipaddress.ip_network(peer_subnet) if peer_subnet else None
        self.maximum = maximum
        self.per_second = per_second
        self.count = 0
        self.completed = 0
        self.window = 0
        self.window_count = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()

    def accept(self, client, kind):
        if client[0] != self.client and (
                self.peer_subnet is None or ipaddress.ip_address(client[0]) not in self.peer_subnet):
            log_event(client, kind, "REJECTED_CLIENT")
            return False
        with self.lock:
            current = int(time.monotonic())
            if current != self.window:
                self.window = current
                self.window_count = 0
            if self.count >= self.maximum or self.window_count >= self.per_second:
                log_event(client, kind, "LIMITED")
                return False
            self.count += 1
            self.window_count += 1
            return True

    def complete(self):
        with self.lock:
            self.completed += 1
            if self.completed >= self.maximum:
                self.stop.set()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, context, limits):
        self.context = context
        self.limits = limits
        HTTPServer.__init__(self, address, TLSHandler)

    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(5)
        if address[0] != self.limits.client:
            log_event(address, "TLS", "REJECTED_CLIENT")
            connection.close()
            raise OSError("client not allowed")
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except (ssl.SSLError, OSError):
            connection.close()
            raise


class TLSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        if not self.server.limits.accept(self.client_address, "TLS"):
            self.close_connection = True
            return
        try:
            BaseHTTPRequestHandler.handle_one_request(self)
        finally:
            self.server.limits.complete()

    def do_GET(self):
        result = 204 if self.path == "/" else 404
        self.send_response(result)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        log_event(self.client_address, "TLS", str(result), self.path if self.path == "/" else "rejected")

    def log_message(self, format_string, *args):
        return

    def send_error(self, code, message=None, explain=None):
        log_event(self.client_address, "TLS", str(code), "rejected")
        BaseHTTPRequestHandler.send_error(self, code, message, explain)


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, limits):
        self.limits = limits
        self.extra_zone = ""
        self.answer_address = ANSWER
        self.probe_token = b""
        socketserver.UDPServer.__init__(self, address, DNSHandler)


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if not self.server.limits.accept(self.client_address, "DNS"):
            return
        try:
            packet, sock = self.request
            token = getattr(self.server, "probe_token", None)
            if token and packet == token:
                sock.sendto(token, self.client_address)
                log_event(self.client_address, "DNS_PROBE", "OK")
                return
            try:
                response, name, query_type, result = dns_response(
                    packet, getattr(self.server, "extra_zone", None),
                    getattr(self.server, "answer_address", ANSWER))
            except (ValueError, UnicodeError, struct.error):
                log_event(self.client_address, "DNS", "MALFORMED")
                return
            sock.sendto(response, self.client_address)
            log_event(self.client_address, "DNS: {}".format(query_type), result, name)
        finally:
            self.server.limits.complete()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default=ANSWER)
    parser.add_argument("--tls-port", type=int, default=18080)
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--client", required=True)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--max-requests", type=int, default=50)
    parser.add_argument("--per-second", type=int, default=10)
    parser.add_argument("--max-seconds", type=int, default=900)
    parser.add_argument("--dns-only", action="store_true")
    parser.add_argument("--peer-subnet")
    parser.add_argument("--probe-token")
    parser.add_argument("--parent", type=int)
    args = parser.parse_args()
    if (not 1 <= args.tls_port <= 65535 or not 1 <= args.dns_port <= 65535
            or not 1 <= args.max_requests <= (1000000 if args.dns_only else 100)
            or not 1 <= args.per_second <= (100 if args.dns_only else 20)
            or not 1 <= args.max_seconds <= (97200 if args.dns_only else 900)):
        parser.error("ports or bounded limits are out of range")
    if args.dns_only:
        if not args.parent or not args.peer_subnet or not args.probe_token:
            parser.error("DNS-only mode requires parent, peer subnet, and probe token")
        from pair_tls_endpoint import parent_death_guard
        limits = Limits(args.client, args.max_requests, args.per_second, args.peer_subnet)
        signal.signal(signal.SIGTERM, lambda *_: limits.stop.set())
        signal.signal(signal.SIGINT, lambda *_: limits.stop.set())
        parent_death_guard(args.parent)
        with ThreadedUDPServer((str(ipaddress.ip_address(args.bind)), args.dns_port), limits) as dns:
            dns.extra_zone = "example.com"
            dns.answer_address = args.bind
            dns.probe_token = args.probe_token.encode("ascii")
            thread = threading.Thread(target=dns.serve_forever, kwargs={"poll_interval": 0.1})
            thread.start()
            print(json.dumps({"event": "listening", "mode": "dns",
                              "address": [args.bind, args.dns_port]}), flush=True)
            try:
                limits.stop.wait(args.max_seconds)
            finally:
                dns.shutdown()
                thread.join(timeout=5)
        return 0
    if not args.cert or not args.key:
        parser.error("TLS mode requires certificate and key")
    limits = Limits(args.client, args.max_requests, args.per_second)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    context.load_cert_chain(args.cert, args.key)
    tls = ThreadedHTTPServer((str(ipaddress.ip_address(args.bind)), args.tls_port), context, limits)
    try:
        dns = ThreadedUDPServer((str(ipaddress.ip_address(args.bind)), args.dns_port), limits)
    except Exception:
        tls.server_close()
        raise
    threads = [threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
               for server in (tls, dns)]
    for thread in threads:
        thread.daemon = True
        thread.start()
    print("Lab TLS and DNS listeners started", flush=True)
    try:
        limits.stop.wait(args.max_seconds)
    except KeyboardInterrupt:
        pass
    finally:
        for server in (tls, dns):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())