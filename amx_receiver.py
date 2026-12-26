"""Receive authenticated AMX JSON batches into a bounded local spool.

This collector does not normalize records or submit them to an LLM.
"""
import argparse
import calendar
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import socket
import socketserver
import sqlite3
import ssl
import time
import zlib
from contextlib import closing
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import uuid4


LOG = logging.getLogger("amx-receiver")
MAX_WIRE_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_BATCH_RECORDS = 5000
MAX_SPOOL_BYTES = 128 * 1024 * 1024
MAX_SESSIONS = 50000
IDLE_SECONDS = 15 * 60


class InvalidBatch(ValueError):
    pass


class BatchTooLarge(InvalidBatch):
    pass


def read_chunked(stream):
    body = bytearray()
    framing_bytes = 0
    while True:
        line = stream.readline(1025)
        framing_bytes += len(line) + 2
        if framing_bytes > 65536 or not line.endswith(b"\r\n"):
            raise InvalidBatch("invalid chunk framing")
        size_text = line[:-2].split(b";", 1)[0]
        if not size_text or any(c not in b"0123456789abcdefABCDEF" for c in size_text):
            raise InvalidBatch("invalid chunk size")
        size = int(size_text, 16)
        if size > MAX_WIRE_BYTES - len(body):
            raise BatchTooLarge("batch too large")
        if size == 0:
            if stream.read(2) != b"\r\n":
                raise InvalidBatch("unsupported chunk trailers")
            return bytes(body)
        chunk = stream.read(size)
        if len(chunk) != size or stream.read(2) != b"\r\n":
            raise InvalidBatch("incomplete chunk")
        body.extend(chunk)


def validate_batch(body, encoding, content_type):
    if encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                body = stream.read(MAX_JSON_BYTES + 1)
        except (OSError, EOFError, zlib.error):
            raise InvalidBatch("invalid gzip")
    elif encoding not in ("", "identity"):
        raise InvalidBatch("unsupported encoding")
    if not body or len(body) > MAX_JSON_BYTES:
        raise InvalidBatch("invalid batch size")
    return parse_records(body, content_type)


def reject_constant(value):
    raise InvalidBatch("non-finite JSON number")


def parse_records(body, content_type):
    """Return independently decodable records and a count of malformed records."""
    records, malformed = [], 0
    if content_type == "application/json":
        try:
            value = json.loads(body.decode("utf-8"), parse_constant=reject_constant)
        except (UnicodeDecodeError, ValueError, RecursionError):
            if body.lstrip().startswith(b"["):
                raise InvalidBatch("malformed JSON array cannot be split into records")
            return [], 1
        records = value if isinstance(value, list) else [value]
        if len(records) > MAX_BATCH_RECORDS:
            raise InvalidBatch("too many records")
    elif content_type in ("application/x-ndjson", "application/ndjson"):
        for line in io.BytesIO(body):
            if not line.strip():
                continue
            if len(records) + malformed >= MAX_BATCH_RECORDS:
                raise InvalidBatch("too many records")
            try:
                records.append(json.loads(line.decode("utf-8"), parse_constant=reject_constant))
            except (UnicodeDecodeError, ValueError, RecursionError):
                malformed += 1
    else:
        raise InvalidBatch("unsupported content type")
    return records, malformed


def session_key(record, exporter, body):
    if not isinstance(record, dict):
        raise ValueError("record is not an object")
    src = record.get("src_ip") or record.get("src_ipv6")
    dst = record.get("dst_ip") or record.get("dest_ip") or record.get("dst_ipv6") or record.get("dest_ipv6")
    if not isinstance(src, str) or not isinstance(dst, str):
        raise ValueError("missing IP address")
    src = str(ipaddress.ip_address(src))
    dst = str(ipaddress.ip_address(dst))
    ports = []
    for name in ("src_port", "dst_port"):
        value = record.get(name)
        if name == "dst_port" and value is None:
            value = record.get("dest_port")
        if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value).isdigit():
            raise ValueError("invalid port")
        value = int(value)
        if not 0 <= value <= 65535:
            raise ValueError("invalid port")
        ports.append(value)
    protocol = record.get("protocol")
    if not isinstance(protocol, (str, int)) or isinstance(protocol, bool) or not str(protocol).strip():
        raise ValueError("invalid protocol")
    flow_id = record.get("id")
    if flow_id is None or not str(flow_id).strip():
        flow_id = ["missing", hashlib.sha256(body).hexdigest()]
    else:
        flow_id = ["id", str(flow_id)]
    generator = record.get("generator") or exporter
    return json.dumps([str(generator), flow_id, src, dst, ports[0], ports[1],
                       str(protocol).strip().upper()], separators=(",", ":"))


def application_metadata(record):
    """Keep exporter classifications; numeric app IDs are not application names."""
    application = None
    for field in ("application", "app_name", "l7_proto", "app_id"):
        value = record.get(field)
        if value is None or value == "":
            continue
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError("invalid application classification")
        value = str(value).strip()
        if not value:
            continue
        application = "app_id:" + value if value.isdigit() else value
        if len(application) > 80 or any(ord(char) < 32 for char in application):
            raise ValueError("invalid application classification")
        break
    value = record.get("protocol")
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not str(value).strip():
        raise ValueError("invalid protocol")
    protocol = str(value).strip().upper()
    ssl_version = record.get("ssl_protocol_version")
    if isinstance(ssl_version, str) and ssl_version.upper().startswith("TLS"):
        protocol = ssl_version.strip().upper()
    if len(protocol) > 64 or any(ord(char) < 32 for char in protocol):
        raise ValueError("invalid protocol")
    return application, protocol


class FlowSpooler:
    """Durable per-session ring buffer. Raw records never leave the spool here."""

    def __init__(self, path, exporter="amx", limit=MAX_SPOOL_BYTES, session_limit=MAX_SESSIONS):
        self.path, self.exporter = path, exporter
        self.limit, self.session_limit = limit, session_limit
        if limit <= 0 or session_limit <= 0:
            raise ValueError("spool limits must be positive")
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS flow_sessions ("
                       "session_key TEXT PRIMARY KEY, last_seen REAL NOT NULL, size INTEGER NOT NULL, "
                       "generation TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0, "
                       "llm_processed INTEGER NOT NULL DEFAULT 0)")
            session_columns = {row[1] for row in db.execute("PRAGMA table_info(flow_sessions)")}
            if "revision" not in session_columns:
                db.execute("ALTER TABLE flow_sessions ADD COLUMN revision INTEGER NOT NULL DEFAULT 0")
            if "llm_processed" not in session_columns:
                db.execute("ALTER TABLE flow_sessions ADD COLUMN llm_processed INTEGER NOT NULL DEFAULT 0")
            db.execute("CREATE INDEX IF NOT EXISTS flow_sessions_age ON flow_sessions(last_seen)")
            db.execute("CREATE TABLE IF NOT EXISTS flow_records ("
                       "id INTEGER PRIMARY KEY, session_key TEXT NOT NULL REFERENCES flow_sessions(session_key) "
                       "ON DELETE CASCADE, body BLOB NOT NULL, fingerprint TEXT, seen REAL NOT NULL)")
            columns = {row[1] for row in db.execute("PRAGMA table_info(flow_records)")}
            if "seen" not in columns:
                db.execute("ALTER TABLE flow_records ADD COLUMN seen REAL NOT NULL DEFAULT 0")
                db.execute("UPDATE flow_records SET seen=(SELECT last_seen FROM flow_sessions "
                           "WHERE flow_sessions.session_key=flow_records.session_key)")
            if "application" not in columns:
                db.execute("ALTER TABLE flow_records ADD COLUMN application TEXT")
                db.execute("ALTER TABLE flow_records ADD COLUMN protocol TEXT")
                for row_id, body in db.execute("SELECT id, body FROM flow_records"):
                    application, protocol = application_metadata(json.loads(body))
                    db.execute("UPDATE flow_records SET application=?, protocol=? WHERE id=?",
                               (application, protocol, row_id))
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS flow_records_dedup "
                       "ON flow_records(session_key, fingerprint)")
            db.execute("CREATE INDEX IF NOT EXISTS flow_records_seen ON flow_records(seen)")
            db.execute("CREATE TABLE IF NOT EXISTS flow_stats ("
                       "id INTEGER PRIMARY KEY CHECK(id=1), malformed_dropped INTEGER NOT NULL, "
                       "evicted_sessions INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO flow_stats VALUES (1, 0, 0)")
            old = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='batches'").fetchone()
            evicted, unprocessed = 0, 0
            if old:
                for received, body in db.execute("SELECT received_at, body FROM batches ORDER BY id"):
                    text = body.decode("utf-8").lstrip()
                    try:
                        json.loads(text, parse_constant=reject_constant)
                        kind = "application/json"
                    except (ValueError, RecursionError):
                        kind = "application/x-ndjson"
                    records, malformed = parse_records(body, kind)
                    seen = calendar.timegm(datetime.strptime(received, "%Y-%m-%d %H:%M:%S").timetuple())
                    self._insert(db, records, malformed, seen)
                evicted, unprocessed = self._evict(db)
                db.execute("DROP TABLE batches")
            db.commit()
        self._log_eviction(unprocessed)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _insert(self, db, records, malformed, seen):
        missing_identity = 0
        for record in records:
            try:
                body = json.dumps(record, separators=(",", ":"), ensure_ascii=False,
                                  allow_nan=False).encode("utf-8")
                key = session_key(record, self.exporter, body)
                application, protocol = application_metadata(record)
            except (ValueError, TypeError, RecursionError):
                malformed += 1
                continue
            if record.get("id") is None or not str(record["id"]).strip():
                missing_identity += 1
            exists = db.execute("SELECT 1 FROM flow_sessions WHERE session_key=?", (key,)).fetchone()
            if not exists:
                db.execute("INSERT INTO flow_sessions(session_key,last_seen,size,generation) "
                           "VALUES (?, ?, 0, ?)", (key, seen, uuid4().hex))
            fingerprint = hashlib.sha256(body).hexdigest() if record.get("seq_num") is not None else None
            cursor = db.execute(
                "INSERT OR IGNORE INTO flow_records"
                "(session_key, body, fingerprint, seen, application, protocol) VALUES (?, ?, ?, ?, ?, ?)",
                (key, body, fingerprint, seen, application, protocol))
            inserted = 1 if cursor.rowcount else 0
            db.execute("UPDATE flow_sessions SET last_seen=CASE WHEN ? THEN MAX(last_seen, ?) ELSE last_seen END, "
                       "size=size+?, "
                       "revision=revision+?, llm_processed=CASE WHEN ? THEN 0 ELSE llm_processed END "
                       "WHERE session_key=?", (inserted, seen, len(body) if inserted else 0,
                                              inserted, inserted, key))
        db.execute("UPDATE flow_stats SET malformed_dropped=malformed_dropped+? WHERE id=1", (malformed,))
        if missing_identity:
            LOG.warning("%d records lack a flow ID and cannot be correlated reliably", missing_identity)

    def _evict(self, db):
        size, count = db.execute("SELECT COALESCE(SUM(size), 0), COUNT(*) FROM flow_sessions").fetchone()
        evicted = unprocessed = 0
        while size > self.limit or count > self.session_limit:
            key, removed, processed = db.execute(
                "SELECT session_key, size, llm_processed FROM flow_sessions ORDER BY last_seen, rowid LIMIT 1"
            ).fetchone()
            db.execute("DELETE FROM flow_sessions WHERE session_key=?", (key,))
            size -= removed
            count -= 1
            evicted += 1
            unprocessed += not processed
        if evicted:
            db.execute("UPDATE flow_stats SET evicted_sessions=evicted_sessions+? WHERE id=1", (evicted,))
        return evicted, unprocessed

    @staticmethod
    def _log_eviction(count):
        if count:
            LOG.warning("Evicted %d stale sessions due to capacity limits before LLM processing.", count)

    def store(self, records, malformed=0, seen=None):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            self._insert(db, records, malformed, time.time() if seen is None else seen)
            evicted, unprocessed = self._evict(db)
            db.commit()
        self._log_eviction(unprocessed)

    def stats(self):
        with closing(self.connect()) as db:
            malformed, evicted = db.execute(
                "SELECT malformed_dropped, evicted_sessions FROM flow_stats WHERE id=1").fetchone()
            count, size = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM flow_sessions").fetchone()
        return {"malformed_dropped": malformed, "evicted_sessions": evicted,
                "sessions": count, "bytes": size}

    def active_window(self, now=None, window=60):
        current = time.time() if now is None else now
        with closing(self.connect()) as db:
            rows = db.execute(
                "SELECT r.session_key, s.generation, s.revision, r.seen, r.body FROM flow_records r "
                "JOIN flow_sessions s ON s.session_key=r.session_key "
                "WHERE s.last_seen > ? AND r.seen >= ? ORDER BY r.seen, r.id",
                (current - IDLE_SECONDS, current - 2 * window)
            ).fetchall()
            return current, rows

    def mark_llm_processed(self, sessions):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.executemany("UPDATE flow_sessions SET llm_processed=1 "
                           "WHERE session_key=? AND generation=? AND revision=?", sessions)
            db.commit()

    def generate_inventory_map(self, now=None, window=60):
        """Observed endpoints, not VM discovery; activity uses collector receipt time."""
        if window <= 0 or window > IDLE_SECONDS:
            raise ValueError("inventory window must be between 0 and 900 seconds")
        current = time.time() if now is None else now
        hosts = {}
        with closing(self.connect()) as db:
            rows = db.execute(
                "SELECT r.session_key, r.application, r.protocol FROM flow_records r "
                "JOIN flow_sessions s ON s.session_key=r.session_key "
                "WHERE s.last_seen > ? AND r.seen >= ? AND r.seen <= ?",
                (current - IDLE_SECONDS, current - window, current),
            )
            for key, application, protocol in rows:
                identity = json.loads(key)
                for ip in identity[2:4]:
                    host = hosts.setdefault(ip, {"applications": set(), "protocols": set()})
                    if application is not None:
                        host["applications"].add(application)
                    host["protocols"].add(protocol)
        return {"start": current - window, "end": current, "hosts": [
            {"ip": ip, "applications": sorted(host["applications"]),
             "protocols": sorted(host["protocols"])}
            for ip, host in sorted(hosts.items())
        ]}


class ReceiverHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        LOG.info("HTTP request handled")

    def respond(self, status):
        LOG.info("HTTP response status %d", status)
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_POST(self):
        if self.path != "/amx":
            self.respond(404)
            return
        auth = self.headers.get_all("X-ETA-Token", [])
        if len(auth) != 1 or not hmac.compare_digest(
            auth[0].encode("utf-8"), self.server.token
        ):
            self.respond(401)
            return
        lengths = self.headers.get_all("Content-Length", [])
        transfers = self.headers.get_all("Transfer-Encoding", [])
        chunked = len(transfers) == 1 and transfers[0].strip().lower() == "chunked"
        if (transfers and lengths) or len(transfers) > 1 or len(lengths) > 1:
            self.respond(400)
            return
        if (transfers and not chunked) or (not transfers and not lengths):
            self.respond(411)
            return
        try:
            if chunked:
                body = read_chunked(self.rfile)
            else:
                try:
                    length = int(lengths[0])
                except ValueError:
                    self.respond(400)
                    return
                if length <= 0 or length > MAX_WIRE_BYTES:
                    self.respond(413)
                    return
                body = self.rfile.read(length)
                if len(body) != length:
                    self.respond(400)
                    return
            records, malformed = validate_batch(
                body, self.headers.get("Content-Encoding", "").lower(),
                self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower(),
            )
        except BatchTooLarge:
            self.respond(413)
            return
        except InvalidBatch as exc:
            LOG.warning("Rejected batch: %s", exc)
            self.respond(400)
            return
        except (socket.timeout, OSError):
            LOG.warning("Timed out or disconnected while reading batch")
            return
        try:
            self.server.spool.store(records, malformed)
        except sqlite3.Error:
            LOG.exception("Spool write failed; batch was not accepted")
            self.respond(503)
            return
        LOG.info("Handled %d metadata records", len(records))
        self.respond(200)


class ReceiverServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, token, spool, peer, tls):
        import threading
        self.token = token
        self.spool = FlowSpooler(spool, exporter=peer)
        self.peer = peer
        self.tls = tls
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(address, ReceiverHandler)

    def verify_request(self, request, client_address):
        return client_address[0] == self.peer

    def get_request(self):
        client, address = super().get_request()
        client.settimeout(10)
        return client, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request = self.tls.wrap_socket(request, server_side=True)
            super().process_request_thread(request, client_address)
        except (OSError, ssl.SSLError):
            LOG.warning("TLS handshake failed")
            self.shutdown_request(request)
        finally:
            self.slots.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--spool", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    with open(args.token_file, "rb") as token_file:
        token = token_file.read().strip()
    if len(token) < 32 or b"\n" in token or b"\r" in token:
        parser.error("token file must contain at least 32 bytes on one line")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    tls.load_cert_chain(args.certificate, args.private_key)
    with ReceiverServer((args.host, args.port), token, args.spool, args.peer, tls) as server:
        LOG.info("Listening for AMX HTTPS on %s:%d", args.host, args.port)
        server.serve_forever()


if __name__ == "__main__":
    main()
