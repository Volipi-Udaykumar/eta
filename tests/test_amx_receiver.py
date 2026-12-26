import gzip
import http.client
import json
import os
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from amx_receiver import FlowSpooler, InvalidBatch, ReceiverServer, validate_batch


def record(flow_id, src="192.0.2.1", dst="198.51.100.1", seq="1"):
    return {"generator": "ami", "id": flow_id, "seq_num": seq, "src_ip": src, "dst_ip": dst,
            "src_port": "1234", "dst_port": "443", "protocol": "6", "src_bytes": "10",
            "dst_bytes": "2"}


class BatchTests(unittest.TestCase):
    def test_application_inventory_is_deduplicated_time_bounded_and_includes_both_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            spool.store([dict(record("a"), app_id="BitTorrent"),
                         dict(record("b"), l7_proto="BitTorrent")], seen=100)
            spool.store([dict(record("c"), app_id=1234)], seen=110)
            spool.store([dict(record("old"), application="OldApp")], seen=1)
            inventory = spool.generate_inventory_map(now=120, window=60)
            self.assertEqual(inventory, {"start": 60, "end": 120, "hosts": [
                {"ip": ip, "applications": ["BitTorrent", "app_id:1234"], "protocols": ["6"]}
                for ip in ("192.0.2.1", "198.51.100.1")
            ]})
            self.assertEqual(spool.generate_inventory_map(now=1020)["hosts"], [])
            with sqlite3.connect(spool.path) as db:
                self.assertEqual(db.execute(
                    "SELECT application, protocol FROM flow_records ORDER BY id LIMIT 1"
                ).fetchone(), ("BitTorrent", "6"))
                self.assertEqual(json.loads(db.execute("SELECT body FROM flow_records LIMIT 1").fetchone()[0])[
                    "src_bytes"], "10")

    def test_classification_migration_preserves_existing_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "spool.sqlite")
            FlowSpooler(path)
            with sqlite3.connect(path) as db:
                db.execute("DROP TABLE flow_records")
                db.execute("CREATE TABLE flow_records (id INTEGER PRIMARY KEY, session_key TEXT, "
                           "body BLOB, fingerprint TEXT, seen REAL)")
                db.execute("INSERT INTO flow_records VALUES (1, 'key', ?, NULL, 1)",
                           (json.dumps(dict(record("a"), l7_proto="HTTP")).encode(),))
            FlowSpooler(path)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute(
                    "SELECT application, protocol, seen FROM flow_records").fetchone(), ("HTTP", "6", 1))

    def test_bad_ndjson_records_do_not_discard_valid_records(self):
        body = json.dumps(record("a")).encode() + b'\nnot-json\n\xff\n'
        records, malformed = validate_batch(gzip.compress(body), "gzip", "application/x-ndjson")
        self.assertEqual(records, [record("a")])
        self.assertEqual(malformed, 2)
        with self.assertRaises(InvalidBatch):
            validate_batch(b"not gzip", "gzip", "application/json")
        with self.assertRaises(InvalidBatch):
            validate_batch(b"{}\n" * 5001, "", "application/x-ndjson")
        with self.assertRaises(InvalidBatch):
            validate_batch(b'[{"id":1},bad]', "", "application/json")

    def test_mixed_batch_ipv6_malformed_and_duplicate(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            ipv6 = record("v6", "2001:db8::1", "2001:db8::2")
            alias = record("alias")
            alias["dest_ip"] = alias.pop("dst_ip")
            alias["dest_port"] = alias.pop("dst_port")
            with self.assertNoLogs("amx-receiver", level="WARNING"):
                spool.store([record("a"), ipv6, alias, {"src_ip": "192.0.2.1"}], 1, seen=1)
            spool.store([record("a")], seen=2)
            self.assertEqual(spool.stats()["malformed_dropped"], 2)
            self.assertEqual(spool.stats()["sessions"], 3)
            with sqlite3.connect(spool.path) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM flow_records").fetchone()[0], 3)
                self.assertEqual(db.execute("SELECT MAX(last_seen) FROM flow_sessions").fetchone()[0], 1)

    def test_oldest_sessions_evicted_not_mixed_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"), session_limit=2)
            spool.store([record("old"), record("fresh")], seen=1)
            spool.store([record("fresh", seq="2")], seen=2)
            with self.assertLogs("amx-receiver", "WARNING") as logs:
                spool.store([record("new")], seen=3)
            self.assertEqual(logs.output, [
                "WARNING:amx-receiver:Evicted 1 stale sessions due to capacity limits before LLM processing."
            ])
            with sqlite3.connect(spool.path) as db:
                ids = {json.loads(row[0])["id"] for row in db.execute("SELECT body FROM flow_records")}
            self.assertEqual(ids, {"fresh", "new"})
            self.assertEqual(spool.stats()["evicted_sessions"], 1)

    def test_eviction_warning_tracks_only_current_llm_processed_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"), session_limit=1)
            spool.store([record("a")], seen=1)
            _, rows = spool.active_window(now=2)
            key, generation, revision, _, _ = rows[0]
            spool.mark_llm_processed([(key, generation, revision)])
            with self.assertNoLogs("amx-receiver", level="WARNING"):
                spool.store([record("b")], seen=3)
            _, rows = spool.active_window(now=4)
            key, generation, revision, _, _ = rows[0]
            spool.store([record("b", seq="2")], seen=5)
            spool.mark_llm_processed([(key, generation, revision)])
            with self.assertLogs("amx-receiver", "WARNING") as logs:
                spool.store([record("c")], seen=6)
            self.assertEqual(len(logs.output), 1)

    def test_migration_restart_and_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "spool.sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE batches (id INTEGER PRIMARY KEY, received_at TEXT, "
                           "record_count INTEGER, body BLOB)")
                db.execute("INSERT INTO batches VALUES (1, ?, 2, ?)",
                           ("2026-01-01 00:00:00", json.dumps([record("a"), record("b")]).encode()))
            spool = FlowSpooler(path)
            self.assertEqual(spool.stats()["sessions"], 2)
            self.assertEqual(FlowSpooler(path).stats(), spool.stats())
            with sqlite3.connect(path) as db:
                self.assertIsNone(db.execute(
                    "SELECT name FROM sqlite_master WHERE name='batches'").fetchone())
            with self.assertLogs("amx-receiver", "WARNING"):
                tiny = FlowSpooler(path, limit=1)
                tiny.store([record("new")], seen=2)
            self.assertEqual(tiny.stats()["sessions"], 0)
            self.assertEqual(tiny.stats()["evicted_sessions"], 3)

    def test_failed_migration_rolls_back_old_batches(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "spool.sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE batches (id INTEGER PRIMARY KEY, received_at TEXT, "
                           "record_count INTEGER, body BLOB)")
                db.execute("INSERT INTO batches VALUES (1, ?, 1, ?)",
                           ("bad timestamp", json.dumps(record("a")).encode()))
            with self.assertRaises(ValueError):
                FlowSpooler(path)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM batches").fetchone()[0], 1)
                self.assertIsNone(db.execute(
                    "SELECT name FROM sqlite_master WHERE name='flow_sessions'").fetchone())

    def test_concurrent_writers_preserve_session_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = FlowSpooler(os.path.join(directory, "spool.sqlite"))
            with ThreadPoolExecutor(max_workers=4) as executor:
                list(executor.map(lambda n: spool.store([record("same", seq=str(n))]), range(25)))
            with sqlite3.connect(spool.path) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM flow_records").fetchone()[0], 25)
            self.assertEqual(spool.stats()["sessions"], 1)


class HTTPSReceiverTests(unittest.TestCase):
    def test_authenticated_https_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = os.path.join(directory, "cert.pem")
            key = os.path.join(directory, "key.pem")
            spool = os.path.join(directory, "spool.sqlite")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            token = b"t" * 32
            server = ReceiverServer(("127.0.0.1", 0), token, spool, "127.0.0.1", context)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def send(auth, body, chunked=False):
                    conn = http.client.HTTPSConnection(
                        "127.0.0.1", server.server_port, context=ssl._create_unverified_context(),
                        timeout=5,
                    )
                    conn.request("POST", "/amx", body=body, headers={
                        "X-ETA-Token": auth, "Content-Type": "application/x-ndjson",
                    }, encode_chunked=chunked)
                    status = conn.getresponse().status
                    conn.close()
                    return status

                payload = json.dumps(record("a")).encode() + b"\n"
                self.assertEqual(send("wrong", payload), 401)
                self.assertEqual(send(token.decode(), payload), 200)
                self.assertEqual(send(token.decode(), [json.dumps(record("b")).encode(), b"\nbad\n"],
                                      chunked=True), 200)
                self.assertEqual(server.spool.stats()["sessions"], 2)
                self.assertEqual(server.spool.stats()["malformed_dropped"], 1)
                conn = http.client.HTTPSConnection(
                    "127.0.0.1", server.server_port, context=ssl._create_unverified_context(),
                    timeout=5,
                )
                conn.request("POST", "/amx", body=b"0\r\n\r\n", headers={
                    "X-ETA-Token": token.decode(), "Content-Type": "application/x-ndjson",
                    "Transfer-Encoding": "chunked", "Content-Length": "5",
                })
                self.assertEqual(conn.getresponse().status, 400)
                conn.close()
                self.assertTrue(Path(spool).exists())
            finally:
                server.shutdown()
                thread.join()
                server.server_close()

    def test_chunk_framing_limits(self):
        import io
        from amx_receiver import BatchTooLarge, read_chunked

        self.assertEqual(read_chunked(io.BytesIO(b"2\r\n{}\r\n0\r\n\r\n")), b"{}")
        for data in (b"z\r\n", b"2\r\n{}\n0\r\n\r\n", b"0\r\nTrailer: x\r\n\r\n"):
            with self.subTest(data=data), self.assertRaises(InvalidBatch):
                read_chunked(io.BytesIO(data))
        with self.assertRaises(BatchTooLarge):
            read_chunked(io.BytesIO(b"200001\r\n"))


if __name__ == "__main__":
    unittest.main()
