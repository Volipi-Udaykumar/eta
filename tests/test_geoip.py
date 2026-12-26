import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import eta_geoip
from eta_behavior import build_facts
from eta_engine import IngestConflict, MetadataBatch, MetadataRecord, Store, StoredFlow, analyze, utc_now


class GeoIPTests(unittest.TestCase):
    def setUp(self):
        eta_geoip._lookup.cache_clear()
        eta_geoip._lookup_public_endpoint.cache_clear()
        eta_geoip._database_info.cache_clear()
        eta_geoip._reader.cache_clear()
        self.addCleanup(eta_geoip._lookup.cache_clear)
        self.addCleanup(eta_geoip._lookup_public_endpoint.cache_clear)
        self.addCleanup(eta_geoip._database_info.cache_clear)
        self.addCleanup(eta_geoip._reader.cache_clear)

    @staticmethod
    def mock_endpoint(ip, country=None, asn=None, asn_name=None):
        scope = eta_geoip.address_scope(ip)
        status = "available" if scope == "public" and (country or asn is not None or asn_name) else (
            "not_found" if scope == "public" else scope
        )
        return {
            "scope": scope, "country": country if scope == "public" else None,
            "asn": asn if scope == "public" else None,
            "asn_name": asn_name if scope == "public" else None,
            "country_status": status, "asn_status": status,
            "provider": "DB-IP Lite (offline)" if scope == "public" else None,
            "lookup_at": datetime.now(timezone.utc) if scope == "public" else None,
            "country_database_build_date": None, "asn_database_build_date": None,
            "country_database_freshness": "fresh" if scope == "public" else "unavailable",
            "asn_database_freshness": "fresh" if scope == "public" else "unavailable",
        }

    def endpoint_readers(self, built_at=None):
        built_at = built_at or int((datetime.now(timezone.utc) - timedelta(days=10)).timestamp())
        country = Mock()
        country.metadata.return_value = SimpleNamespace(
            build_epoch=built_at, database_type="DBIP-Country-Lite",
        )
        country.get.return_value = {"country": {"names": {"en": "Test Country"}}}
        asn = Mock()
        asn.metadata.return_value = SimpleNamespace(
            build_epoch=built_at, database_type="DBIP-ASN-Lite",
        )
        asn.get.return_value = {"autonomous_system_number": 64500,
                                "autonomous_system_organization": "Test Network"}
        return country, asn

    def test_lookup_endpoint_returns_public_ipv4_ipv6_and_database_freshness(self):
        country, asn = self.endpoint_readers()
        with patch("eta_geoip._reader", side_effect=[country, asn]):
            ipv4 = eta_geoip.lookup_endpoint("8.8.8.8")
            mapped_ipv4 = eta_geoip.lookup_endpoint("::ffff:8.8.8.8")
            ipv6 = eta_geoip.lookup_endpoint("2606:4700:4700::1111")
        self.assertEqual((ipv4["scope"], ipv4["country"], ipv4["asn"]),
                         ("public", "Test Country", 64500))
        self.assertEqual((ipv4["country_status"], ipv4["asn_status"]), ("available", "available"))
        self.assertEqual(ipv4["provider"], "DB-IP Lite (offline)")
        self.assertEqual(ipv4["country_database_freshness"], "fresh")
        self.assertIsNotNone(ipv4["country_database_build_date"])
        self.assertIsNotNone(ipv4["lookup_at"])
        country.get.assert_any_call("8.8.8.8")
        country.get.assert_any_call("2606:4700:4700::1111")
        self.assertEqual((mapped_ipv4["scope"], mapped_ipv4["country"], mapped_ipv4["asn"]),
                         ("public", "Test Country", 64500))
        self.assertEqual((ipv6["scope"], ipv6["country"], ipv6["asn"]),
                         ("public", "Test Country", 64500))

    def test_old_database_is_reported_stale_without_suppressing_match(self):
        country, asn = self.endpoint_readers(
            int((datetime.now(timezone.utc) - timedelta(days=50)).timestamp())
        )
        with patch("eta_geoip._reader", side_effect=[country, asn]):
            result = eta_geoip.lookup_endpoint("8.8.8.8")
        self.assertEqual(result["country"], "Test Country")
        self.assertEqual(result["asn"], 64500)
        self.assertEqual(result["country_database_freshness"], "stale")
        self.assertEqual(result["asn_database_freshness"], "stale")

    def test_future_database_build_date_is_not_reported_fresh(self):
        country, asn = self.endpoint_readers(
            int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())
        )
        with patch("eta_geoip._reader", side_effect=[country, asn]):
            result = eta_geoip.lookup_endpoint("8.8.8.8")
        self.assertEqual(result["country_database_freshness"], "stale")
        self.assertEqual(result["asn_database_freshness"], "stale")

    def test_private_non_public_invalid_and_missing_never_lookup(self):
        with patch("eta_geoip._reader") as reader:
            for ip, scope in (
                ("10.0.0.1", "private"), ("192.168.1.1", "private"),
                ("127.0.0.1", "non_public"), ("169.254.1.1", "non_public"),
                ("192.0.2.1", "non_public"), ("224.0.0.1", "non_public"),
                ("bad-address", "invalid"), (None, "missing"),
            ):
                result = eta_geoip.lookup_endpoint(ip)
                self.assertEqual(result["scope"], scope)
                self.assertIsNone(result["country"])
                self.assertIsNone(result["asn"])
                self.assertEqual(result["country_status"], scope)
                self.assertEqual(result["asn_status"], scope)
            reader.assert_not_called()

    def test_missing_databases_and_lookup_exceptions_are_explicit(self):
        with patch("eta_geoip._reader", return_value=None):
            unavailable = eta_geoip.lookup_endpoint("8.8.8.8")
        self.assertEqual((unavailable["country_status"], unavailable["asn_status"]),
                         ("database_unavailable", "database_unavailable"))
        self.assertEqual(unavailable["country_database_freshness"], "unavailable")
        eta_geoip._database_info.cache_clear()

        country, asn = self.endpoint_readers()
        country.get.side_effect = OSError("fixture read error")
        with patch("eta_geoip._reader", side_effect=[country, asn]), \
                self.assertLogs("eta-hunter.geoip", level="ERROR"):
            partial = eta_geoip.lookup_endpoint("9.9.9.9")
        self.assertEqual(partial["country_status"], "database_unavailable")
        self.assertIsNone(partial["country"])
        self.assertEqual(partial["asn_status"], "available")
        self.assertEqual(partial["asn"], 64500)

    def test_corrupt_database_is_unavailable_without_rejecting_flow_lookup(self):
        with patch("eta_geoip.maxminddb.open_database",
                   side_effect=eta_geoip.maxminddb.InvalidDatabaseError("invalid fixture")):
            with self.assertLogs("eta-hunter.geoip", level="WARNING"):
                result = eta_geoip.lookup_endpoint("8.8.8.8")
        self.assertEqual(result["scope"], "public")
        self.assertEqual(result["country_status"], "database_unavailable")
        self.assertEqual(result["asn_status"], "database_unavailable")
        self.assertIsNone(result["country"])
        self.assertIsNone(result["asn"])

    def test_asn_lookup_exception_does_not_discard_country_result(self):
        country, asn = self.endpoint_readers()
        asn.get.side_effect = OSError("fixture ASN read error")
        with patch("eta_geoip._reader", side_effect=[country, asn]), \
                self.assertLogs("eta-hunter.geoip", level="ERROR"):
            partial = eta_geoip.lookup_endpoint("9.9.9.9")
        self.assertEqual(partial["country_status"], "available")
        self.assertEqual(partial["country"], "Test Country")
        self.assertEqual(partial["asn_status"], "database_unavailable")
        self.assertIsNone(partial["asn"])

    def test_lookup_result_cache_keeps_per_record_lookup_times(self):
        country, asn = self.endpoint_readers()
        with patch("eta_geoip._reader", side_effect=[country, asn]):
            first = eta_geoip.lookup_endpoint("8.8.8.8")
            second = eta_geoip.lookup_endpoint("8.8.8.8")
        country.get.assert_called_once_with("8.8.8.8")
        asn.get.assert_called_once_with("8.8.8.8")
        self.assertNotEqual(first["lookup_at"], second["lookup_at"])

    def test_public_lookup_and_negative_results_are_cached(self):
        country = Mock()
        country.get.return_value = {"country": {"names": {"en": "United States"}}}
        asn = Mock()
        asn.get.return_value = {"autonomous_system_organization": "Google LLC"}
        with patch("eta_geoip._reader", side_effect=[country, asn]) as reader:
            self.assertEqual(eta_geoip.lookup_destination("8.8.8.8"), ("United States", "Google LLC"))
            self.assertEqual(eta_geoip.lookup_destination("::ffff:8.8.8.8"), ("United States", "Google LLC"))
            self.assertEqual(reader.call_count, 2)
            country.get.assert_called_once_with("8.8.8.8")
            asn.get.assert_called_once_with("8.8.8.8")
        eta_geoip._lookup.cache_clear()
        country.get.reset_mock()
        asn.get.reset_mock()
        country.get.return_value = None
        asn.get.return_value = None
        with patch("eta_geoip._reader", side_effect=[country, asn]):
            self.assertEqual(eta_geoip.lookup_destination("1.1.1.1"), (None, None))
            self.assertEqual(eta_geoip.lookup_destination("1.1.1.1"), (None, None))
            country.get.assert_called_once()
            asn.get.assert_called_once()

    def test_non_public_addresses_never_reach_database(self):
        with patch("eta_geoip._reader") as reader:
            for ip in ("10.0.0.1", "172.20.1.1", "192.168.1.1", "127.0.0.1",
                       "169.254.1.1", "192.0.2.1", "224.0.0.1", "::1", "fc00::1",
                       "fe80::1", "2001:db8::1", "::ffff:10.0.0.1"):
                with self.subTest(ip=ip):
                    self.assertEqual(eta_geoip.lookup_destination(ip), (None, None))
            reader.assert_not_called()

    def test_address_scope_distinguishes_private_from_other_non_public(self):
        for ip in ("10.0.0.1", "172.20.1.1", "192.168.1.1", "fc00::1", "::ffff:10.0.0.1"):
            self.assertEqual(eta_geoip.address_scope(ip), "private")
        for ip in ("192.0.2.1", "127.0.0.1", "224.0.0.1", "2001:db8::1"):
            self.assertEqual(eta_geoip.address_scope(ip), "non_public")
        self.assertEqual(eta_geoip.address_scope("8.8.8.8"), "public")

    def test_ingestion_stores_both_endpoint_lookups_and_preserves_replay(self):
        now = utc_now()
        point = MetadataRecord(
            record_id="one", src_ip="8.8.8.8", dst_ip="1.1.1.1", dst_port=443,
            protocol="HTTPS", started_at=now - timedelta(minutes=2),
            ended_at=now - timedelta(minutes=1), tx_bytes=10, rx_bytes=5,
            src_ip_country="forged", src_ip_asn=1, dst_ip_country="forged", dst_ip_asn=2,
        )
        batch = MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta", records=[point])
        countries = {"8.8.8.8": ("Country A", "Network A"), "1.1.1.1": ("Country B", "Network B")}
        asns = {"8.8.8.8": 100, "1.1.1.1": 200}
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.sqlite"))
            with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(
                    ip, countries[ip][0], asns[ip], countries[ip][1])):
                self.assertEqual(store.ingest(batch)["accepted"], 1)
            with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(
                    ip, "Changed", 999, "Changed")):
                self.assertEqual(store.ingest(batch)["duplicates"], 1)
            with store.connect() as db:
                saved = json.loads(db.execute("SELECT record_json FROM metadata").fetchone()[0])
            self.assertEqual((saved["src_ip_country"], saved["src_ip_asn"]), ("Country A", 100))
            self.assertEqual((saved["dst_ip_country"], saved["dst_ip_asn"]), ("Country B", 200))
            self.assertEqual((saved["src_ip_scope"], saved["dst_ip_scope"]), ("public", "public"))
            self.assertEqual(saved["src_ip_geoip_source"], "DB-IP Lite (offline)")
            self.assertEqual(saved["dst_ip_geoip_source"], "DB-IP Lite (offline)")

    def test_private_endpoint_fields_stay_null_without_lookup(self):
        now = utc_now()
        point = MetadataRecord(
            record_id="private", src_ip="10.0.0.1", dst_ip="192.168.0.2", dst_port=443,
            protocol="HTTPS", started_at=now - timedelta(minutes=2),
            ended_at=now - timedelta(minutes=1), tx_bytes=10, rx_bytes=5,
            src_ip_country="forged", src_ip_asn=1, dst_ip_country="forged", dst_ip_asn=2,
        )
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.sqlite"))
            with patch("eta_engine.lookup_endpoint", side_effect=AssertionError("unexpected lookup")):
                store.ingest(MetadataBatch(exporter_id="test", source_kind="live",
                                           counter_mode="delta", records=[point]))
            with store.connect() as db:
                saved = json.loads(db.execute("SELECT record_json FROM metadata").fetchone()[0])
        self.assertEqual((saved["src_ip_scope"], saved["dst_ip_scope"]), ("private", "private"))
        for field in ("src_ip_country", "src_ip_asn", "dst_ip_country", "dst_ip_asn"):
            self.assertIsNone(saved[field])

    def test_replay_backfills_legacy_rows_without_changing_flow_identity(self):
        now = utc_now()
        point = MetadataRecord(
            record_id="old", src_ip="8.8.8.8", dst_ip="1.1.1.1", dst_port=443,
            protocol="HTTPS", started_at=now - timedelta(minutes=2),
            ended_at=now - timedelta(minutes=1), tx_bytes=10, rx_bytes=5,
        )
        batch = MetadataBatch(exporter_id="test", source_kind="live", counter_mode="delta", records=[point])
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.sqlite"))
            with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(ip)):
                store.ingest(batch)
            with store.connect() as db:
                row = db.execute("SELECT evidence_id, record_json FROM metadata").fetchone()
                old = json.loads(row["record_json"])
                for field in ("src_ip_country", "src_ip_asn", "dst_ip_country", "dst_ip_asn",
                              "src_ip_scope", "dst_ip_scope", "src_ip_geoip_source", "dst_ip_geoip_source"):
                    old.pop(field)
                db.execute("UPDATE metadata SET record_json=? WHERE evidence_id=?",
                           (json.dumps(old), row["evidence_id"]))
            with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(
                    ip, "Country", 200, "Network")):
                result = store.ingest(batch)
            with store.connect() as db:
                rows = db.execute("SELECT evidence_id, record_json FROM metadata").fetchall()
            self.assertEqual((result["accepted"], result["duplicates"]), (0, 1))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["evidence_id"], row["evidence_id"])
            saved = json.loads(rows[0]["record_json"])
            self.assertEqual((saved["src_ip_country"], saved["src_ip_asn"]), ("Country", 200))
            self.assertEqual((saved["dst_ip_country"], saved["dst_ip_asn"]), ("Country", 200))

    def test_numeric_only_lookup_retains_offline_provenance(self):
        from eta_engine import enrich_destination

        now = utc_now()
        point = MetadataRecord(
            record_id="asn-only", src_ip="10.0.0.1", dst_ip="1.1.1.1", dst_port=443,
            protocol="HTTPS", started_at=now - timedelta(minutes=2),
            ended_at=now - timedelta(minutes=1), tx_bytes=10, rx_bytes=5,
        )
        with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(ip, None, 200)):
            enriched = enrich_destination(point)
            replayed = enrich_destination(enriched, preserve_existing=True)
        self.assertEqual((replayed.dst_ip_asn, replayed.dst_asn), (200, 200))
        self.assertEqual(replayed.dst_ip_geoip_source, "DB-IP Lite (offline)")
        self.assertEqual(replayed.dst_geoip_source, "DB-IP Lite (offline)")

    def test_public_ipv6_is_looked_up(self):
        country = Mock()
        country.get.return_value = None
        asn = Mock()
        asn.get.return_value = None
        with patch("eta_geoip._reader", side_effect=[country, asn]):
            self.assertEqual(eta_geoip.lookup_destination("2606:4700:4700::1111"), (None, None))
            country.get.assert_called_once_with("2606:4700:4700::1111")

    def test_numeric_asn_is_cached_and_private_addresses_are_ignored(self):
        country = Mock()
        country.get.return_value = None
        asn = Mock()
        asn.get.return_value = {"autonomous_system_number": 15169}
        with patch("eta_geoip._reader", side_effect=[country, asn]) as reader:
            self.assertEqual(eta_geoip.lookup_asn_number("8.8.8.8"), 15169)
            self.assertEqual(eta_geoip.lookup_asn_number("8.8.8.8"), 15169)
            self.assertIsNone(eta_geoip.lookup_asn_number("10.0.0.1"))
            self.assertEqual(reader.call_count, 2)

    def test_missing_databases_warn_and_remain_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = {"ETA_GEOIP_COUNTRY_DB": f"{directory}/missing-country",
                     "ETA_GEOIP_ASN_DB": f"{directory}/missing-asn"}
            with patch.dict(os.environ, paths), self.assertLogs("eta-hunter.geoip", level="WARNING") as logs:
                self.assertEqual(eta_geoip.lookup_destination("8.8.8.8"), (None, None))
                self.assertEqual(len(logs.output), 2)

    def test_real_databases_offline_when_installed(self):
        paths = [eta_geoip.DATA_DIR / "dbip-country-lite.mmdb", eta_geoip.DATA_DIR / "dbip-asn-lite.mmdb"]
        if not all(path.exists() for path in paths):
            self.skipTest("DB-IP Lite databases are not installed")
        with patch.dict(os.environ, {"ETA_GEOIP_COUNTRY_DB": str(paths[0]),
                                     "ETA_GEOIP_ASN_DB": str(paths[1])}):
            country, asn = eta_geoip.lookup_destination("8.8.8.8")
            self.assertTrue(country)
            self.assertTrue(asn)

    def test_ingestion_replay_and_model_facts(self):
        now = utc_now()
        point = MetadataRecord(
            record_id="one", src_ip="10.0.0.1", dst_ip="8.8.8.8", dst_port=443,
            protocol="HTTPS", started_at=now - timedelta(minutes=2),
            ended_at=now - timedelta(minutes=1), tx_bytes=10, rx_bytes=5, dst_asn=123,
            dst_country="forged", dst_asn_name="forged", dst_geoip_source="DB-IP Lite (offline)",
        )
        batch = MetadataBatch(exporter_id="test", source_kind="demo", counter_mode="delta", records=[point])
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.sqlite"))
            with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(
                    ip, "United States", 100, "Google LLC")):
                self.assertEqual(store.ingest(batch)["accepted"], 1)
            with patch("eta_engine.lookup_endpoint", side_effect=lambda ip: self.mock_endpoint(
                    ip, "Canada", 200, "Changed")):
                self.assertEqual(store.ingest(batch)["duplicates"], 1)
                with self.assertRaises(IngestConflict):
                    store.ingest(batch.model_copy(update={"records": [point.model_copy(update={"tx_bytes": 11})]}))
                analysis = analyze(store, point.src_ip, "demo", now - timedelta(hours=1), now)
            saved = analysis.evidence[0].record
            self.assertEqual((saved.dst_country, saved.dst_asn_name, saved.dst_asn),
                             ("United States", "Google LLC", 123))
            self.assertEqual(analysis.combined_facts[0]["dst_geoip_source"], "DB-IP Lite (offline)")
            facts = {fact.metric: fact.value for fact in build_facts(analysis)}
            self.assertEqual(facts["dst_country"], "United States")
            self.assertEqual(facts["dst_asn_name"], "Google LLC")

    def test_analysis_does_not_lookup_geoip_on_request_path(self):
        now = utc_now()
        point = MetadataRecord(
            record_id="one", src_ip="10.0.0.1", dst_ip="8.8.8.8", dst_port=443,
            protocol="HTTPS", started_at=now - timedelta(seconds=30),
            ended_at=now - timedelta(seconds=1), tx_bytes=10, rx_bytes=5,
        )
        current = StoredFlow(evidence_id="1", exporter_id="amx-assumed:1",
                             source_kind="live", record=point, serialized_bytes=1)
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.sqlite"))
            with patch("eta_engine.live_scope", return_value=None), \
                    patch("eta_engine.lookup_endpoint", side_effect=AssertionError("analysis must not lookup")):
                result = analyze(store, point.src_ip, "live", now - timedelta(minutes=1), now,
                                 current_flows=[current])
            self.assertIsNone(result.combined_facts[0]["dst_asn_name"])
            self.assertIsNone(result.evidence[0].record.dst_country)


if __name__ == "__main__":
    unittest.main()
