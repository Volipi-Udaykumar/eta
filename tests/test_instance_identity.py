import json
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from eta_engine import MetadataBatch, MetadataRecord, Store, analyze, utc_now
from eta_identity import (
    DEFAULT_METADATA_PATH,
    InstanceMetadata,
    load_mock_identity_fixture,
    resolve_endpoint,
)
from eta_service import HunterService


class InstanceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.now = utc_now().replace(microsecond=0)
        self.config_path = Path(self.directory.name) / "instance_metadata.json"
        self.store = Store(str(Path(self.directory.name) / "eta.sqlite3"))
        self.write_config()

    def mapping(self, mapping_id, address, instance_id, instance_name, *, valid_from=None, valid_to=None):
        observed = self.now - timedelta(days=1)
        return {
            "mapping_id": mapping_id,
            "address": address,
            "instance_id": instance_id,
            "instance_name": instance_name,
            "observed_at": observed.isoformat(),
            "valid_from": (valid_from or observed).isoformat(),
            "valid_to": valid_to.isoformat() if valid_to else None,
        }

    def write_config(self, mappings=None, fixtures=True):
        mock_fixtures = [{
            "mock_flow_id": "send-demo:primary:anomalous",
            "src_ip": "10.0.5.50",
            "dst_ip": "198.51.100.40",
            "src_instance_id": "SIM-ETA-DEMO-SOURCE-1",
            "src_instance_name": "Simulated primary demo source",
            "dst_instance_id": "SIM-ETA-DEMO-DESTINATION-2",
            "dst_instance_name": "Simulated demo destination 2",
        }] if fixtures else []
        content = {
            "version": 1,
            "configured_mappings": mappings if mappings is not None else [
                self.mapping(
                    "docker-current", "10.0.1.87",
                    "6e71f711-a9b9-4bda-9fb2-c12c23a21153",
                    "ubuntu-docker-uday-do-not-delete",
                ),
                self.mapping(
                    "victim-current", "10.0.1.254",
                    "2164508e-41f4-41f9-9863-a8468c496b3b",
                    "ubuntu-victim-uday-do-not-delete",
                ),
            ],
            "mock_fixtures": mock_fixtures,
        }
        self.config_path.write_text(json.dumps(content), encoding="utf-8")

    def record(self, record_id="flow", src_ip="10.0.1.87", dst_ip="10.0.1.254", **changes):
        return MetadataRecord(
            record_id=record_id,
            src_ip=src_ip,
            src_port=44000,
            dst_ip=dst_ip,
            dst_port=443,
            protocol="TLS 1.3",
            tls_version="TLS 1.3",
            started_at=self.now - timedelta(seconds=2),
            ended_at=self.now - timedelta(seconds=1),
            tx_bytes=100,
            rx_bytes=200,
            **changes,
        )

    def batch(self, record, source_kind="live"):
        return MetadataBatch(
            exporter_id="test-exporter", source_kind=source_kind, counter_mode="delta", records=[record],
        )

    def test_live_ingestion_resolves_both_endpoints_and_serializes_context(self):
        point = self.record()
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(self.config_path)}, clear=True):
            self.store.ingest(self.batch(point))
            flows = self.store.flows(
                point.src_ip, "live", self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            )
            self.assertEqual(len(flows), 1)
            saved = flows[0].record
            self.assertEqual(saved.src_instance_id, "6e71f711-a9b9-4bda-9fb2-c12c23a21153")
            self.assertEqual(saved.src_instance_name, "ubuntu-docker-uday-do-not-delete")
            self.assertEqual(saved.src_instance_source, "configured_mapping")
            self.assertEqual(saved.src_instance_status, "resolved")
            self.assertEqual(saved.dst_instance_id, "2164508e-41f4-41f9-9863-a8468c496b3b")
            self.assertEqual(saved.dst_instance_name, "ubuntu-victim-uday-do-not-delete")
            self.assertEqual(saved.dst_instance_status, "resolved")
            context = analyze(
                self.store, point.src_ip, "live",
                self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            ).combined_facts[0]["identity_context"]
        self.assertEqual(context["record_source"]["record_status"], "live")
        self.assertEqual(context["record_source"]["data_source"], "live")
        self.assertEqual(context["flow_tuple"]["src_port"], 44000)
        self.assertEqual(context["flow_tuple"]["dst_ip"], point.dst_ip)
        self.assertEqual(context["source"]["instance_id"]["value"], saved.src_instance_id)
        self.assertEqual(context["source"]["instance_id"]["source"], "configured_mapping")
        self.assertEqual(context["source"]["instance_name"]["status"], "configured")
        self.assertIsNone(context["simulated_identity_context"])

    def test_unmapped_addresses_remain_unresolved_and_live_identity_cannot_be_submitted(self):
        point = self.record(dst_ip="203.0.113.77")
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(self.config_path)}, clear=True):
            self.store.ingest(self.batch(point))
            saved = self.store.flows(
                point.src_ip, "live", self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            )[0].record
        self.assertEqual(saved.dst_instance_status, "unresolved")
        self.assertIsNone(saved.dst_instance_id)
        self.assertIsNone(saved.dst_instance_name)
        with self.assertRaisesRegex(ValueError, "identity"):
            MetadataBatch(
                exporter_id="untrusted", source_kind="live", counter_mode="delta",
                records=[point.model_copy(update={
                    "src_instance_id": "forged-id", "src_instance_name": "guessed-name",
                })],
            )

    def test_missing_mapping_file_is_explicitly_unavailable(self):
        missing_path = Path(self.directory.name) / "missing.json"
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(missing_path)}, clear=True):
            self.store.ingest(self.batch(self.record()))
            saved = self.store.flows(
                "10.0.1.87", "live", self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            )[0].record
        self.assertEqual(saved.src_instance_status, "mapping_unavailable")
        self.assertEqual(saved.dst_instance_status, "mapping_unavailable")
        self.assertIsNone(saved.src_instance_name)
        self.assertIsNone(saved.dst_instance_id)

    def test_ip_reuse_and_overlapping_mapping_are_time_bounded(self):
        split = self.now - timedelta(hours=1)
        old = self.mapping(
            "old", "10.0.0.7", "11111111-1111-4111-8111-111111111111",
            "previous-instance", valid_from=self.now - timedelta(days=2), valid_to=split,
        )
        new = self.mapping(
            "new", "10.0.0.7", "22222222-2222-4222-8222-222222222222",
            "current-instance", valid_from=split,
        )
        metadata = InstanceMetadata.model_validate({
            "version": 1, "configured_mappings": [old, new], "mock_fixtures": [],
        })
        old_identity = resolve_endpoint(
            "10.0.0.7", split - timedelta(minutes=1), split - timedelta(seconds=1), metadata,
        )
        new_identity = resolve_endpoint(
            "10.0.0.7", split, split + timedelta(seconds=1), metadata,
        )
        crossing = resolve_endpoint(
            "10.0.0.7", split - timedelta(seconds=1), split + timedelta(seconds=1), metadata,
        )
        self.assertEqual(old_identity["instance_id"], old["instance_id"])
        self.assertEqual(new_identity["instance_id"], new["instance_id"])
        self.assertEqual(crossing["instance_status"], "unresolved")

        overlapping = InstanceMetadata.model_validate({
            "version": 1, "configured_mappings": [old, {
                **new, "valid_from": (split - timedelta(minutes=1)).isoformat(),
            }], "mock_fixtures": [],
        })
        ambiguous = resolve_endpoint(
            "10.0.0.7", split - timedelta(seconds=30), split - timedelta(seconds=10), overlapping,
        )
        self.assertEqual(ambiguous["instance_status"], "ambiguous")
        self.assertIsNone(ambiguous["instance_id"])

    def test_duplicate_replay_does_not_backfill_old_identity(self):
        point = self.record(record_id="before-map")
        self.write_config(mappings=[], fixtures=False)
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(self.config_path)}, clear=True):
            self.store.ingest(self.batch(point))
            self.write_config()
            self.store.ingest(self.batch(point))
            saved = self.store.flows(
                point.src_ip, "live", self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            )[0].record
        self.assertEqual(saved.src_instance_status, "unresolved")
        self.assertIsNone(saved.src_instance_id)

    def test_mock_fixture_is_deterministic_and_never_changes_live_scoring(self):
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(self.config_path)}, clear=True):
            overlay = load_mock_identity_fixture(
                "send-demo:primary:anomalous", "10.0.5.50", "198.51.100.40",
            )
            repeated = load_mock_identity_fixture(
                "send-demo:primary:anomalous", "10.0.5.50", "198.51.100.40",
            )
            self.assertEqual(overlay, repeated)
            self.assertIsNone(load_mock_identity_fixture(
                "send-demo:primary:anomalous", "10.0.5.50", "192.0.2.10",
            ))
            simulated_record = self.record(
                record_id="demo-flow", src_ip="10.0.5.50", dst_ip="198.51.100.40",
                simulated_enrichment=overlay,
            )
            with self.assertRaisesRegex(ValueError, "cannot be ingested as live"):
                self.batch(simulated_record, "live")
            self.store.ingest(self.batch(simulated_record, "demo"))
            flow = self.store.flows(
                simulated_record.src_ip, "demo",
                self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            )[0]
            with_overlay = analyze(
                self.store, simulated_record.src_ip, "demo",
                self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
            ).combined_facts[0]
            without_overlay = analyze(
                self.store, simulated_record.src_ip, "demo",
                self.now - timedelta(minutes=1), self.now + timedelta(seconds=1),
                current_flows=[flow.model_copy(update={
                    "record": flow.record.model_copy(update={"simulated_enrichment": None}),
                })],
            ).combined_facts[0]
        self.assertTrue(overlay["is_simulated"])
        self.assertEqual(overlay["data_source"], "mock")
        self.assertTrue(overlay["src_instance_id"].startswith("SIM-"))
        self.assertEqual(flow.record.src_instance_status, "unresolved")
        self.assertIsNone(flow.record.src_instance_id)
        self.assertEqual(with_overlay["flags"], without_overlay["flags"])
        self.assertEqual(with_overlay["severity"], without_overlay["severity"])
        self.assertEqual(
            with_overlay["behavioral_deviation_metrics"],
            without_overlay["behavioral_deviation_metrics"],
        )
        self.assertEqual(
            with_overlay["identity_context"]["simulated_identity_context"]["data_source"], "mock",
        )

    def test_demo_sender_uses_only_stable_mock_flow_fixtures(self):
        from examples.send_demo import original_records

        with patch.dict(os.environ, {}, clear=True):
            records = original_records(self.now)
        batch = MetadataBatch(
            exporter_id="synthetic-hackathon-demo", source_kind="demo",
            counter_mode="delta", records=records,
        )
        fixture_ids = {
            record.simulated_enrichment.mock_flow_id for record in batch.records
            if record.simulated_enrichment is not None
        }
        self.assertEqual(len(batch.records), 12)
        self.assertEqual(fixture_ids, {
            "send-demo:primary:anomalous",
            "send-demo:primary:baseline",
            "send-demo:secondary:baseline",
        })
        self.assertTrue(all(
            record.simulated_enrichment is not None
            and record.simulated_enrichment.is_simulated
            and record.simulated_enrichment.data_source == "mock"
            for record in batch.records
        ))

    def test_inventory_serializes_live_and_demo_identity_separately(self):
        live = self.record(record_id="live")
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(self.config_path)}, clear=True):
            fixture = load_mock_identity_fixture(
                "send-demo:primary:anomalous", "10.0.5.50", "198.51.100.40",
            )
        demo = self.record(
            record_id="demo", src_ip="10.0.5.50", dst_ip="198.51.100.40",
            simulated_enrichment=fixture,
        )
        with patch.dict(os.environ, {"ETA_INSTANCE_METADATA_FILE": str(self.config_path)}, clear=True):
            self.store.ingest(self.batch(live))
            self.store.ingest(self.batch(demo, "demo"))
            service = HunterService(self.store.path)
            from ui.main import app

            with patch("ui.main.get_service", return_value=service), \
                    patch("ui.main.utc_now", return_value=self.now + timedelta(seconds=1)), \
                    patch.dict(os.environ, {
                        "ETA_API_TOKEN": "test-token",
                        "ETA_INSTANCE_METADATA_FILE": str(self.config_path),
                    }, clear=True):
                client = TestClient(app)
                headers = {"Authorization": "Bearer test-token"}
                live_body = client.get("/api/inventory?source_kind=live", headers=headers).json()
                demo_body = client.get("/api/inventory?source_kind=demo", headers=headers).json()
        live_flow = live_body["flow_records"][0]
        self.assertEqual(live_flow["source_kind"], "live")
        self.assertEqual(live_flow["source_identity"]["status"], "resolved")
        self.assertEqual(live_flow["source_identity"]["source"], "configured_mapping")
        self.assertIsNone(live_flow["simulated_enrichment"])
        demo_flow = demo_body["flow_records"][0]
        self.assertEqual(demo_flow["source_kind"], "demo")
        self.assertEqual(demo_flow["source_identity"]["status"], "unresolved")
        self.assertTrue(demo_flow["simulated_enrichment"]["is_simulated"])
        self.assertEqual(demo_flow["simulated_enrichment"]["data_source"], "mock")

    def test_default_mapping_matches_documented_current_openstack_inventory(self):
        content = InstanceMetadata.model_validate_json(DEFAULT_METADATA_PATH.read_text(encoding="utf-8"))
        mappings = {mapping.address: mapping for mapping in content.configured_mappings}
        self.assertEqual(
            str(mappings["10.0.1.87"].instance_id), "6e71f711-a9b9-4bda-9fb2-c12c23a21153",
        )
        self.assertEqual(mappings["10.0.1.87"].instance_name, "ubuntu-docker-uday-do-not-delete")
        self.assertEqual(
            str(mappings["10.0.1.254"].instance_id), "2164508e-41f4-41f9-9863-a8468c496b3b",
        )
        self.assertEqual(mappings["10.0.1.254"].instance_name, "ubuntu-victim-uday-do-not-delete")
        self.assertEqual(mappings["10.0.1.87"].observed_at_precision, "date")
        self.assertEqual(mappings["10.0.1.87"].validity_precision, "date")

    def test_captured_amx_schema_does_not_supply_endpoint_identity(self):
        from amx_processor import normalize_record

        start = self.now - timedelta(minutes=1)
        end = self.now - timedelta(seconds=30)
        payload = {
            "ts": "redacted", "generator": "redacted", "cef_ver": "0",
            "vendor": "redacted", "product": "redacted", "version": "redacted",
            "event_class": "4", "event_name": "redacted", "severity": "6",
            "tcp_flags": "16", "src_ip": "10.0.1.87", "dst_ip": "10.0.1.254",
            "protocol": "6", "src_port": "47918", "dst_port": "443",
            "src_bytes": "1512", "dst_bytes": "0", "src_packets": "28",
            "dst_packets": "0", "start_time": start.strftime("%Y:%m:%d %H:%M:%S.%f"),
            "end_time": end.strftime("%Y:%m:%d %H:%M:%S.%f"),
            "app_name": "Classification-unknown", "id": "11179920660006699009",
            "seq_num": "892528",
        }
        record = normalize_record(json.dumps(payload).encode("utf-8"))
        self.assertIsNone(record.src_instance_id)
        self.assertIsNone(record.src_instance_name)
        self.assertIsNone(record.dst_instance_id)
        self.assertIsNone(record.dst_instance_name)
        self.assertEqual(record.src_instance_status, "unresolved")
        self.assertEqual(record.dst_instance_status, "unresolved")

    def test_ui_labels_and_existing_refresh_are_present(self):
        html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("SIMULATED", html)
        self.assertNotIn('<option value="demo"', html)
        self.assertIn("JA3 / JA3S / TCP RTT", html)
        self.assertNotIn("apiFetch('/api/local/flows?limit=200')", html)
        self.assertIn("NOT EVALUATED", html)
        self.assertIn("Metadata API: connected", html)
        self.assertNotIn("Platform Controls", html)
        self.assertNotIn("api-token", html)
        self.assertNotIn("source-kind", html)
        self.assertNotIn("time-window", html)
        self.assertIn("loadInventory();", html)
        self.assertIn("Collector poll:", html)
        self.assertIn("Last live receipt:", html)
        self.assertIn("SAMPLE · NOT EVALUATED; not window-bounded", html)
        self.assertIn("No partial window results returned", html)
        self.assertNotIn("localStorage", html)
        self.assertNotIn("sessionStorage", html)
        self.assertIn("identity.source", html)
        self.assertIn("Unknown instance · unresolved", html)
        self.assertIn("setInterval(() =>", html)
        self.assertIn("decryptTarget", html)


if __name__ == "__main__":
    unittest.main()
