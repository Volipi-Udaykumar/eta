import os
import tempfile
import unittest
from pathlib import Path
from datetime import timedelta
from uuid import uuid4
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient
from scapy.all import Ether, IP, Raw, UDP

from fm_precryption_service import FMTransportError, GigamonLivePrecryption
from eta_capture import CaptureStore
from eta_engine import utc_now
from ui.main import app


class LivePrecryptionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        captures = CaptureStore(str(Path(directory.name) / "captures.sqlite3"))
        storage = patch("ui.main.get_capture_store", return_value=captures)
        storage.start()
        self.addCleanup(storage.stop)

    def test_fm_contract_verifies_ca_and_rejects_redirects(self):
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / "fm-ca.pem"
            ca.write_text("test-only-certificate-placeholder")
            with patch("fm_precryption_service.requests.Session") as factory:
                session = factory.return_value
                session.post.return_value = Mock(status_code=200)
                session.post.return_value.json.return_value = {"token": "fm-token"}
                service = GigamonLivePrecryption()
                service.authenticate("fm.example.test", "user", "password", str(ca))
                service.deploy_ebpf_profile("172.20.0.3")
                args, kwargs = session.post.call_args
                self.assertEqual(args[0], "https://fm.example.test/api/v1.3/maps/precryption")
                self.assertEqual(kwargs["verify"], str(ca.resolve()))
                self.assertFalse(kwargs["allow_redirects"])
                self.assertEqual(kwargs["headers"]["Authorization"], "Bearer fm-token")
                self.assertEqual(kwargs["json"], {
                    "alias": "eta_precrypt_172.20.0.3", "target_ip": "172.20.0.3",
                    "action": "extract_plaintext",
                })
                session.post.return_value.status_code = 302
                with self.assertRaises(FMTransportError):
                    service.deploy_ebpf_profile("172.20.0.3")
                service.close()
                session.close.assert_called_once()

    def test_fixture_bypasses_capture_and_remains_simulated(self):
        service = GigamonLivePrecryption()
        self.addCleanup(service.close)
        with patch("fm_precryption_service.sniff.sniff") as capture:
            result = service.capture_live_plaintext("172.20.0.3")
        capture.assert_not_called()
        self.assertTrue(result["simulation"])
        self.assertFalse(result["attribution_verified"])
        self.assertEqual(result["pid"], 4012)
        self.assertIn("shadow_hash_dump_start...", result["plaintext"])

    def test_target_confirmation_uses_only_configured_readonly_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / "ca.pem"
            ca.write_text("test")
            with patch("fm_precryption_service.requests.Session") as factory:
                session = factory.return_value
                session.post.return_value = Mock(status_code=200)
                session.post.return_value.json.return_value = {"token": "test"}
                service = GigamonLivePrecryption()
                service.authenticate("fm.example.test", "test", "test", str(ca))
                with patch.dict(os.environ, {"FM_TARGET_INVENTORY_PATH": ""}):
                    with self.assertRaises(FMTransportError):
                        service.confirm_target("192.0.2.1")
                session.get.assert_not_called()
                with patch.dict(os.environ, {"FM_TARGET_INVENTORY_PATH": "/owner-verified-inventory"}):
                    session.get.return_value = Mock(status_code=200)
                    session.get.return_value.json.return_value = {"targets": [{"ip_address": "192.0.2.1"}]}
                    self.assertTrue(service.confirm_target("192.0.2.1"))
                    self.assertFalse(service.confirm_target("192.0.2.2"))
                    session.get.return_value.json.return_value = {"targets": [
                        {"ip_address": "192.0.2.1"}, {"ip_address": "192.0.2.1"},
                    ]}
                    self.assertFalse(service.confirm_target("192.0.2.1"))
                self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
                self.assertEqual(session.get.call_args.kwargs["verify"], str(ca.resolve()))
                service.close()

    def test_experimental_capture_rejects_other_exporters(self):
        service = GigamonLivePrecryption()
        self.addCleanup(service.close)
        payload = b"\x08" + b"\x00" * 7 + b"\x00\x14" + (1234).to_bytes(4, "big") + b"GET / HTTP/1.1\r\n"
        wrong = Ether() / IP(src="192.0.2.9") / UDP(dport=4789) / Raw(payload)
        matching = Ether() / IP(src="192.0.2.1") / UDP(dport=4789) / Raw(payload)
        with patch("fm_precryption_service.sniff.get_if_list", return_value=["en0"]), \
                patch("fm_precryption_service.sniff.sniff") as capture:
            capture.side_effect = lambda **kwargs: kwargs["prn"](wrong)
            with self.assertRaises(TimeoutError):
                service.capture_live_plaintext("192.0.2.1")
            capture.side_effect = lambda **kwargs: kwargs["prn"](matching)
            result = service.capture_live_plaintext("192.0.2.1")
        self.assertFalse(result["simulation"])
        self.assertFalse(result["attribution_verified"])
        self.assertEqual(result["pid"], 1234)
        self.assertEqual(result["plaintext"], "GET / HTTP/1.1\r\n")
        self.assertIsNone(service.parse_experimental_export(payload[:-18]))

    def test_live_route_errors_do_not_fall_back_to_fixtures(self):
        config = {
            "ETA_API_TOKEN": "api-token", "FM_HOST": "fm.example.test",
            "FM_USERNAME": "user", "FM_PASSWORD": "password", "FM_CA_CERT_PATH": "/test/ca.pem",
            "ETA_READ_ONLY": "false", "ETA_PRECRYPT_LIVE_TOKEN": "live-token",
            "CAPTURE_INTERFACE": "test-interface",
            "FM_TARGET_INVENTORY_PATH": "/owner-verified-inventory",
        }
        headers = {"Authorization": "Bearer api-token"}
        report_id = str(uuid4())
        now = utc_now()
        request = {
            "ip_address": "192.0.2.1", "auth_token": "live-token", "report_id": report_id,
            "as_of": now.isoformat(),
            "confirmation": {"confirmed": True, "ip_address": "192.0.2.1", "report_id": report_id},
        }
        prior = {"source_kind": "live", "window_start": (now - timedelta(minutes=15)).isoformat(),
                 "window_end": now.isoformat()}
        with patch.dict(os.environ, config, clear=True), \
                patch("ui.main.prior_stage_report", return_value=prior), \
                patch("ui.main.GigamonLivePrecryption") as factory:
            client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
            factory.return_value.confirm_target.return_value = True
            factory.return_value.capture_live_plaintext.side_effect = TimeoutError("Capture timed out.")
            self.assertEqual(client.post("/api/precrypt", headers=headers, json=request).status_code, 404)
            factory.return_value.authenticate.side_effect = FMTransportError("FM rejected request.")
            self.assertEqual(client.post("/api/precrypt", headers=headers, json=request).status_code, 502)
            factory.return_value.close.assert_called()
        with patch.dict(os.environ, {"ETA_API_TOKEN": "api-token", "ETA_READ_ONLY": "false"}, clear=True):
            self.assertEqual(TestClient(app).post("/api/precrypt", headers=headers, json=request).status_code, 503)


if __name__ == "__main__":
    unittest.main()
