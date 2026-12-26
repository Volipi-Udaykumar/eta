import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.layers.vxlan import VXLAN

from eta_decrypt import analyze_vault_capture, decrypt_flow
from eta_engine import Store, utc_now
from eta_engine import PLAYBOOKS
from eta_prediction import DecryptExplanation
from evidence_vault import EvidenceVault
from plaintext_collector import collect_plaintext, reassemble
from uctv_demo_client import DemoConfig, DemoFlow, UctvDemoClient
from uctv_rest_client import UctvConfig, UctvRestClient
from ui.main import app


class DecryptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(str(Path(self.temp.name) / "eta.sqlite3"))
        self.vault = EvidenceVault(self.store, str(Path(self.temp.name) / "vault"))
        self.flow = DemoFlow(flow_id="flow-1", src_ip="192.0.2.1", dst_ip="192.0.2.2",
                             src_port=23456, dst_port=443)
        self.config = DemoConfig("live", "https://agent.invalid", True, "192.0.2.3",
                                 "lo", 1, False, "")
        self.fact = {"evidence_id": "flow-1", "detection_status": "EVALUATED",
                     "evidence_confidence_score": 0.8, "severity": "HIGH",
                     "flags": {"beaconing": True}, "behavioral_deviation_metrics": {}}
        self.prior = {"source_kind": "demo", "window_start": utc_now().isoformat(),
                      "window_end": utc_now().isoformat(), "result": {
                          "detection_status": "EVALUATED", "severity": "HIGH"}}
        self.record = self.flow.model_dump(exclude={"flow_id"})
        self.record["application"] = "https"
        self.rest_client = UctvRestClient(UctvConfig())
        self.addCleanup(self.rest_client.close)
        client_patch = patch("eta_decrypt.get_uctv_client", return_value=self.rest_client)
        client_patch.start()
        self.addCleanup(client_patch.stop)

    def test_agent_body_delete_and_proxy(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(200, json=[])

        client = UctvDemoClient(self.config)
        client.http.close()
        client.http = httpx.Client(transport=httpx.MockTransport(respond))
        self.addCleanup(client.close)
        client.enable_flow(self.flow)
        client.disable_flow(self.flow.flow_id)
        client.list_flows()
        self.assertEqual(json.loads(requests[0].content), {
            "flowId": "flow-1", "srcIp": "192.0.2.1", "dstIp": "192.0.2.2",
            "srcPort": 23456, "dstPort": 443, "protocol": "TCP", "collectorIp": "192.0.2.3",
        })
        self.assertEqual(requests[1].method, "DELETE")
        self.assertEqual(requests[1].url.params["flowId"], "flow-1")
        with patch.dict(os.environ, {
            "DEMO_MODE": "live", "AGENT_DEMO_BASE": "https://controller.invalid",
            "COLLECTOR_IP": "192.0.2.3", "COLLECTOR_IFACE": "lo",
            "CONTROLLER_PROXY": "true", "AGENT_DEMO_AGENT_IP": "192.0.2.1",
        }):
            proxy = UctvDemoClient(DemoConfig.from_env())
            self.assertEqual(proxy.path, "/demo/agents/192.0.2.1/precryption/flow")
            proxy.close()

    def test_cleanup_on_enable_failure_and_collector_failure(self):
        for fail_enable in (True, False):
            client = Mock()
            client.config = UctvConfig(mode="live")
            if fail_enable:
                client.enable_flow.side_effect = RuntimeError("enable failed")

            def collect(flow, config, enable, **kwargs):
                enable()
                raise RuntimeError("collector failed")

            with patch("eta_decrypt.get_uctv_client", return_value=client), \
                    patch("eta_decrypt.collect_plaintext", side_effect=collect):
                with self.assertRaises(RuntimeError):
                    decrypt_flow(self.record, self.fact, self.prior, "flow-1", "owner",
                                 self.vault, Mock())
            client.disable_flow.assert_called_once_with("flow-1")
            client.close.assert_not_called()

    def test_vault_metadata_only_tamper_and_owner(self):
        capture = self.vault.save("flow-1", "owner", b"private-payload", {}, utc_now().isoformat())
        self.assertTrue(self.vault.verify(capture, "owner")["verified"])
        self.assertIsNone(self.vault.verify(capture, "other"))
        with self.store.connect() as db:
            row = dict(db.execute("SELECT * FROM captures").fetchone())
        self.assertNotIn("private-payload", json.dumps(row))
        self.assertEqual((self.vault.directory / capture).stat().st_mode & 0o777, 0o600)
        (self.vault.directory / capture).write_bytes(b"tampered")
        self.assertFalse(self.vault.verify(capture, "owner")["verified"])
        with self.assertRaisesRegex(ValueError, "hash"):
            self.vault.load(capture, "owner")

    def test_abstain_skips_llm_on_timeout_or_low_score(self):
        for payload, score in [(b"", 0.8), (b"HTTP evidence", 0.2)]:
            context = {"fact": {**self.fact, "evidence_confidence_score": score}}
            capture = self.vault.save("flow-1", "owner", payload, {
                **context, "simulation": False, "prior": self.prior,
            }, utc_now().isoformat())
            with patch("eta_decrypt.explain_capture") as llm:
                result = analyze_vault_capture(self.vault, capture, "owner")
            self.assertEqual(result["verdict"], "ABSTAIN")
            llm.assert_not_called()

    def test_mock_no_http_and_redacted_response(self):
        with patch.dict(os.environ, {"DEMO_MODE": "mock"}), \
                patch("requests.Session.request") as request, \
                patch("eta_decrypt.explain_capture", return_value={
                    "detection_status": "EVALUATED", "severity": "HIGH", "reply": "Synthetic review",
                    "assessment": {"explanation": "Review synthetic evidence",
                                   "verdict": "SUSPICIOUS", "severity": "HIGH",
                                   "evidence_quotes": ["Authorization: [REDACTED]"]},
                }):
            result = decrypt_flow(self.record, self.fact, self.prior, "flow-1", "owner",
                                  self.vault, Mock())
        request.assert_not_called()
        self.assertTrue(result["simulation"])
        self.assertNotIn("plaintext_payload", result)
        self.assertTrue(self.vault.verify(result["capture_id"], "owner")["verified"])

    def test_unflagged_route_and_authenticated_verify(self):
        with self.store.connect() as db:
            db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                "flow-1", "test", "demo", self.flow.src_ip, utc_now().isoformat(),
                utc_now().isoformat(), json.dumps(self.record), 1,
            ))
        service = SimpleNamespace(store=self.store)
        client = TestClient(app)
        principal = hashlib.sha256(b"test-token").hexdigest()
        capture = self.vault.save("flow-1", principal, b"payload", {}, utc_now().isoformat())
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-token"}), \
                patch("ui.main.get_service", return_value=service), \
                patch("ui.main.get_evidence_vault", return_value=self.vault), \
                patch("ui.main.snapshot", return_value=SimpleNamespace(combined_facts=[
                    {**self.fact, "flags": {"beaconing": False}},
                ])), patch("ui.main.decrypt_flow") as decrypt:
            headers = {"Authorization": "Bearer test-token"}
            self.assertEqual(client.post("/api/flows/flow-1/decrypt", headers=headers).status_code, 409)
            decrypt.assert_not_called()
            response = client.get(f"/api/captures/{capture}/verify", headers=headers)
            self.assertTrue(response.json()["verified"])
            self.assertNotIn("payload", response.text)
            self.assertEqual(client.get(f"/api/captures/{capture}/verify").status_code, 401)

    def test_mock_route_vault_and_capture_chat_use_existing_pipeline(self):
        with self.store.connect() as db:
            db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                "flow-1", "test", "demo", self.flow.src_ip, utc_now().isoformat(),
                utc_now().isoformat(), json.dumps(self.record), 1,
            ))
        chain = Mock()
        chain.invoke.return_value = DecryptExplanation(
            verdict="SUSPICIOUS", severity="MEDIUM",
            explanation="Synthetic HTTP request; no script execution is established.",
            remediation=["Review authorized endpoint logs."], evidence_ids=["E4"],
            cited_playbook_ids=[PLAYBOOKS[0].id],
        )
        headers = {"Authorization": "Bearer test-token"}
        service = SimpleNamespace(store=self.store)
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-token", "DEMO_MODE": "mock"}), \
                patch("ui.main.get_service", return_value=service), \
                patch("ui.main.get_evidence_vault", return_value=self.vault), \
                patch("ui.main.get_capture_store", return_value=SimpleNamespace(get=lambda *_: None)), \
                patch("ui.main.snapshot", return_value=SimpleNamespace(combined_facts=[self.fact])), \
                patch("eta_prediction.verification_chain", return_value=chain), \
                patch("eta_prediction.retrieve_evidence_playbooks", return_value=PLAYBOOKS[:2]), \
                patch("requests.Session.request") as agent_request:
            client = TestClient(app)
            response = client.post("/api/flows/flow-1/decrypt", headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            result = response.json()
            self.assertEqual(result["verdict"], "SUSPICIOUS")
            self.assertEqual(result["stage1_detection_status"], "EVALUATED")
            self.assertEqual(result["severity"], "MEDIUM")
            self.assertNotIn("synthetic-demo-token", response.text)
            self.assertNotIn("plaintext_payload", response.text)
            identifier = result["capture_id"]
            report = self.store.report(result["report_id"], report_type="triage")
            self.assertEqual(report["origin"], "stage2")
            chat = client.post("/api/chat", headers=headers, json={
                "message": "Explain this capture", "selected_ip": self.flow.src_ip,
                "source_kind": "demo", "use_llm": True, "capture_id": identifier,
            })
            self.assertEqual(chat.status_code, 200, chat.text)
            self.assertEqual(chat.json()["capture_id"], identifier)
            self.assertEqual(chain.invoke.call_count, 2)
            context = json.loads(chain.invoke.call_args.args[0]["context"])
            self.assertNotIn("synthetic-demo-token", context["capture"]["plaintext"])
            agent_request.assert_not_called()

    def test_tcp_reassembly_retransmissions_wrap_gaps_and_conflicts(self):
        self.assertEqual(reassemble([(13, b"def"), (10, b"abc"), (11, b"bc")]), b"abcdef")
        self.assertEqual(reassemble([(2**32 - 2, b"ab"), (0, b"cd")]), b"abcd")
        for segments in [[(10, b"a"), (12, b"c")], [(10, b"ab"), (11, b"x")]]:
            with self.assertRaises(ValueError):
                reassemble(segments)

    def test_vxlan_filters_direction_and_starts_before_enable(self):
        sniffer = Mock()
        sniffer.running = True

        def construct(**kwargs):
            def start():
                kwargs["started_callback"]()
            sniffer.start.side_effect = start

            def join(timeout=None):
                for src, dst, sport, dport, seq, body in [
                    ("192.0.2.1", "192.0.2.2", 23456, 443, 13, b"def"),
                    ("192.0.2.1", "192.0.2.2", 23456, 443, 10, b"abc"),
                    ("192.0.2.2", "192.0.2.1", 443, 23456, 20, b"reply"),
                    ("192.0.2.9", "192.0.2.2", 23456, 443, 10, b"unrelated"),
                ]:
                    packet = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")/IP()/UDP(dport=4789)/VXLAN(flags=8, vni=100)/Ether(
                        src="00:00:00:00:00:01", dst="00:00:00:00:00:02")/IP(
                        src=src, dst=dst)/TCP(sport=sport, dport=dport, seq=seq)/body
                    kwargs["prn"](packet)
                packet[VXLAN].vni = 101
                packet.getlayer(IP, nb=2).src = self.flow.src_ip
                kwargs["prn"](packet)
            sniffer.join.side_effect = join
            return sniffer

        enabled = Mock()
        with patch("plaintext_collector.AsyncSniffer", side_effect=construct):
            result = collect_plaintext(self.flow, self.config, enabled, vni=100)
        enabled.assert_called_once()
        sniffer.stop.assert_called_once()
        self.assertEqual(result.payload, b"abcdef\nreply")

    def test_unknown_source_port_does_not_merge_sessions(self):
        sniffer = Mock(running=True)

        def construct(**kwargs):
            sniffer.start.side_effect = kwargs["started_callback"]

            def join():
                for sport in (23456, 23457):
                    packet = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")/IP()/UDP(
                        dport=4789)/VXLAN(flags=8, vni=100)/Ether(
                            src="00:00:00:00:00:01", dst="00:00:00:00:00:02")/IP(
                                src=self.flow.src_ip, dst=self.flow.dst_ip)/TCP(
                                    sport=sport, dport=443, seq=10)/b"payload"
                    kwargs["prn"](packet)
            sniffer.join.side_effect = join
            return sniffer

        flow = self.flow.model_copy(update={"src_port": None})
        with patch("plaintext_collector.AsyncSniffer", side_effect=construct):
            with self.assertRaisesRegex(ValueError, "Multiple TCP sessions"):
                collect_plaintext(flow, self.config, Mock(), vni=100)


if __name__ == "__main__":
    unittest.main()
