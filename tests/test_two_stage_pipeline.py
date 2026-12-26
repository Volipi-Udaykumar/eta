import hashlib
import json
import os
import tempfile
import unittest
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from uuid import uuid4
from types import SimpleNamespace

from fastapi.testclient import TestClient
from langchain_core.embeddings import Embeddings

from eta_capture import CaptureStore
from eta_engine import PLAYBOOKS, utc_now
from eta_prediction import FleetNarrative, IncidentExplanation, PredictionError, explain_capture, explain_fleet
from eta_rag import PlaybookVectorIndex
from ui.main import app, fleet_context


class TwoStageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "captures.sqlite3"
        self.captures = CaptureStore(str(self.path))
        self.principal = hashlib.sha256(b"test-token").hexdigest()
        self.report_id = str(uuid4())
        now = utc_now()
        self.report = {
            "id": self.report_id, "owner": self.principal, "ip_address": "172.20.0.3",
            "source_kind": "live", "window_start": (now - timedelta(minutes=10)).isoformat(),
            "window_end": now.isoformat(),
            "result": {"stage": 1, "detection_status": "ABSTAIN_INSUFFICIENT_DATA", "severity": "NONE"},
        }
        self.record = {
            "ip_address": "172.20.0.3", "report_id": self.report_id, "source_kind": "live",
            "window_start": self.report["window_start"], "window_end": self.report["window_end"],
            "simulation": True, "source": "hackathon_fixture", "attribution_verified": False,
            "pid": 4012, "plaintext_payload": 'POST / HTTP/1.1\nAuthorization: Bearer secret\n\n{"cmd":"whoami","exfil_data":"sensitive"}',
        }
        self.headers = {"Authorization": "Bearer test-token"}
        self.client = TestClient(app)

    def test_faiss_ranking_and_invalid_embeddings(self):
        embeddings = Mock(spec=Embeddings)
        embeddings.embed_documents.return_value = [
            [1, 0] if book.id == "PB-C2" else [0, 1] for book in PLAYBOOKS
        ]
        embeddings.embed_query.return_value = [1, 0]
        index = PlaybookVectorIndex(embeddings)
        self.assertEqual(index.retrieve("regular callbacks", limit=1)[0].id, "PB-C2")
        embeddings.embed_query.return_value = [float("nan"), 0]
        with self.assertRaises(ValueError):
            index.retrieve("callbacks")

    def test_capture_is_private_scoped_expiring_and_size_bounded(self):
        identifier = self.captures.save(self.principal, self.record)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertIsNone(self.captures.get(identifier, "different-token"))
        self.assertIsNotNone(self.captures.get(identifier, self.principal))
        with patch("eta_capture.utc_now", return_value=utc_now() + timedelta(minutes=16)):
            self.assertIsNone(self.captures.get(identifier, self.principal))
        with self.assertRaises(ValueError):
            self.captures.save(self.principal, {**self.record, "plaintext_payload": "x" * 16385})

    def test_stage_two_preserves_abstention_and_redacts_secrets(self):
        capture = self.captures.get(self.captures.save(self.principal, self.record), self.principal)
        before = deepcopy(self.report)
        chain = Mock()
        chain.invoke.return_value = IncidentExplanation(
            explanation="This simulated demonstration cannot establish a real attack.",
            remediation=["Review endpoint logs."], evidence_ids=["E4"], cited_playbook_ids=["PB-JA3"],
        )
        with patch("eta_prediction.verification_chain", return_value=chain), \
                patch("eta_prediction.retrieve_evidence_playbooks", return_value=PLAYBOOKS[:2]):
            result = explain_capture(capture, self.report)
        self.assertEqual(self.report, before)
        self.assertEqual(result["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
        self.assertEqual(result["verification_status"], "SIMULATED_EVIDENCE")
        context = json.loads(chain.invoke.call_args.args[0]["context"])
        self.assertNotIn("secret", context["capture"]["plaintext"])
        self.assertNotIn("sensitive", context["capture"]["plaintext"])
        self.assertFalse(context["capture"]["attribution_verified"])

    def test_stage_two_rejects_fabricated_evidence_and_playbook_citations(self):
        capture = self.captures.get(self.captures.save(self.principal, self.record), self.principal)
        chain = Mock()
        for fields in [{"evidence_ids": ["E999"]}, {"cited_playbook_ids": ["PB-NOT-RETRIEVED"]}]:
            chain.invoke.return_value = IncidentExplanation(
                explanation="Possible intent.", remediation=["Review logs."],
                **{"evidence_ids": ["E4"], "cited_playbook_ids": ["PB-JA3"], **fields},
            )
            with patch("eta_prediction.verification_chain", return_value=chain), \
                    patch("eta_prediction.retrieve_evidence_playbooks", return_value=PLAYBOOKS[:2]):
                with self.assertRaises(PredictionError):
                    explain_capture(capture, self.report)

    def test_stage_two_selects_commands_only_from_retrieved_playbooks(self):
        capture = self.captures.get(self.captures.save(self.principal, self.record), self.principal)
        chain = Mock()
        explanation = {
            "explanation": "Simulated command string, not execution proof.",
            "remediation": ["Review process ancestry."], "evidence_ids": ["E4"],
            "cited_playbook_ids": ["PB-JA3"], "impact_analysis": "No demonstrated impact.",
        }
        with patch("eta_prediction.verification_chain", return_value=chain), \
                patch("eta_prediction.retrieve_evidence_playbooks", return_value=PLAYBOOKS[:2]) as retrieve:
            chain.invoke.return_value = IncidentExplanation(**explanation, command_ids=["PB-JA3:C1"])
            result = explain_capture(capture, self.report)
            self.assertEqual(result["assessment"]["diagnostic_commands"], ["ss -tpn"])
            self.assertNotIn("sensitive", retrieve.call_args.args[0])
            self.assertIn("whoami", retrieve.call_args.args[0])
            chain.invoke.return_value = IncidentExplanation(**explanation, command_ids=["rm -rf /"])
            with self.assertRaises(PredictionError):
                explain_capture(capture, self.report)

    def test_fleet_totals_count_all_hosts_before_bounding_details(self):
        service = MagicMock()
        service.store.connect.return_value.__enter__.return_value.execute.return_value.fetchall.return_value = [
            {"src_ip": f"192.0.2.{index}"} for index in range(1, 26)
        ]
        analysis = SimpleNamespace(severity="MEDIUM", combined_facts=[{
            "detection_status": "EVALUATED", "flags": {"extreme_behavioral_deviation": True, "ja3_anomaly": True},
        }])
        with patch("ui.main.get_service", return_value=service), \
                patch("ui.main.snapshot", return_value=analysis):
            summary = fleet_context(utc_now(), "demo", 10)
        self.assertEqual(summary["observed_hosts"], 25)
        self.assertEqual(summary["severity_counts"]["MEDIUM"], 25)
        self.assertEqual(summary["affected_host_count"], 25)
        self.assertEqual(len(summary["affected_hosts"]), 20)
        self.assertEqual(summary["host_details_omitted"], 5)

    def test_fleet_route_counts_and_unknown_host_citation_rejection(self):
        summary = {
            "observed_hosts": 3, "affected_host_count": 1, "abstained_flows": 2,
            "severity_counts": {"NONE": 2, "MEDIUM": 1, "HIGH": 0},
            "affected_hosts": [{"ip": "192.0.2.1", "severity": "MEDIUM"}],
            "triggered_indicators": ["ja3_anomaly"], "host_details_omitted": 0,
        }
        chain = Mock()
        chain.invoke.return_value = FleetNarrative(
            explanation="One host requires review; two flows were not assessed.",
            cited_host_ips=["192.0.2.1"], cited_playbook_ids=["PB-JA3"],
        )
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-token", "ETA_READ_ONLY": "false"}), \
                patch("ui.main.fleet_context", return_value=summary), \
                patch("eta_prediction.fleet_chain", return_value=chain), \
                patch("eta_prediction.retrieve_evidence_playbooks", return_value=PLAYBOOKS[:2]):
            response = self.client.post("/api/chat", headers=self.headers, json={
                "message": "Which instances are affected?", "source_kind": "demo", "use_llm": True,
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["stage"], "fleet")
            self.assertIn("No CRITICAL tier", response.json()["reply"])
            chain.invoke.return_value = FleetNarrative(explanation="Invented host.", cited_host_ips=["203.0.113.1"])
            with self.assertRaises(PredictionError):
                explain_fleet(summary, "Who is affected?")

    def test_targeted_question_without_investigate_prefix(self):
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-token", "ETA_READ_ONLY": "false"}), \
                patch("ui.main.snapshot") as snapshot:
            snapshot.return_value.combined_facts = []
            response = self.client.post("/api/chat", headers=self.headers, json={
                "message": "Explain the indicators", "selected_ip": "172.20.0.3", "use_llm": False,
            })
            self.assertEqual(response.status_code, 404)
            self.assertEqual(snapshot.call_args.args[0], "172.20.0.3")

    def request(self, identifier, **changes):
        return {
            "message": "explain capture", "capture_id": identifier, "selected_ip": "172.20.0.3",
            "source_kind": "live", "use_llm": True, "as_of": self.report["window_end"], **changes,
        }

    def test_route_rejects_browser_payload_and_wrong_bindings(self):
        identifier = self.captures.save(self.principal, self.record)
        service = Mock()
        service.store.report.return_value = self.report
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-token", "ETA_READ_ONLY": "false"}), \
                patch("ui.main.get_capture_store", return_value=self.captures), \
                patch("ui.main.get_evidence_vault", return_value=SimpleNamespace(metadata=lambda *_: None)), \
                patch("ui.main.get_service", return_value=service), \
                patch("ui.main.explain_capture") as explain:
            for changes, status in [
                ({"plaintext_payload": "forged"}, 422), ({"selected_ip": "192.0.2.1"}, 409),
                ({"source_kind": "demo"}, 409), ({"use_llm": False}, 422),
                ({"time_window_minutes": 11}, 409),
                ({"as_of": (utc_now() + timedelta(hours=1)).isoformat()}, 409),
                ({"capture_id": str(uuid4())}, 404),
            ]:
                response = self.client.post("/api/chat", headers=self.headers, json=self.request(identifier, **changes))
                self.assertEqual(response.status_code, status, response.text)
            response = self.client.post("/api/chat", json=self.request(identifier))
            self.assertEqual(response.status_code, 401)
            explain.assert_not_called()

    def test_route_uses_server_payload_and_persists_stage_two(self):
        identifier = self.captures.save(self.principal, self.record)
        service = Mock()
        service.store.report.return_value = self.report
        result = {
            "stage": 2, "detection_status": "ABSTAIN_INSUFFICIENT_DATA", "severity": "NONE",
            "verification_status": "SIMULATED_EVIDENCE", "reply": "Simulated evidence.",
        }
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-token", "ETA_READ_ONLY": "false"}), \
                patch("ui.main.get_capture_store", return_value=self.captures), \
                patch("ui.main.get_service", return_value=service), \
                patch("ui.main.save_assessment", return_value={"id": str(uuid4())}) as save, \
                patch("ui.main.explain_capture", return_value=result) as explain:
            response = self.client.post("/api/chat", headers=self.headers, json=self.request(identifier))
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(explain.call_args.args[0]["plaintext_payload"], self.record["plaintext_payload"])
            self.assertEqual(save.call_args.kwargs["origin"], "stage2")
            self.assertEqual(response.json()["severity"], "NONE")

    def test_precrypt_records_bound_fixture(self):
        service = Mock()
        service.store.report.return_value = self.report
        with patch.dict(os.environ, {
            "ETA_API_TOKEN": "test-token", "ETA_PRECRYPT_DEMO_TOKEN": "test-token",
            "ETA_READ_ONLY": "false",
            "HACKATHON_DEMO_MODE": "true", "FM_HOST": "", "FM_USERNAME": "", "FM_PASSWORD": "",
            "FM_CA_CERT_PATH": "",
        }), patch("ui.main.get_capture_store", return_value=self.captures), \
                patch("ui.main.get_service", return_value=service):
            response = self.client.post("/api/precrypt", headers=self.headers, json={
                "ip_address": "172.20.0.3", "auth_token": "test-token", "report_id": self.report_id,
            })
        self.assertEqual(response.status_code, 200, response.text)
        capture = self.captures.get(response.json()["capture_id"], self.principal)
        self.assertEqual(capture["report_id"], self.report_id)
        self.assertTrue(capture["simulation"])
        self.assertEqual(capture["window_end"], self.report["window_end"])


if __name__ == "__main__":
    unittest.main()
