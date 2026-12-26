from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent
from pydantic import ValidationError

from eta_api import make_router
from eta_engine import IngestConflict, MetadataBatch, MetadataRecord, Store, utc_now
from eta_service import (
    HuntScheduler, HunterService, InvestigationReport, InvestigationRequest, scheduled_llm_enabled,
)
from eta_behavior import BehaviorAnalysisError
from examples.import_jsonl import ImportErrorDetail, import_file, load_mapping, make_sender


def record(record_id, end, **changes):
    data = {
        "record_id": record_id, "src_ip": "10.0.5.50",
        "dst_ip": "192.0.2.10", "dst_port": 443, "protocol": "TLS 1.3",
        "started_at": (end - timedelta(minutes=30)).isoformat(),
        "ended_at": end.isoformat(), "tx_bytes": 600, "rx_bytes": 1200,
        "timing_std_dev": 1.0, "interval_mean": 30, "interval_samples": 30,
    }
    data.update(changes)
    return data


def decision_response(category="Unknown Anomaly", verdict="suspicious", fact_ids=None, playbook_ids=None):
    return {
        "verdict": verdict,
        "summary": "Context-dependent behavioral assessment, not proof of compromise.",
        "findings": [{
            "category": category, "confidence": "low",
            "fact_ids": fact_ids or ["flow1.tx_rate"],
            "baseline_fact_ids": ["baseline.tx_rate_mean"],
            "playbook_ids": playbook_ids or [],
            "rationale": "Compare the measured transfer rate with historical observations.",
            "alternative_explanations": ["An authorized workload change could explain this pattern."],
            "missing_context": ["Endpoint process and approved workload inventory"],
        }],
    }


def model_responses(decision):
    calls = [
        SimpleNamespace(
            id="baseline-call", type="function",
            function=SimpleNamespace(name="fetch_host_baseline", arguments='{"ip_address":"10.0.5.50"}'),
        ),
        SimpleNamespace(
            id="playbook-call", type="function",
            function=SimpleNamespace(
                name="retrieve_playbooks", arguments='{"query":"beaconing outbound timing"}',
            ),
        ),
    ]
    return [
        SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=calls))]),
        SimpleNamespace(choices=[SimpleNamespace(
            finish_reason="stop",
            message=SimpleNamespace(content=json.dumps(decision)),
        )]),
    ]


class DashboardTests(unittest.TestCase):
    def test_legacy_mock_endpoints_do_not_supply_synthetic_ja3(self):
        from main import ingest_flows
        flows = [flow for ip in ("10.0.1.10", "10.0.3.30", "10.0.5.50") for flow in ingest_flows(ip)]
        self.assertTrue(flows)
        self.assertTrue(all(flow.ja3_hash is None for flow in flows))

    def test_scoped_hunt_does_not_mark_other_live_records_processed(self):
        now = utc_now()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, ETA_LIVE_SOURCE_CIDR="172.20.0.0/22",
            ETA_LIVE_DESTINATION_IP="10.0.1.18",
        ):
            service = HunterService(str(Path(tmp) / "hunt.db"))
            records = [
                record("target", now - timedelta(seconds=3), src_ip="172.20.0.3", dst_ip="10.0.1.18"),
                record("other", now - timedelta(seconds=2), src_ip="172.20.0.3", dst_ip="10.0.1.118"),
                record("amx", now - timedelta(seconds=1), src_ip="10.0.1.118", dst_ip="10.0.1.18"),
            ]
            service.store.ingest(MetadataBatch(exporter_id="scope", source_kind="live",
                                               counter_mode="delta", records=records))
            result = service.hunt_recent(use_llm=False)
            self.assertEqual(len(result["report_ids"]), 1)
            pending = service.store.pending(now - timedelta(hours=1), utc_now())
            self.assertEqual(len(pending), 2)

    def test_live_scope_requires_both_valid_settings(self):
        from eta_engine import live_scope
        with patch.dict(os.environ, {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22"}, clear=True):
            with self.assertRaises(ValueError):
                live_scope()
        with patch.dict(os.environ, {"ETA_LIVE_SOURCE_CIDR": "172.20.0.1/22",
                                    "ETA_LIVE_DESTINATION_IP": "10.0.1.18"}, clear=True):
            with self.assertRaises(ValueError):
                live_scope()

    def test_ja3s_only_record_bypasses_live_scope(self):
        from eta_engine import in_live_scope, live_scope

        settings = {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
                    "ETA_LIVE_DESTINATION_IP": "10.0.1.18"}
        with patch.dict(os.environ, settings, clear=True):
            scope = live_scope()
            ja3s_only = MetadataRecord.model_validate(record(
                "ja3s-only", utc_now(), src_ip="192.0.2.1", dst_ip="198.51.100.2",
                ja3s_hash="a" * 32,
            ))
            no_fingerprint = MetadataRecord.model_validate(record(
                "no-fingerprint", utc_now(), src_ip="192.0.2.1", dst_ip="198.51.100.2",
            ))

            self.assertTrue(in_live_scope(ja3s_only, scope))
            self.assertFalse(in_live_scope(no_fingerprint, scope))

    def test_live_scope_filters_existing_records_and_preserves_demo(self):
        from ui.main import app
        end = utc_now()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, ETA_API_TOKEN="test", ETA_LIVE_SOURCE_CIDR="172.20.0.0/22",
            ETA_LIVE_DESTINATION_IP="10.0.1.18",
        ):
            store = Store(str(Path(tmp) / "scope.db"))
            live = [
                record("target", end - timedelta(seconds=3), src_ip="172.20.0.3", dst_ip="10.0.1.18"),
                record("other", end - timedelta(seconds=2), src_ip="172.20.0.3", dst_ip="10.0.1.118"),
                record("amx", end - timedelta(seconds=1), src_ip="10.0.1.118", dst_ip="10.0.1.18"),
            ]
            store.ingest(MetadataBatch(exporter_id="scope", source_kind="live",
                                       counter_mode="delta", records=live))
            store.ingest(MetadataBatch(exporter_id="scope", source_kind="demo",
                                       counter_mode="delta", records=[record("demo", end - timedelta(seconds=1))]))
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)), \
                 patch("ui.main.assess_window", return_value={"reply": "ok"}) as llm:
                client = TestClient(app, headers={"Authorization": "Bearer test"})
                inventory = client.get("/api/inventory?source_kind=live").json()
                self.assertEqual([host["ip"] for host in inventory["hosts"]], ["172.20.0.3"])
                response = client.post("/api/chat", json={"message": "investigate 172.20.0.3",
                    "source_kind": "live", "as_of": inventory["end"], "use_llm": True})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(len(llm.call_args.args[0]), 1)
                response = client.post("/api/chat", json={"message": "investigate 10.0.1.118",
                    "source_kind": "live", "as_of": inventory["end"], "use_llm": True})
                self.assertEqual(response.status_code, 404)
                self.assertEqual(len(client.get("/api/inventory").json()["hosts"]), 1)

    def test_live_recent_flow_feed_is_bounded_and_excludes_demo(self):
        from ui.main import app
        end = utc_now()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"ETA_API_TOKEN": "test"}):
            store = Store(str(Path(tmp) / "live-feed.db"))
            live = [
                record("live-old", end - timedelta(seconds=2), src_ip="192.168.89.148",
                       dst_ip="192.168.89.199", application="Classification-unknown"),
                record("live-new", end - timedelta(seconds=1), src_ip="192.168.89.148",
                       dst_ip="192.168.89.199", application="Classification-unknown"),
            ]
            store.ingest(MetadataBatch(exporter_id="feed-test", source_kind="live",
                                       counter_mode="delta", records=live))
            store.ingest(MetadataBatch(exporter_id="feed-test", source_kind="demo",
                                       counter_mode="delta", records=[
                                           record("demo-new", end, src_ip="10.0.5.50"),
                                       ]))
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)):
                client = TestClient(app, headers={"Authorization": "Bearer test"})
                response = client.get("/api/live/flows?limit=1")
                self.assertEqual(response.status_code, 200)
                data = response.json()
                self.assertEqual(data["source_kind"], "live")
                self.assertEqual(data["analysis_status"], "not_evaluated")
                self.assertEqual(data["flow_records_shown"], 1)
                self.assertTrue(data["flow_records_truncated"])
                flow = data["flow_records"][0]
                self.assertEqual(flow["record_id"], "live-new")
                self.assertEqual(flow["data_source"], "live")
                self.assertFalse(flow["is_simulated"])
                self.assertIsNone(flow["simulated_enrichment"])
                self.assertEqual(flow["source_geo"]["scope"], "private")
                self.assertIsNone(flow["source_geo"]["country"])
                self.assertIsNone(flow["source_geo"]["asn"])
                self.assertIsNone(flow["ja3_hash"])
                self.assertIsNone(flow["ja3s_hash"])
                self.assertIsNone(flow["tcp_rtt_ms"])
                self.assertIsNone(flow["source_identity"]["name"])
                self.assertEqual(client.get("/api/live/flows?limit=0").status_code, 422)

    def test_local_readonly_metadata_requires_loopback_and_keeps_actions_protected(self):
        from ui.main import app

        end = utc_now()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"ETA_API_TOKEN": "test-token"}):
            store = Store(str(Path(tmp) / "readonly.db"))
            point = record("old-live", end - timedelta(days=1))
            store.ingest(MetadataBatch(exporter_id="fixture", source_kind="live",
                                       counter_mode="delta", records=[point]))
            store.ingest(MetadataBatch(exporter_id="fixture", source_kind="demo",
                                       counter_mode="delta", records=[point]))
            store.record_processor_health(False, 30, "ssh", failure_code="CONNECTIVITY_FAILED")
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)):
                client = TestClient(app, base_url="http://127.0.0.1:8001",
                                    client=("127.0.0.1", 12345))
                result = client.get("/api/local/flows?limit=200&scope=historical")
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.headers["cache-control"], "no-store")
                body = result.json()
                self.assertEqual(body["stored_live_records"], 1)
                self.assertEqual([flow["record_id"] for flow in body["flow_records"]], ["old-live"])
                self.assertEqual(body["poller_health"]["failure_code"], "CONNECTIVITY_FAILED")
                self.assertEqual(body["analysis_status"], "not_evaluated")
                self.assertEqual(client.get("/api/local/flows?limit=201").status_code, 422)
                self.assertEqual(client.post("/api/local/flows").status_code, 405)
                for headers in (
                    {"Host": "attacker.example"},
                    {"Origin": "http://attacker.example"},
                    {"Origin": "null"},
                    {"Sec-Fetch-Site": "cross-site"},
                    {"X-Forwarded-For": "127.0.0.1"},
                ):
                    self.assertEqual(client.get("/api/local/flows", headers=headers).status_code, 403)
                self.assertEqual(client.get("/api/local/flows", headers={
                    "Origin": "http://127.0.0.1:8001",
                }).status_code, 200)
                remote = TestClient(app, base_url="http://127.0.0.1:8001",
                                    client=("192.0.2.1", 12345))
                self.assertEqual(remote.get("/api/local/flows").status_code, 403)
                self.assertEqual(client.get("/api/live/flows").status_code, 401)
                self.assertEqual(client.post("/api/chat", json={"message": "investigate 10.0.5.50"}).status_code, 401)
                self.assertEqual(client.post("/api/flows/test/decrypt").status_code, 401)
            api = FastAPI()
            api.include_router(make_router(lambda: SimpleNamespace(store=store)))
            self.assertEqual(TestClient(api).post("/api/v2/metadata", json={}).status_code, 401)

    def test_demo_resolver_scope_is_explicit_and_restricted(self):
        from eta_engine import in_live_scope, live_scope
        settings = {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
                    "ETA_LIVE_DESTINATION_IP": "10.0.1.254", "ETA_LIVE_DEMO_RESOLVERS": "1"}
        with patch.dict(os.environ, settings, clear=True):
            scope = live_scope()
            for destination in ("10.0.1.254", "8.8.8.8", "1.1.1.1", "9.9.9.9"):
                point = MetadataRecord.model_validate(record(
                    "dns", utc_now(), src_ip="172.20.0.3", dst_ip=destination, dst_port=53,
                    protocol="UDP", application="dns",
                ))
                self.assertTrue(in_live_scope(point, scope))
            for changes in ({"src_ip": "10.0.1.118"}, {"src_ip": "172.20.4.1"},
                            {"dst_ip": "4.2.2.2"}, {"dst_port": 443}):
                point = MetadataRecord.model_validate(record(
                    "excluded", utc_now(), **({"src_ip": "172.20.0.3", "dst_ip": "8.8.8.8",
                                              "dst_port": 53} | changes),
                ))
                self.assertFalse(in_live_scope(point, scope))
            os.environ["ETA_LIVE_DEMO_RESOLVERS"] = "0"
            self.assertFalse(in_live_scope(MetadataRecord.model_validate(record(
                "default", utc_now(), src_ip="172.20.0.3", dst_ip="8.8.8.8", dst_port=53,
            )), live_scope()))
        for invalid in ({"ETA_LIVE_DEMO_RESOLVERS": "yes"}, {"ETA_LIVE_DEMO_RESOLVERS": "1"},
                        settings | {"ETA_LIVE_SOURCE_CIDR": "0.0.0.0/0"},
                        settings | {"ETA_LIVE_DESTINATION_IP": "10.115.202.208"}):
            with patch.dict(os.environ, invalid, clear=True), self.assertRaises(ValueError):
                live_scope()

    def test_bidirectional_scope_preserves_network_target_pairs_and_unique_inventory(self):
        from eta_engine import in_live_scope, live_scope
        from ui.main import app
        settings = {"ETA_API_TOKEN": "test", "ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
                    "ETA_LIVE_DESTINATION_IP": "10.0.1.254", "ETA_LIVE_BIDIRECTIONAL": "1",
                    "ETA_LIVE_DEMO_RESOLVERS": "1", "ETA_LIVE_DOCKER_HOST_IP": "10.0.1.87"}
        end = utc_now()
        with patch.dict(os.environ, settings, clear=True), tempfile.TemporaryDirectory() as directory:
            scope = live_scope()
            points = []
            for i, (source, destination, port, expected) in enumerate((
                ("172.20.0.3", "10.0.1.254", 18080, True),
                ("172.21.0.3", "10.0.1.87", 18080, True),
                ("172.21.0.3", "8.8.8.8", 53, True),
                ("172.21.0.3", "1.1.1.1", 443, False),
                ("172.20.0.3", "10.0.1.87", 18080, False),
                ("172.21.0.3", "10.0.1.254", 18080, False),
                ("172.22.0.3", "10.0.1.87", 18080, False),
                ("10.0.1.118", "10.0.1.87", 18080, False),
                ("172.20.0.3", "10.0.1.18", 18080, False),
                ("172.21.0.3", "10.0.1.109", 18080, False),
            )):
                point = MetadataRecord.model_validate(record(
                    str(i), end - timedelta(seconds=1), src_ip=source, dst_ip=destination, dst_port=port,
                ))
                self.assertEqual(in_live_scope(point, scope), expected)
                points.append(point)
            store = Store(str(Path(directory) / "bidirectional.sqlite"))
            store.ingest(MetadataBatch(exporter_id="scope", source_kind="live",
                                       counter_mode="delta", records=points))
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)):
                client = TestClient(app, headers={"Authorization": "Bearer test"})
                inventory = client.get("/api/inventory?source_kind=live").json()
                self.assertEqual({host["ip"] for host in inventory["hosts"]}, {"172.20.0.3", "172.21.0.3"})
            os.environ["ETA_LIVE_BIDIRECTIONAL"] = "0"
            self.assertFalse(in_live_scope(points[1], live_scope()))
        default_settings = {key: value for key, value in settings.items()
                            if key != "ETA_LIVE_DOCKER_HOST_IP"}
        with patch.dict(os.environ, default_settings, clear=True):
            self.assertTrue(in_live_scope(points[1], live_scope()))
        for invalid in ({"ETA_LIVE_BIDIRECTIONAL": "1"}, {"ETA_LIVE_BIDIRECTIONAL": "yes"},
                        settings | {"ETA_LIVE_SOURCE_CIDR": "0.0.0.0/0"},
                        settings | {"ETA_LIVE_DESTINATION_IP": "10.0.1.18"},
                        settings | {"ETA_LIVE_DOCKER_HOST_IP": "10.0.1.109"},
                        settings | {"ETA_LIVE_DOCKER_HOST_IP": "10.0.1.142"}):
            with patch.dict(os.environ, invalid, clear=True), self.assertRaises(ValueError):
                live_scope()
        with patch.dict(os.environ, settings | {"ETA_LIVE_DOCKER_HOST_IP": "10.115.202.208"},
                        clear=True), self.assertRaises(ValueError):
            live_scope()

    def test_nat_host_flow_is_opt_in_and_limited_to_victim(self):
        from eta_engine import in_live_scope, live_scope
        settings = {"ETA_LIVE_SOURCE_CIDR": "172.20.0.0/22",
                    "ETA_LIVE_DESTINATION_IP": "10.0.1.254",
                    "ETA_LIVE_DEMO_RESOLVERS": "1"}
        def point(source, destination, port=443):
            return MetadataRecord.model_validate(record(
                "nat", utc_now(), src_ip=source, dst_ip=destination, dst_port=port,
            ))
        with patch.dict(os.environ, settings, clear=True):
            self.assertFalse(in_live_scope(point("10.0.1.87", "10.0.1.254"), live_scope()))
            os.environ["ETA_LIVE_NAT_HOST_FLOW"] = "1"
            scope = live_scope()
            self.assertTrue(in_live_scope(point("10.0.1.87", "10.0.1.254"), scope))
            self.assertTrue(in_live_scope(point("172.20.0.3", "10.0.1.254"), scope))
            self.assertFalse(in_live_scope(point("10.0.1.87", "10.0.1.118"), scope))
            self.assertFalse(in_live_scope(point("10.0.1.88", "10.0.1.254"), scope))
            self.assertFalse(in_live_scope(point("10.0.1.87", "8.8.8.8", 53), scope))
        for invalid in ({"ETA_LIVE_NAT_HOST_FLOW": "1"},
                        settings | {"ETA_LIVE_NAT_HOST_FLOW": "yes"},
                        settings | {"ETA_LIVE_NAT_HOST_FLOW": "1",
                                    "ETA_LIVE_DESTINATION_IP": "10.115.202.208"}):
            with patch.dict(os.environ, invalid, clear=True), self.assertRaises(ValueError):
                live_scope()

    def test_generated_reasoning_is_replaced_by_exact_batch_facts(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import FLAG_NAMES
        from eta_prediction import build_chain, PlaybookIndex, ThreatAssessment

        model = Mock()
        prompts = []
        def predict(prompt):
            prompts.append(prompt.to_string())
            return ThreatAssessment(anomalies_detected=["unexpected_destination_flagged"],
                scenario="unexpected_destination_only", threat_score=6,
                reasoning="All destinations were previously observed; this is a routine corporate backup.")
        model.with_structured_output.return_value = RunnableLambda(predict)
        flags = {name: name == "unexpected_destination_flagged" for name in FLAG_NAMES.values()}
        fact = {"flags": flags, "scenario_context": {"near_threshold_jitter": False},
                "new_destination": True, "unavailable_checks": ["beaconing_flagged"]}
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        assessment, _ = chain.invoke([fact, {**fact, "new_destination": False}])
        self.assertIn("1 unobserved, 1 previously observed, 0 unknown", assessment.reasoning)
        self.assertIn("beaconing_flagged: 0 flagged, 0 not flagged with evidence, 2 unavailable",
                      assessment.reasoning)
        self.assertNotIn("corporate backup", assessment.reasoning)
        self.assertIn("CRITICAL REASONING RULE", prompts[0])
        self.assertNotIn("For example", prompts[0])

    def test_model_only_supplies_opinion_while_python_supplies_flags_and_scenario(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import FLAG_NAMES
        from eta_prediction import build_chain, PlaybookIndex, TriageOpinion

        model = Mock()
        prompts = []
        def predict(prompt):
            prompts.append(prompt.to_string())
            return TriageOpinion(threat_score=75, reasoning="Assess the observed tunnel indicator.")
        model.with_structured_output.return_value = RunnableLambda(
            predict
        )
        fact = {"flags": {flag: flag in {"tunnel_flagged", "unexpected_destination_flagged"}
                          for flag in FLAG_NAMES.values()},
                "scenario_context": {"near_threshold_jitter": False},
                "identity_context": {
                    "flow_id": "stable-flow-key",
                    "record_source": {"source_kind": "demo", "record_status": "simulated"},
                    "event_time": {"started_at": "2026-12-23T03:00:00+00:00"},
                    "flow_tuple": {"src_ip": "10.0.5.50", "dst_ip": "198.51.100.40"},
                    "source": {
                        "instance_id": {"value": None, "source": None, "status": "unresolved"},
                        "instance_name": {"value": None, "source": None, "status": "unresolved"},
                    },
                    "simulated_identity_context": {
                        "mock_flow_id": "send-demo:primary:anomalous",
                        "data_source": "mock", "is_simulated": True,
                        "src_instance_id": {"value": "SIM-ETA-DEMO-SOURCE-1", "source": "mock", "status": "simulated"},
                    },
                }}
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        result, _ = chain.invoke([fact])
        self.assertEqual(result.anomalies_detected, ["tunnel_flagged", "unexpected_destination_flagged"])
        self.assertEqual(result.scenario.value, "complex_behavior")
        self.assertEqual(result.threat_score, 75)
        self.assertIn("SIM-ETA-DEMO-SOURCE-1", prompts[0])
        self.assertIn("Every value under `simulated_identity_context` is a mock fixture", prompts[0])
        self.assertIn("prefer a non-null stable instance ID", prompts[0])
        self.assertIn("must not count as evidence, raise threat_score/confidence", prompts[0])
        model.with_structured_output.assert_called_once_with(TriageOpinion, method="json_schema", strict=True)
        with self.assertRaises(ValidationError):
            TriageOpinion(threat_score=75, reasoning="Assess.", anomalies_detected=[])

    def test_coverage_assessment_rejects_legacy_demo_priority_flags(self):
        from unittest.mock import Mock
        from eta_engine import COVERAGE_INDICATORS, FLAG_NAMES
        from eta_prediction import CoverageNarrative, PredictionError, assess_window

        fact = {
            "evidence_id": "fixture", "evidence_confidence_score": 0.2,
            "flags": {name: None for name in COVERAGE_INDICATORS},
            "detection_status": "ABSTAIN_INSUFFICIENT_DATA", "severity": "NONE",
            "abstention_reasons": ["Historical coverage is insufficient."],
            "unavailable_checks": list(COVERAGE_INDICATORS),
            "encryption_status": "unverified", "behavioral_deviation_metrics": {},
            "application": None, "protocol": "TCP",
        }
        legacy = {**fact, "flags": {name: False for name in FLAG_NAMES.values()}}
        with self.assertRaisesRegex(PredictionError, "Invalid deterministic coverage"):
            assess_window([legacy])

        chain = Mock()
        chain.invoke.return_value = CoverageNarrative(explanation="Historical evidence is insufficient.")
        with patch("eta_prediction.local_chain", return_value=chain), \
                patch("eta_prediction.retrieve_evidence_playbooks", return_value=[]):
            with patch.dict(os.environ, {"ETA_DEMO_REVIEW_PRIORITY": "1"}, clear=True):
                result = assess_window([fact])
        self.assertNotIn("demo_review_priority", result)
        self.assertIn("ABSTAIN_INSUFFICIENT_DATA", result["reply"])
        self.assertIn("Python decision:", result["reply"])

    def test_application_prompt_correlates_same_flow_without_inventing_mismatches(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import FLAG_NAMES
        from eta_prediction import build_chain, PlaybookIndex, ThreatAssessment

        model = Mock()
        prompts = []
        def predict(prompt):
            prompts.append(prompt.to_string())
            return ThreatAssessment(anomalies_detected=["beaconing_flagged"],
                scenario="pure_c2_beaconing", threat_score=85, reasoning="Omitted application.")
        model.with_structured_output.return_value = RunnableLambda(predict)
        flags = {name: name == "beaconing_flagged" for name in FLAG_NAMES.values()}
        fact = {"flags": flags, "scenario_context": {"near_threshold_jitter": False},
                "application": "BitTorrent", "protocol": "TCP", "payload": "do-not-send"}
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        assessment, _ = chain.invoke([fact])
        self.assertIn("application=BitTorrent, protocol=TCP", assessment.reasoning)
        self.assertIn('"application": "BitTorrent", "protocol": "TCP"', prompts[-1])
        self.assertIn("dramatically increase", prompts[-1])
        self.assertNotIn("do-not-send", prompts[-1])
        inactive = {**fact, "flags": {name: False for name in FLAG_NAMES.values()}}
        for application in ("SSH", None, "app_id:123"):
            assessment, _ = chain.invoke([{**fact, "application": application}, inactive])
            self.assertNotIn("Application mismatch candidates on flagged flows", assessment.reasoning)

    def test_generic_tls_tunnel_requires_correlated_transfer_anomaly(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import _flow_facts
        from eta_prediction import build_chain, PlaybookIndex, ThreatAssessment

        model = Mock()
        prompts = []
        flags = ["exfiltration_flagged"]
        scenario = "known_destination_exfil"
        def predict(prompt):
            prompts.append(prompt.to_string())
            return ThreatAssessment(anomalies_detected=flags, scenario=scenario,
                                    threat_score=90, reasoning="Assess.")
        model.with_structured_output.return_value = RunnableLambda(predict)
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        exfil = _flow_facts(
            {"tx_bytes": 1000000, "rx_bytes": 1000, "tx_rate": 250000,
             "current_peer_count": 1, "destination_ip": "192.0.2.1",
             "protocol": "TLS", "encrypted": True},
            {"baseline_tx_rate": 100, "historical_max_peer_count": 1,
             "destinations": ["192.0.2.1"], "protocols": ["TLS"]},
        )
        for application in ("Unknown", "SSL", "TLS", "SSL/TLS"):
            assessment, _ = chain.invoke([{**exfil, "application": application, "protocol": "TLS 1.3"}])
            self.assertIn("Suspicious Encrypted Tunnel candidates", assessment.reasoning)
            self.assertIn("tx_rate=250000 B/s, baseline_tx_rate=100 B/s, tx_rx_ratio=1000.0",
                          assessment.reasoning)
            self.assertEqual(assessment.anomalies_detected, ["exfiltration_flagged"])
        self.assertIn("Score a Suspicious Encrypted Tunnel candidate highly", prompts[-1])
        beacon = _flow_facts(
            {"tx_bytes": 1000, "rx_bytes": 1000, "tx_rate": 1, "current_peer_count": 1,
             "destination_ip": "192.0.2.1", "protocol": "TLS", "encrypted": True,
             "timing_std_dev": 0.1, "interval_mean": 60, "interval_samples": 29},
            {"baseline_tx_rate": 100, "historical_max_peer_count": 1,
             "destinations": ["192.0.2.1"], "protocols": ["TLS"]},
        )
        flags, scenario = ["beaconing_flagged"], "pure_c2_beaconing"
        assessment, _ = chain.invoke([{**beacon, "application": "Unknown", "protocol": "TLS"}])
        self.assertIn("Suspicious Encrypted Tunnel candidates", assessment.reasoning)
        for application in ("SSL", "TLS", "SSL/TLS", "HTTPS", None):
            assessment, _ = chain.invoke([{**beacon, "application": application, "protocol": "TLS"}])
            self.assertNotIn("Suspicious Encrypted Tunnel candidates", assessment.reasoning)
        flags = ["beaconing_flagged", "exfiltration_flagged"]
        scenario = "complex_behavior"
        assessment, _ = chain.invoke([
            {**beacon, "application": "TLS", "protocol": "TLS"},
            {**exfil, "application": "HTTPS", "protocol": "TLS"},
        ])
        self.assertNotIn("Suspicious Encrypted Tunnel candidates", assessment.reasoning)

    def test_binary_flags_and_formatting_preserve_missing_evidence(self):
        from eta_engine import FLAG_NAMES, _flow_facts
        from ui.main import format_pattern_results

        flow = {"tx_bytes": 100, "rx_bytes": 200, "tx_rate": 1.0, "current_peer_count": 1,
                "destination_ip": "192.0.2.1", "protocol": "TLS", "encrypted": True}
        facts = _flow_facts(flow, {"protocols": ["TLS"]})
        self.assertEqual(set(facts["flags"]), set(FLAG_NAMES.values()))
        self.assertTrue(all(type(value) is bool and not value for value in facts["flags"].values()))
        self.assertTrue(all(type(value) is bool for value in facts["patterns"].values()))
        self.assertEqual(set(facts["unavailable_checks"]), {
            "beaconing_flagged", "exfiltration_flagged", "fan_out_flagged",
            "unexpected_destination_flagged",
            "periodic_connections_flagged", "repeated_upload_flagged", "dns_burst_flagged",
        })
        self.assertEqual(format_pattern_results(facts["flags"]),
                         "beaconing_flagged: not flagged · exfiltration_flagged: not flagged · "
                         "tunnel_flagged: not flagged · suspicious_auth_flagged: not flagged · "
                         "fan_out_flagged: not flagged · unexpected_destination_flagged: not flagged · "
                         "periodic_connections_flagged: not flagged · repeated_upload_flagged: not flagged · "
                         "dns_burst_flagged: not flagged")
        flags = {**facts["flags"], "beaconing_flagged": True}
        self.assertTrue(format_pattern_results(flags).startswith("beaconing_flagged: flagged ·"))
        unavailable = {**facts["flags"], "beaconing_flagged": None}
        self.assertTrue(format_pattern_results(unavailable).startswith(
            "beaconing_flagged: unavailable / lacks evidence ·"
        ))
        with self.assertRaises(ValueError):
            format_pattern_results({"beaconing_flagged": False})
        short_sample = _flow_facts(
            {**flow, "timing_std_dev": 1.0, "interval_mean": 30, "interval_samples": 19},
            {},
        )
        self.assertFalse(short_sample["flags"]["beaconing_flagged"])
        self.assertIn("beaconing_flagged", short_sample["unavailable_checks"])
        known_novelty = _flow_facts(flow, {"destinations": [], "protocols": None})
        self.assertTrue(known_novelty["flags"]["unexpected_destination_flagged"])
        self.assertNotIn("unexpected_destination_flagged", known_novelty["unavailable_checks"])

    def test_missing_comparisons_are_not_model_negative_evidence(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import _flow_facts
        from eta_prediction import build_chain, PlaybookIndex, ThreatAssessment

        fact = _flow_facts(
            {"tx_bytes": 100, "rx_bytes": 200, "tx_rate": 1.0, "current_peer_count": 1,
             "destination_ip": "192.0.2.1", "protocol": "TLS", "encrypted": True,
             "timing_std_dev": 1, "interval_mean": 30, "interval_samples": 20},
            {},
        )
        prompts = []
        model = Mock()
        def predict(prompt):
            prompts.append(prompt.to_string())
            return ThreatAssessment(anomalies_detected=["beaconing_flagged"],
                                    scenario="pure_c2_beaconing", threat_score=45, reasoning="Review.")
        model.with_structured_output.return_value = RunnableLambda(predict)
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        chain.invoke([fact])
        negative_section = prompts[0].split("Confirmed FALSE throughout this window: ", 1)[1].split(
            ". All destinations", 1
        )[0]
        self.assertNotIn("exfiltration_flagged", negative_section)
        self.assertNotIn("fan_out_flagged", negative_section)
        self.assertNotIn("unexpected_destination_flagged", negative_section)
        self.assertIn("comparison_unavailable:exfiltration_flagged", prompts[0])

    def test_only_beaconing_cannot_be_reported_as_upload(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import FLAG_NAMES
        from eta_prediction import build_chain, PlaybookIndex, PredictionError, ThreatAssessment

        model = Mock()
        prompts = []
        scenario = "c2_and_upload"
        def predict(prompt):
            prompts.append(prompt.to_string())
            self.assertIn("PB-C2", prompt.to_string())
            self.assertNotIn("PB-EXFIL", prompt.to_string())
            return ThreatAssessment(anomalies_detected=["beaconing_flagged"], scenario=scenario,
                                    threat_score=45, reasoning="Check the initiating process.")
        model.with_structured_output.return_value = RunnableLambda(predict)
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1]/"data/dashboard_playbooks.json"))
        profile = {"flags": {f: f == "beaconing_flagged" for f in FLAG_NAMES.values()},
                   "scenario_context": {"near_threshold_jitter": False}, "payload": "never-send"}
        with self.assertRaises(PredictionError):
            chain.invoke([profile])
        scenario = "pure_c2_beaconing"
        prompts.clear()
        assessment, books = chain.invoke([profile]*71)
        self.assertEqual(assessment.scenario.value, scenario)
        self.assertEqual([b["id"] for b in books], ["PB-C2"])
        self.assertEqual(len(prompts), 1)
        self.assertIn("beaconing_flagged", prompts[0])
        self.assertNotIn("never-send", "".join(prompts))

    def test_map_reduce_preserves_unique_flags_across_batches(self):
        from unittest.mock import Mock
        from langchain_core.runnables import RunnableLambda
        from eta_engine import FLAG_NAMES
        from eta_prediction import AnomalyList, build_chain, PlaybookIndex, PredictionError, ThreatAssessment

        with self.assertRaises(ValidationError):
            AnomalyList(["beaconing_flagged", "beaconing_flagged"])
        with self.assertRaises(ValidationError):
            AnomalyList(["invented_flag"])
        with self.assertRaises(ValidationError):
            AnomalyList(["beaconing_flagged", 1])
        self.assertEqual(AnomalyList([]).model_dump_json(), "[]")

        flags = list(FLAG_NAMES.values())
        expected = sorted(flags)
        reported = expected
        prompts = []
        model = Mock()
        def predict(prompt):
            prompts.append(prompt.to_string())
            return ThreatAssessment(anomalies_detected=reported, scenario="complex_behavior",
                                    threat_score=50, reasoning="Review the combined indicators.")
        model.with_structured_output.return_value = RunnableLambda(predict)
        chain = build_chain(model, PlaybookIndex(Path(__file__).resolve().parents[1] / "data/dashboard_playbooks.json"))
        def fact(active):
            return {"flags": {flag: flag in active for flag in flags},
                    "scenario_context": {"near_threshold_jitter": False, "zero_reply": False}}
        facts = [fact({"beaconing_flagged"}) for _ in range(10)]
        facts.extend(fact({flag}) for flag in flags[1:])
        assessment, _ = chain.invoke(facts)
        self.assertEqual(assessment.anomalies_detected, expected)
        self.assertEqual(len(prompts), 1)
        for flag in expected:
            self.assertIn(flag, prompts[0])
        self.assertEqual(json.loads(AnomalyList(expected).model_dump_json()), expected)
        reported = [flag for flag in expected if flag != "beaconing_flagged"]
        with self.assertRaises(PredictionError):
            chain.invoke(facts)
        with self.assertRaises(ValueError):
            chain.invoke([fact({"beaconing_flagged"}), {**fact(set()), "flags": {flags[0]: None}}])

    def test_demo_case_matrix_does_not_promote_unverified_tls_labels(self):
        from eta_engine import analyze
        from examples.send_cases import case_records

        expected_cases = {
            "c2_and_upload", "low_volume_c2", "jittered_c2", "new_destination_exfil",
            "zero_reply_exfil", "known_destination_exfil", "routine_tls", "routine_ssh",
            "routine_quic_download", "established_backup", "established_health_check",
            "new_authorized_health_check", "cold_start_tunnel", "known_peer_fanout",
            "new_ldap", "new_kerberos", "routine_ldap",
        }
        now = utc_now()
        cases = list(case_records(now))
        self.assertEqual({name for _, name, _ in cases}, expected_cases)
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(str(Path(tmp)/"demo.db"))
            store.ingest(MetadataBatch(exporter_id="case-test", source_kind="demo", counter_mode="delta",
                                       records=[r for _, _, rows in cases for r in rows]))
            for ip, name, _ in cases:
                with self.subTest(case=name):
                    analysis = analyze(store, ip, "demo", now-timedelta(hours=1), now)
                    facts = analysis.combined_facts
                    if name in {"new_ldap", "new_kerberos", "routine_ldap"}:
                        self.assertEqual(facts, [])
                        self.assertEqual(analysis.status, "no_data")
                        continue
                    self.assertTrue(facts)
                    for fact in facts:
                        self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
                        self.assertIn("unobserved_encryption", fact["abstention_reason_codes"])
                        self.assertTrue(all(value is None for value in fact["flags"].values()))
                        self.assertEqual(fact["severity"], "NONE")

    def test_snapshot_alerts_and_model_boundary(self):
        from ui.main import app
        end = utc_now()
        history = [record(str(i), end-timedelta(days=i+1)) for i in range(5)]
        current = [record("first", end-timedelta(seconds=2), timing_std_dev=1.5,
                          tx_bytes=120001, application="private-app"),
                   record("second", end-timedelta(seconds=1), dst_ip="192.0.2.11",
                          tx_bytes=120000, timing_std_dev=1.51)]
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(str(Path(tmp)/"test.db"))
            repeats = [dict(current[0], record_id=f"repeat-{i}") for i in range(30)]
            store.ingest(MetadataBatch(exporter_id="test", source_kind="demo",
                                       counter_mode="delta", records=history+current+repeats))
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)), \
                 patch.dict(os.environ, ETA_API_TOKEN="test"), patch("ui.main.assess_window") as llm:
                client = TestClient(app, headers={"Authorization":"Bearer test"})
                inventory = client.get("/api/inventory?source_kind=demo").json()
                self.assertEqual(len(inventory["hosts"]), 1)
                self.assertEqual(inventory["hosts"][0]["alerts"], [])
                self.assertEqual(inventory["hosts"][0]["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
                self.assertEqual(inventory["hosts"][0]["apps"], ["private-app"])
                llm.return_value = {"reply":"Check process history.", "assessment":{"scenario":"complex_behavior"}}
                request = {
                    "message":"investigate 10.0.5.50", "as_of":inventory["end"], "source_kind":"demo",
                }
                offline = client.post("/api/chat", json=request)
                self.assertEqual(offline.status_code, 200)
                llm.assert_not_called()
                data = client.post("/api/chat", json={**request, "use_llm":True}).json()
                self.assertEqual(offline.json()["facts"], data["facts"])
                self.assertEqual(data["reply"], "Check process history.")
                self.assertEqual(len(client.get("/api/assessments?source_kind=demo").json()), 1)
                self.assertEqual(client.get("/api/assessments?source_kind=live").json(), [])
                saved = client.get("/api/assessments?source_kind=demo").json()[0]
                self.assertEqual(saved["id"], data["report_id"])
                self.assertEqual(saved["result"]["reply"], data["reply"])
                self.assertEqual(len(data["facts"]), 32)
                self.assertIn("application: private-app | protocol: TLS", data["formatted_flows"][0])
                first, second = data["facts"][0], data["facts"][-1]
                self.assertEqual(set(first), set(second))
                self.assertTrue(all(value is None for value in first.values()))
                self.assertIn(
                    "extreme_behavioral_deviation: unavailable / lacks evidence",
                    data["formatted_flows"][0],
                )
                llm.assert_called_once()
                self.assertEqual(len(llm.call_args.args[0]), 32)
                from eta_prediction import PredictionError
                llm.side_effect = PredictionError("wrong scenario")
                self.assertEqual(client.post("/api/chat", json={**request, "use_llm":True}).status_code, 502)

    def test_dashboard_live_and_demo_sources_are_isolated(self):
        from ui.main import app
        end = utc_now()
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(str(Path(tmp) / "test.db"))
            demo = record("demo", end - timedelta(seconds=2), src_ip="10.0.5.50")
            live = record("live", end - timedelta(seconds=1), src_ip="10.0.1.186",
                          timing_std_dev=None, interval_mean=None, interval_samples=None)
            for kind, item in (("demo", demo), ("live", live)):
                store.ingest(MetadataBatch(exporter_id="test", source_kind=kind,
                                           counter_mode="delta", records=[item]))
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)), \
                 patch.dict(os.environ, ETA_API_TOKEN="test"):
                client = TestClient(app, headers={"Authorization": "Bearer test"})
                demo_inventory = client.get("/api/inventory?source_kind=demo").json()
                live_inventory = client.get("/api/inventory?source_kind=live").json()
                self.assertEqual([host["ip"] for host in demo_inventory["hosts"]], ["10.0.5.50"])
                self.assertEqual([host["ip"] for host in live_inventory["hosts"]], ["10.0.1.186"])
                self.assertEqual(client.get("/api/inventory?source_kind=invalid").status_code, 422)
                response = client.post("/api/chat", json={
                    "message": "investigate 10.0.1.186", "as_of": live_inventory["end"],
                    "source_kind": "live",
                })
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["ip"], "10.0.1.186")
                result = response.json()
                self.assertIsNone(result["pattern_states"][0]["timing_irregularity"])
                self.assertIn("timing_irregularity", result["unavailable_checks"][0])
                self.assertIn("timing_irregularity: unavailable / lacks evidence", result["formatted_flows"][0])
                self.assertTrue(all(value is None for value in result["pattern_states"][0].values()))
                default_source = client.post("/api/chat", json={
                    "message": "investigate 10.0.1.186", "as_of": live_inventory["end"],
                })
                self.assertEqual(default_source.status_code, 200)
                self.assertEqual(default_source.json()["ip"], "10.0.1.186")

    def test_dashboard_window_filters_inventory_chat_and_saved_reports(self):
        from ui.main import app
        from eta_prediction import save_assessment

        now = utc_now()
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(str(Path(tmp) / "test.db"))
            recent = record("recent", now - timedelta(minutes=2))
            old = record("old", now - timedelta(minutes=45), src_ip="10.0.5.51")
            store.ingest(MetadataBatch(exporter_id="test", source_kind="demo",
                                       counter_mode="delta", records=[recent, old]))
            for name, start, end in (
                ("recent", now - timedelta(minutes=5), now - timedelta(minutes=1)),
                ("old", now - timedelta(minutes=50), now - timedelta(minutes=45)),
                ("overlap", now - timedelta(minutes=12), now - timedelta(minutes=2)),
            ):
                save_assessment(store, "10.0.5.50", "demo", start, end, {"reply": name},
                                run_id=name, origin="dashboard")
            with patch("ui.main.get_service", return_value=SimpleNamespace(store=store)), \
                 patch.dict(os.environ, ETA_API_TOKEN="test"):
                client = TestClient(app, headers={"Authorization": "Bearer test"})
                inventory = client.get("/api/inventory?source_kind=demo").json()
                self.assertEqual([host["ip"] for host in inventory["hosts"]], ["10.0.5.50"])
                self.assertEqual(len(client.get(
                    "/api/inventory?source_kind=demo&time_window_minutes=60"
                ).json()["hosts"]), 2)
                self.assertEqual(client.get("/api/inventory?time_window_minutes=0").status_code, 422)
                request = {
                    "message": "investigate 10.0.5.51", "as_of": inventory["end"], "source_kind": "demo",
                }
                self.assertEqual(client.post("/api/chat", json=request).status_code, 404)
                self.assertEqual(client.post("/api/chat", json={**request, "time_window_minutes": 60}).status_code, 200)
                self.assertEqual(client.post("/api/chat", json={**request, "time_window_minutes": 0}).status_code, 422)
                saved = client.get("/api/assessments", params={"source_kind": "demo", "as_of": inventory["end"]})
                self.assertEqual([item["result"]["reply"] for item in saved.json()], ["recent"])
                self.assertEqual(client.get("/api/assessments?as_of=2025-01-01T00:00:00").status_code, 422)
                boundary = now - timedelta(minutes=10)
                save_assessment(store, "10.0.5.50", "demo", boundary, now, {"reply": "boundary"},
                                run_id="boundary", origin="dashboard")
                save_assessment(store, "10.0.5.50", "demo", boundary - timedelta(microseconds=1), now,
                                {"reply": "outside"}, run_id="outside", origin="dashboard")
                exact = client.get("/api/assessments", params={"source_kind": "demo", "as_of": now.isoformat()})
                self.assertEqual({item["result"]["reply"] for item in exact.json()}, {"recent", "boundary"})


class JsonlImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.store = Store(str(self.directory / "test.sqlite3"))
        self.item = record("stable-id", utc_now() - timedelta(seconds=1))
        self.mapping = {field: f"source_{field}" for field in self.item}
        self.input = self.directory / "input.jsonl"

    def write_item(self, item, newline=True):
        raw = {self.mapping[key]: value for key, value in item.items()}
        self.input.write_text(json.dumps(raw) + ("\n" if newline else ""), encoding="utf-8")

    def run_import(self):
        return import_file(self.input, self.mapping, "test-exporter", "live", self.store.ingest)

    def test_explicit_mapping_and_replay_are_idempotent(self):
        self.write_item(self.item)
        self.assertEqual(self.run_import(), {"accepted": 1, "duplicates": 0, "dropped_unencrypted": 0})
        self.assertEqual(self.run_import(), {"accepted": 0, "duplicates": 1, "dropped_unencrypted": 0})
        self.write_item(self.item | {"tx_bytes": 999})
        with self.assertRaises(IngestConflict):
            self.run_import()

    def test_incomplete_or_invalid_record_is_not_ingested(self):
        self.write_item(self.item, newline=False)
        with self.assertRaisesRegex(ImportErrorDetail, "incomplete"):
            self.run_import()
        self.write_item(self.item | {"started_at": 123})
        with self.assertRaisesRegex(ImportErrorDetail, "Timestamps must"):
            self.run_import()
        self.write_item(self.item | {"tx_bytes": True})
        with self.assertRaisesRegex(ImportErrorDetail, "line 1"):
            self.run_import()
        self.assertEqual(self.store.ingest(MetadataBatch.model_validate({
            "exporter_id": "test-exporter", "source_kind": "live",
            "counter_mode": "delta", "records": [self.item],
        }))["accepted"], 1)

    def test_mapping_and_transport_require_explicit_safe_configuration(self):
        mapping_file = self.directory / "mapping.json"
        mapping_file.write_text(json.dumps({"src_ip": "source"}), encoding="utf-8")
        with self.assertRaisesRegex(ImportErrorDetail, "missing"):
            load_mapping(mapping_file)
        with self.assertRaisesRegex(ImportErrorDetail, "HTTPS"):
            make_sender("http://example.org/api/v2/metadata", "token")

    def test_partial_success_can_be_replayed_after_failure(self):
        first = {self.mapping[key]: value for key, value in self.item.items()}
        second = first | {self.mapping["record_id"]: "second"}
        self.input.write_text(json.dumps(first) + "\n" + json.dumps(second) + "\n", encoding="utf-8")
        calls = 0

        def fail_second(batch):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise ImportErrorDetail("Receiver unavailable")
            return self.store.ingest(batch)

        with patch("examples.import_jsonl.BATCH_SIZE", 1):
            with self.assertRaisesRegex(ImportErrorDetail, "unavailable"):
                import_file(self.input, self.mapping, "test-exporter", "live", fail_second)
            self.assertEqual(self.run_import(), {"accepted": 1, "duplicates": 1, "dropped_unencrypted": 0})


class HunterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "eta.sqlite3")
        self.service = HunterService(self.path)
        self.now = utc_now()
        self.request = InvestigationRequest(
            ip_address="10.0.5.50", as_of=self.now, use_llm=False,
        )

    def ingest(self, records, kind="live"):
        return self.service.store.ingest(MetadataBatch.model_validate({
            "exporter_id": "test-collector", "source_kind": kind,
            "counter_mode": "delta", "records": records,
        }))

    def history(self, kind="live"):
        return self.ingest([
            record(f"history-{i}", self.now - timedelta(days=i), tls_version="TLS 1.3")
            for i in range(1, 6)
        ], kind)

    def candidate(self, **changes):
        if "tls_version" not in changes and changes.get("protocol", "TLS 1.3") == "TLS 1.3":
            changes["tls_version"] = "TLS 1.3"
        return record(
            changes.pop("record_id", "current"), self.now - timedelta(seconds=1),
            **({"dst_ip": "198.51.100.40", "tx_bytes": 500000,
                "timing_std_dev": 0.02, "interval_mean": 60} | changes),
        )

    def client(self):
        app = FastAPI()
        app.include_router(make_router(lambda: self.service))
        return TestClient(app)

    def test_api_enrichment_is_labeled_and_legacy_duplicates_are_idempotent(self):
        private = record("private", self.now - timedelta(seconds=2), src_ip="172.20.0.3",
                         dst_ip="10.0.1.18", dst_port=18080, protocol="TCP",
                         application="Classification-unknown", ja3_hash="a" * 32)
        public = record("public", self.now - timedelta(seconds=1), src_ip="172.20.0.3",
                        dst_ip="8.8.8.8", protocol="HTTPS")
        body = {"exporter_id": "test", "source_kind": "demo", "counter_mode": "delta",
                "records": [private, public]}
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test"}), self.client() as client:
            response = client.post("/api/v2/metadata", json=body,
                                   headers={"Authorization": "Bearer test"})
            self.assertEqual(response.status_code, 201)
        flows = self.service.store.flows("172.20.0.3", "demo", self.now - timedelta(hours=1), self.now)
        saved = {flow.record.record_id: flow.record for flow in flows}
        self.assertIsNone(saved["private"].simulated_enrichment)
        self.assertIsNone(saved["public"].simulated_enrichment)
        self.assertEqual(saved["private"].ja3_hash, "a" * 32)
        self.assertEqual(saved["private"].duration, 1800)
        analysis = self.service.context(InvestigationRequest(
            ip_address="172.20.0.3", source_kind="demo", as_of=self.now, use_llm=False,
        ))
        self.assertEqual([flow.record.ja3_hash for flow in analysis.evidence], ["a" * 32, None])
        self.assertTrue(all(flow.record.duration == 1800 for flow in analysis.evidence))

        with self.service.store.connect() as db:
            rows = db.execute("SELECT evidence_id, record_json FROM metadata").fetchall()
            for row in rows:
                legacy = json.loads(row["record_json"])
                legacy["simulated_enrichment"] = {
                    "provenance": "simulated_lab", "src_instance_name": "legacy",
                    "ja3_fingerprint": "fake", "dst_geo_country": "fake", "tcp_state": "ESTABLISHED",
                }
                db.execute("UPDATE metadata SET record_json=? WHERE evidence_id=?",
                           (json.dumps(legacy), row["evidence_id"]))
        legacy_flows = self.service.store.flows("172.20.0.3", "demo",
                                                self.now - timedelta(hours=1), self.now)
        self.assertTrue(all(
            flow.record.simulated_enrichment.is_simulated
            and flow.record.simulated_enrichment.data_source == "mock"
            and flow.record.simulated_enrichment.src_instance_name == "legacy"
            for flow in legacy_flows if flow.record.simulated_enrichment
        ))
        result = self.service.store.ingest(MetadataBatch.model_validate(body))
        self.assertEqual(result["duplicates"], 2)
        self.assertEqual(result["accepted"], 0)
        self.assertTrue(all(flow.record.simulated_enrichment is not None for flow in
                            self.service.store.flows("172.20.0.3", "demo",
                                                     self.now - timedelta(hours=1), self.now)))

    def test_enrichment_does_not_invent_missing_duration_or_tls_for_ssh(self):
        point = MetadataRecord.model_validate(record(
            "unknown", self.now, started_at=self.now.isoformat(), duration_unavailable=True,
            timing_std_dev=None, interval_mean=None, interval_samples=None,
            protocol="SSH", dst_port=22,
        ))
        self.assertIsNone(point.duration)
        self.assertIsNone(point.simulated_enrichment)

    def test_ingestion_filters_classifications_and_preserves_provenance(self):
        labels = [
            ("tls", "TLS 1.3", None, "unverified"),
            ("ssl", "SSL", None, "unverified"),
            ("ssh", "TCP", "SSH", "unverified"),
            ("quic", "UDP", "QUIC", "unverified"),
            ("unknown-a", "TCP", "Classification-unknown", "unverified"),
            ("unknown-b", "6", "Unknown tcp", "unverified"),
            ("http", "TCP", "HTTP", "unencrypted"),
            ("dns", "UDP", "DNS", "unencrypted"),
            ("raw", "TCP", None, "unencrypted"),
            ("udp", "UDP", "Unknown tcp", "unencrypted"),
        ]
        points = [record(name, self.now - timedelta(seconds=1), protocol=protocol, application=app)
                  for name, protocol, app, _ in labels]
        self.assertEqual(self.ingest(points),
                         {"accepted": 8, "duplicates": 0, "dropped_unencrypted": 2})
        analysis = self.service.context(self.request)
        statuses = {f.record.record_id: f.record.encryption_status for f in analysis.evidence}
        self.assertEqual(statuses, {name: status for name, _, _, status in labels if status != "unencrypted"})
        self.assertEqual((analysis.encrypted_records, analysis.eligible_records), (0, 6))
        self.assertTrue(any("assumed, not observed" in item for item in analysis.limitations))
        self.assertTrue(all(fact["limitations"].get("encryption_assumed_unverified")
                            for fact in analysis.combined_facts
                            if fact["encryption_status"] == "unverified"))

    def test_legacy_plaintext_is_excluded_from_reads_and_hunt(self):
        points = [MetadataRecord.model_validate(record(
            name, when, protocol="TCP", application="HTTP")) for name, when in (
                ("legacy-current", self.now - timedelta(seconds=1)),
                ("legacy-baseline", self.now - timedelta(days=1)),
            )]
        with self.service.store.connect() as db:
            for point in points:
                db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                    point.record_id, "old", "live", point.src_ip, point.ended_at.isoformat(),
                    self.now.isoformat(), point.model_dump_json(), len(point.model_dump_json()),
                ))
        analysis = self.service.context(self.request)
        self.assertEqual(analysis.evidence, [])
        self.assertEqual(analysis.baseline.record_count, 0)
        with patch.object(self.service, "assess") as model:
            self.assertEqual(self.service.hunt_recent(use_llm=True)["report_ids"], [])
            model.assert_not_called()

    def test_pre_filter_reports_remain_stored_but_are_not_exposed(self):
        old = {"id": "old-report", "created_at": self.now.isoformat(),
               "ip_address": "10.0.5.50", "source_kind": "live"}
        new = {**old, "id": "new-report", "eligibility_policy": "coverage-aware-v2"}
        self.service.store.save(old)
        self.service.store.save(new)
        self.assertIsNone(self.service.store.report("old-report"))
        self.assertEqual(self.service.store.report("new-report"), new)
        self.assertEqual(self.service.store.history(), [new])
        with self.service.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM investigations").fetchone()[0], 2)

    def test_unencrypted_is_excluded_and_unknown_tcp_remains_abstained(self):
        from eta_prediction import assess_window
        with patch("eta_prediction.local_chain") as chain:
            result = assess_window([{"encryption_status": "unencrypted"}])
            self.assertIsNone(result["assessment"])
            self.assertIn("No eligible observations", result["reply"])
            chain.assert_not_called()
        self.history()
        self.ingest([self.candidate(protocol="TCP", application="Unknown tcp")])
        fact = self.service.context(self.request).combined_facts[0]
        self.assertEqual(fact["encryption_status"], "unverified")
        self.assertEqual(fact["detection_status"], "ABSTAIN_INSUFFICIENT_DATA")
        self.assertTrue(fact["limitations"]["encryption_assumed_unverified"])
        self.assertIn("Encryption is assumed, not observed", fact["abstention_reasons"])

    def test_ingestion_idempotent_conflict_rolls_back_whole_batch(self):
        item = self.candidate()
        self.assertEqual(self.ingest([item]), {"accepted": 1, "duplicates": 0, "dropped_unencrypted": 0})
        self.assertEqual(self.ingest([item]), {"accepted": 0, "duplicates": 1, "dropped_unencrypted": 0})
        with self.assertRaises(IngestConflict):
            self.ingest([self.candidate(record_id="other"), self.candidate(tx_bytes=999)])
        self.assertEqual(len(self.service.context(self.request).evidence), 1)

    def test_missing_data_never_claims_host_safe_or_uses_mock_db(self):
        result = self.service.investigate(self.request)
        self.assertEqual(result.analysis.status, "no_data")
        self.assertFalse(result.is_threat)
        self.assertEqual(result.retention.action, "retain")
        self.assertIn("Collect missing", result.remediation)

    def test_baseline_excludes_current_window_and_separates_demo(self):
        self.history(kind="demo")
        self.ingest([self.candidate()])
        analysis = self.service.context(self.request)
        self.assertEqual(analysis.baseline.record_count, 0)
        self.history()
        analysis = self.service.context(self.request)
        self.assertEqual(analysis.baseline.record_count, 0)
        metrics = analysis.combined_facts[0]["behavioral_deviation_metrics"]
        self.assertEqual(metrics["baseline_session_count"], 5)
        self.assertGreaterEqual(metrics["baseline_span_seconds"], 4 * 24 * 60 * 60)
        self.assertEqual(analysis.encrypted_records, 1)

    def test_legacy_beaconing_and_exfiltration_rules_do_not_override_coverage_gate(self):
        self.history()
        self.ingest([self.candidate()])
        result = self.service.investigate(self.request)
        fact = result.analysis.combined_facts[0]
        self.assertEqual(fact["tx_rx_ratio"], 500000 / 1200)
        self.assertAlmostEqual(fact["timing_cv"], 0.02 / 60)
        self.assertEqual(fact["severity"], "NONE")
        self.assertFalse(result.analysis.signals)
        self.assertFalse(result.is_threat)
        self.assertEqual(result.retention.action, "summarize")

    def test_known_regular_backup_does_not_trigger_novel_destination_rules(self):
        self.history()
        self.ingest([self.candidate(dst_ip="192.0.2.10")])
        report = self.service.investigate(self.request)
        self.assertEqual(report.analysis.status, "no_anomaly")
        self.assertFalse(report.is_threat)
        recommendation = report.retention
        self.assertEqual(recommendation.action, "summarize")
        actual = len(json.dumps(recommendation.proposed_summary, separators=(",", ":")).encode())
        self.assertEqual(actual, recommendation.proposed_metadata_bytes)
        self.assertEqual(recommendation.input_metadata_bytes, report.analysis.evidence[0].serialized_bytes)
        self.assertTrue(recommendation.dry_run)

    def test_cleartext_is_filtered_and_missing_timing_is_not_a_beacon(self):
        self.history()
        self.ingest([self.candidate(protocol="HTTP")])
        self.assertEqual(self.service.context(self.request).encrypted_records, 0)
        self.ingest([self.candidate(
            record_id="no-timing", tx_bytes=600, timing_std_dev=None,
            interval_mean=None, interval_samples=None,
        )])
        report = self.service.investigate(self.request)
        self.assertEqual(report.analysis.status, "no_anomaly")
        self.assertIsNone(report.analysis.combined_facts[0]["timing_cv"])
        self.assertIn("timing_irregularity", report.analysis.combined_facts[0]["unavailable_checks"])
        self.assertEqual(report.retention.action, "summarize")

    def test_rule_boundaries_and_zero_receive_bytes(self):
        self.history()
        self.ingest([self.candidate(
            tx_bytes=120000, timing_std_dev=10, interval_mean=60,
        )])
        ratio_boundary = self.service.context(self.request)
        self.assertEqual(ratio_boundary.combined_facts[0]["tx_rx_ratio"], 100)
        self.assertFalse(ratio_boundary.signals)
        self.ingest([self.candidate(
            record_id="zero", rx_bytes=0, timing_std_dev=10, interval_mean=60,
        )])
        analysis = self.service.context(self.request)
        zero = next(fact for fact in analysis.combined_facts if fact["tx_rx_ratio"] is None)
        self.assertEqual(zero["tx_rate"], 500000 / 1800)
        self.assertEqual(zero["severity"], "NONE")
        self.ingest([self.candidate(
            record_id="both-zero", tx_bytes=0, rx_bytes=0, dst_ip="192.0.2.10",
        )])
        self.assertFalse(self.service.context(self.request).signals)

    def test_cold_start_indicator_is_not_asserted_as_confirmed_c2(self):
        self.ingest([self.candidate()])
        report = self.service.investigate(self.request)
        self.assertEqual(report.threat_type, "Undetermined")
        self.assertIsNone(report.is_threat)
        self.assertEqual(report.analysis.status, "ABSTAIN_INSUFFICIENT_DATA")
        self.assertEqual(report.analysis.baseline.status, "insufficient_history")

    def test_timing_cv_facts_preserve_boundary_and_sample_counts(self):
        self.history()
        self.ingest([
            self.candidate(record_id="cv-at", tx_bytes=600, timing_std_dev=3),
            self.candidate(record_id="cv-over", tx_bytes=600, timing_std_dev=3.0001),
            self.candidate(record_id="few-samples", tx_bytes=600, interval_samples=19),
        ])
        analysis = self.service.context(self.request)
        values = sorted(fact["timing_cv"] for fact in analysis.combined_facts)
        self.assertEqual(len(values), 3)
        self.assertAlmostEqual(values[0], 0.02 / 60)
        self.assertAlmostEqual(values[1], 0.05)
        self.assertAlmostEqual(values[2], 3.0001 / 60)
        few_samples = next(flow.record for flow in analysis.evidence if flow.record.interval_samples == 19)
        self.assertEqual(few_samples.timing_std_dev, 0.02)
        self.assertFalse(analysis.signals)

    def test_capacity_limit_returns_error_instead_of_partial_verdict(self):
        self.ingest([self.candidate(record_id=str(i)) for i in range(3)])
        with patch("eta_engine.MAX_WINDOW_RECORDS", 2), patch.dict(
            os.environ, {"ETA_API_TOKEN": "test-only"}
        ), self.client() as client:
            client.headers["Authorization"] = "Bearer test-only"
            for path in ("/api/v2/analysis", "/api/v2/investigate", "/api/v2/hunts"):
                response = client.post(path, json={"ip_address": "10.0.5.50", "use_llm": False})
                self.assertEqual(response.status_code, 413)
                self.assertIn("No partial verdict", response.json()["detail"])
        self.assertEqual(self.service.store.history(), [])

    def test_validated_timing_finiteness_timestamps_and_counter_direction(self):
        for changes in (
            {"timing_std_dev": float("nan")},
            {"interval_mean": None},
            {"interval_samples": 1000},
            {"tx_bytes": -1},
            {"tx_bytes": True},
            {"ended_at": "2026-01-01T10:00:00"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                MetadataRecord.model_validate(self.candidate(**changes))
        with self.assertRaises(ValidationError):
            MetadataBatch.model_validate({
                "exporter_id": "test", "source_kind": "live",
                "counter_mode": "cumulative", "records": [self.candidate()],
            })

    def test_reports_persist_and_hunts_deduplicate_across_restart(self):
        self.history()
        self.ingest([self.candidate()])
        first = self.service.hunt_recent(use_llm=False)
        self.assertEqual(len(first["report_ids"]), 1)
        fresh = HunterService(self.path)
        self.assertEqual(fresh.hunt_recent(use_llm=False)["report_ids"], [])
        restored = fresh.store.report(first["report_ids"][0])
        self.assertFalse(restored["is_threat"])
        self.assertEqual(len(fresh.store.history()), 1)

    def test_rest_auth_schema_conflict_and_history(self):
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-only"}), self.client() as client:
            self.assertEqual(client.get("/api/v2/status").status_code, 401)
            client.headers["Authorization"] = "Bearer test-only"
            body = {
                "exporter_id": "test", "source_kind": "live",
                "counter_mode": "delta", "records": [self.candidate()],
            }
            self.assertEqual(client.post("/api/v2/metadata", json=body).status_code, 201)
            body["records"][0]["tx_bytes"] = 42
            self.assertEqual(client.post("/api/v2/metadata", json=body).status_code, 409)
            self.assertEqual(client.post("/api/v2/analysis", json={"ip_address": "bad"}).status_code, 422)
            response = client.post("/api/v2/investigate", json=self.request.model_dump(mode="json"))
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(client.get("/api/v2/investigations").json()[0]["id"], response.json()["id"])
            self.assertEqual(client.get("/api/v2/investigations/missing").status_code, 404)
        with patch.dict(os.environ, {"ETA_API_TOKEN": ""}), self.client() as client:
            self.assertEqual(client.get("/api/v2/status").status_code, 503)

    def test_demo_sender_uses_receiver_and_never_populates_live_namespace(self):
        from examples.send_demo import main as send_demo

        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-only"}), self.client() as client:
            def receive(request, timeout):
                self.assertEqual(request.full_url, "http://127.0.0.1:8001/api/v2/metadata")
                response = client.post(
                    "/api/v2/metadata", content=request.data, headers=dict(request.headers),
                )
                self.assertEqual(response.status_code, 201, response.text)
                self.assertEqual(response.json()["accepted"], 12)
                return BytesIO(response.content)

            with patch("examples.send_demo.urlopen", side_effect=receive), redirect_stdout(StringIO()):
                send_demo(["--port", "8001"])
        self.assertEqual(self.service.context(self.request).status, "no_data")
        for ip in ("10.0.5.50", "10.0.3.30"):
            analysis = self.service.context(InvestigationRequest(
                ip_address=ip, source_kind="demo", use_llm=False,
            ))
            self.assertEqual(analysis.status, "ABSTAIN_INSUFFICIENT_DATA")
            self.assertTrue(all(
                fact["severity"] == "NONE" and fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
                for fact in analysis.combined_facts
            ))

    def test_llm_skips_empty_windows_but_can_detect_below_rule_thresholds(self):
        request = self.request.model_copy(update={"use_llm": True})
        with patch.object(self.service, "assess", side_effect=AssertionError("No data to analyze")):
            empty = self.service.investigate(request)
            self.assertEqual(empty.behavior_status, "skipped_no_data")
        self.history()
        self.ingest([self.candidate(tx_bytes=2400, timing_std_dev=30)])
        self.assertEqual(self.service.context(request).signals, [])
        with patch("eta_behavior.OpenAI") as factory:
            create = factory.return_value.__enter__.return_value.chat.completions.create
            create.side_effect = model_responses(decision_response())
            report = self.service.investigate(request)
            self.assertEqual(create.call_count, 2)
        self.assertTrue(report.is_threat)
        self.assertEqual(report.threat_type, "Unknown Anomaly")
        self.assertEqual(report.decision_source, "llm_behavioral")
        self.assertEqual(report.retention.action, "retain")
        self.assertEqual(report.behavior_analysis.tools_used, ["fetch_host_baseline", "retrieve_playbooks"])
        self.assertIsNone(report.llm_narrative)

    def test_behavior_model_receives_bounded_redacted_amx_context(self):
        self.history()
        self.ingest([
            self.candidate(ja3_hash="a" * 32),
            record("dns-context", self.now - timedelta(seconds=1), protocol="UDP", application="DNS",
                   dns_query_name="example.test"),
            record("http-context", self.now - timedelta(seconds=1), protocol="TCP", application="HTTP",
                   http_uri="https://user:password@example.test/path?secret=hidden#fragment"),
        ])
        with patch("eta_behavior.OpenAI") as factory:
            create = factory.return_value.__enter__.return_value.chat.completions.create
            create.side_effect = model_responses(decision_response())
            from eta_behavior import assess_behavior
            analysis = self.service.context(self.request.model_copy(update={
                "use_llm": True, "window_minutes": 60,
            }))
            assess_behavior(analysis)
            content = create.call_args_list[0].kwargs["messages"][1]["content"]
        self.assertIn("a" * 32, content)
        self.assertIn("example.test", content)
        self.assertIn("https://example.test/path", content)
        self.assertNotIn("secret=hidden", content)
        self.assertNotIn("password", content)
        self.assertNotIn("fragment", content)

    def test_behavior_model_receives_simulated_instance_with_provenance(self):
        source = "172.20.0.3"
        from eta_behavior import assess_behavior
        from eta_engine import SimulatedEnrichment
        self.ingest([
            record(f"sim-history-{i}", self.now - timedelta(days=i), src_ip=source,
                   tls_version="TLS 1.3")
            for i in range(1, 6)
        ], kind="demo")
        candidate = self.candidate(src_ip=source, simulated_enrichment=SimulatedEnrichment(
            provenance="simulated_lab", src_instance_name="web-server-node-3",
        ).model_dump())
        self.ingest([candidate], kind="demo")
        responses = model_responses(decision_response())
        responses[0].choices[0].message.tool_calls[0].function.arguments = json.dumps({"ip_address": source})
        with patch("eta_behavior.OpenAI") as factory:
            create = factory.return_value.__enter__.return_value.chat.completions.create
            create.side_effect = responses
            analysis = self.service.context(self.request.model_copy(update={
                "ip_address": source, "source_kind": "demo", "use_llm": True, "window_minutes": 60,
            }))
            assess_behavior(analysis)
            messages = create.call_args_list[0].kwargs["messages"]
            payload = json.loads(messages[1]["content"])
        self.assertEqual(payload["simulated_instance_context"], [{
            "flow": 1,
            "simulated_enrichment": {
                "provenance": "simulated_lab", "mock_flow_id": None, "data_source": "mock",
                "is_simulated": True, "src_instance_id": None, "src_instance_name": "web-server-node-3",
                "dst_instance_id": None, "dst_instance_name": None,
            },
        }])
        self.assertEqual(payload["endpoint_identity_context"][0]["record_source"]["record_status"], "simulated")
        self.assertIn("must not raise confidence", messages[0]["content"])

    def test_llm_can_dismiss_rule_false_positive_without_changing_math(self):
        baseline = [
            record(
                f"history-{i}", self.now - timedelta(days=i), dst_ip="8.8.8.8",
                tx_bytes=100 * i, rx_bytes=100, ja3_hash="a" * 32, ja3s_hash="b" * 32,
                tls_version="TLS 1.3",
            )
            for i in range(1, 6)
        ]
        current = self.candidate(
            dst_ip="1.1.1.1", tx_bytes=500_000, rx_bytes=1_200,
            ja3_hash="c" * 32, ja3s_hash="b" * 32,
        )
        request = self.request.model_copy(update={"use_llm": True, "source_kind": "demo"})

        def lookup(ip):
            return {
                "scope": "public", "country": "United States",
                "asn": 15169 if ip == "8.8.8.8" else 13335,
                "asn_name": "Test fixture ASN", "country_status": "available",
                "asn_status": "available", "provider": "test fixture",
                "lookup_at": self.now, "country_database_build_date": self.now,
                "asn_database_build_date": self.now, "country_database_freshness": "fresh",
                "asn_database_freshness": "fresh",
            }

        with patch("eta_engine.lookup_endpoint", side_effect=lookup):
            self.ingest(baseline, kind="demo")
            self.ingest([current], kind="demo")
        math_before = self.service.context(request).model_dump(mode="json")
        self.assertTrue(math_before["signals"])
        with patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = model_responses(
                decision_response("Expected Behavior", "expected")
            )
            report = self.service.investigate(request)
        self.assertFalse(report.is_threat)
        self.assertEqual(report.threat_type, "None")
        self.assertTrue(report.analysis.signals)
        self.assertEqual(report.analysis.model_dump(mode="json"), math_before)
        self.assertEqual(report.retention.action, "retain")  # Model cannot discard rule-flagged evidence.

    def test_llm_rejects_invented_facts_and_does_not_save_report(self):
        self.ingest([self.candidate()])
        request = self.request.model_copy(update={"use_llm": True})
        with patch("eta_behavior.OpenAI") as factory:
            responses = model_responses(decision_response(fact_ids=["invented", "baseline.record_count"]))
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = [
                *responses, responses[-1],
            ]
            with self.assertRaisesRegex(BehaviorAnalysisError, "invented fact"):
                self.service.investigate(request)
        self.assertEqual(self.service.store.history(), [])

    def test_invalid_model_output_is_retried_with_validation_feedback(self):
        self.history()
        self.ingest([self.candidate()])
        invalid = model_responses(decision_response(fact_ids=["flow1.tx_rate", "baseline.record_count"]))
        corrected = model_responses(decision_response())[-1]
        with patch("eta_behavior.OpenAI") as factory:
            create = factory.return_value.__enter__.return_value.chat.completions.create
            create.side_effect = [*invalid, corrected]
            report = self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(create.call_count, 3)
        self.assertEqual(report.threat_type, "Unknown Anomaly")
        self.assertIn("Each finding must cite", str(create.call_args.kwargs["messages"]))

    def test_no_matching_playbook_is_unknown_not_invented_malware(self):
        self.history()
        self.ingest([self.candidate()])
        with patch("eta_behavior.retrieve_playbooks", return_value=[]), patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = model_responses(
                decision_response()
            )
            report = self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(report.threat_type, "Unknown Anomaly")
        self.assertEqual(report.playbooks, [])
        self.assertTrue(report.is_threat)

    def test_missing_history_can_result_in_model_inconclusive(self):
        self.ingest([self.candidate()])
        with patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = model_responses(
                decision_response(
                    "Insufficient Evidence", "inconclusive",
                    fact_ids=["flow1.tx_rx_ratio"],
                )
            )
            report = self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(report.threat_type, "Undetermined")
        self.assertFalse(report.is_threat)
        self.assertEqual(report.retention.action, "retain")

    def test_missing_tool_calls_are_error_not_math_fallback(self):
        self.ingest([self.candidate()])
        with patch("eta_behavior.OpenAI") as factory:
            create = factory.return_value.__enter__.return_value.chat.completions.create
            create.return_value = SimpleNamespace(choices=[
                SimpleNamespace(message=SimpleNamespace(content="No tools needed", tool_calls=None)),
            ])
            with self.assertRaisesRegex(BehaviorAnalysisError, "did not retrieve both"):
                self.service.investigate(self.request.model_copy(update={"use_llm": True}))
            self.assertEqual(create.call_count, 3)
        self.assertEqual(self.service.store.history(), [])

    def test_incomplete_history_cannot_be_reported_as_expected(self):
        self.ingest([self.candidate()])
        responses = model_responses(decision_response("Expected Behavior", "expected"))
        with patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = [
                *responses, responses[-1],
            ]
            with self.assertRaisesRegex(BehaviorAnalysisError, "requires a ready baseline"):
                self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(self.service.store.history(), [])

    def test_model_cannot_upgrade_coverage_abstention(self):
        self.ingest([self.candidate()])
        responses = model_responses(decision_response())
        with patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = [
                *responses, responses[-1],
            ]
            with self.assertRaisesRegex(BehaviorAnalysisError, "coverage abstention cannot be upgraded"):
                self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(self.service.store.history(), [])

    def test_specific_c2_label_requires_timing_fact_and_retrieved_playbook(self):
        self.history()
        self.ingest([self.candidate()])
        responses = model_responses(decision_response(
            category="C2 Beaconing", fact_ids=["flow1.tx_rate"], playbook_ids=["PB-C2"]
        ))
        with patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = [
                *responses, responses[-1],
            ]
            with self.assertRaisesRegex(BehaviorAnalysisError, "requires measured timing"):
                self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(self.service.store.history(), [])

    def test_model_cannot_ignore_an_encrypted_record(self):
        self.history()
        self.ingest([self.candidate(), self.candidate(record_id="other")])
        responses = model_responses(decision_response())
        with patch("eta_behavior.OpenAI") as factory:
            factory.return_value.__enter__.return_value.chat.completions.create.side_effect = [
                *responses, responses[-1],
            ]
            with self.assertRaisesRegex(BehaviorAnalysisError, "did not cover every encrypted record"):
                self.service.investigate(self.request.model_copy(update={"use_llm": True}))
        self.assertEqual(self.service.store.history(), [])

    def test_model_timeout_returns_504_and_no_saved_report(self):
        from openai import APITimeoutError

        self.ingest([self.candidate()])
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-only"}), self.client() as client:
            client.headers["Authorization"] = "Bearer test-only"
            with patch.object(self.service, "assess", side_effect=APITimeoutError(
                request=httpx.Request("POST", "http://localhost:11434")
            )):
                response = client.post("/api/v2/investigate", json={"ip_address": "10.0.5.50"})
                self.assertEqual(response.status_code, 504)
                response = client.post("/api/v2/hunts")
                self.assertEqual(response.status_code, 504)
        self.assertEqual(self.service.store.history(), [])

    def test_scheduled_hunts_use_llm_and_preserve_pending_on_failure(self):
        from openai import APIConnectionError

        self.history()
        self.ingest([self.candidate()])
        with patch.dict(os.environ, {"ETA_HUNT_USE_LLM": "true"}), patch("eta_behavior.OpenAI") as factory:
            create = factory.return_value.__enter__.return_value.chat.completions.create
            create.side_effect = APIConnectionError(request=httpx.Request("POST", "http://localhost:11434"))
            with self.assertRaises(APIConnectionError):
                self.service.hunt_recent()
            self.assertEqual(self.service.store.history(), [])
            create.side_effect = model_responses(decision_response())
            result = self.service.hunt_recent()
        report = self.service.store.report(result["report_ids"][0])
        self.assertEqual(report["decision_source"], "llm_behavioral")
        self.assertEqual(self.service.hunt_recent(use_llm=False)["report_ids"], [])

    def test_old_reports_still_validate_and_scheduled_llm_can_be_disabled(self):
        report = self.service.investigate(self.request).model_dump(mode="json")
        for key in ("behavior_analysis", "behavior_status", "decision_source"):
            del report[key]
        self.assertEqual(InvestigationReport.model_validate(report).decision_source, "local_math")
        with patch.dict(os.environ, {"ETA_HUNT_USE_LLM": "false"}):
            self.assertFalse(scheduled_llm_enabled())
        with patch.dict(os.environ, {"ETA_HUNT_USE_LLM": "invalid"}):
            with self.assertRaises(ValueError):
                scheduled_llm_enabled()

    @unittest.skipUnless(os.environ.get("ETA_TEST_OLLAMA") == "true", "Opt-in real Ollama integration")
    def test_real_ollama_behavior_tool_loop_and_saved_report(self):
        records = [
            record(f"history-{i}", self.now - timedelta(days=i)) for i in range(1, 6)
        ] + [self.candidate()]
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-only"}), self.client() as client:
            client.headers["Authorization"] = "Bearer test-only"
            response = client.post("/api/v2/metadata", json={
                "exporter_id": "integration-demo", "source_kind": "demo",
                "counter_mode": "delta", "records": records,
            })
            self.assertEqual(response.status_code, 201, response.text)
            response = client.post("/api/v2/investigate", json={
                "ip_address": "10.0.5.50", "source_kind": "demo", "use_llm": True,
            })
            self.assertEqual(response.status_code, 200, response.text)
            report = response.json()
            self.assertEqual(report["decision_source"], "llm_behavioral")
            self.assertTrue(report["is_threat"], report["behavior_analysis"]["decision"])
            self.assertEqual(
                set(report["behavior_analysis"]["tools_used"]),
                {"fetch_host_baseline", "retrieve_playbooks"},
            )
            self.assertEqual(
                client.get("/api/v2/investigations/" + report["id"]).json(), report,
            )
            print("Real Ollama assessment:", report["threat_type"])
            below = record(
                "below-threshold", self.now - timedelta(seconds=2), src_ip="10.0.3.30",
                dst_ip="198.51.100.40", tx_bytes=2400, timing_std_dev=30,
            )
            histories = [
                record(f"other-{i}", self.now - timedelta(days=i), src_ip="10.0.3.30")
                for i in range(1, 6)
            ]
            response = client.post("/api/v2/metadata", json={
                "exporter_id": "integration-demo", "source_kind": "demo",
                "counter_mode": "delta", "records": [*histories, below],
            })
            self.assertEqual(response.status_code, 201, response.text)
            response = client.post("/api/v2/investigate", json={
                "ip_address": "10.0.3.30", "source_kind": "demo", "use_llm": True,
            })
            self.assertEqual(response.status_code, 200, response.text)
            report = response.json()
            self.assertEqual(report["analysis"]["signals"], [])
            self.assertEqual(report["behavior_status"], "assessed")
            self.assertEqual(report["decision_source"], "llm_behavioral")
            print("Real below-threshold Ollama assessment:", report["behavior_analysis"]["decision"]["verdict"])

    def test_llm_connection_error_is_explicit_and_does_not_save_report(self):
        from openai import APIConnectionError

        self.ingest([self.candidate()])
        with patch.dict(os.environ, {"ETA_API_TOKEN": "test-only"}), self.client() as client:
            client.headers["Authorization"] = "Bearer test-only"
            with patch.object(self.service, "assess", side_effect=APIConnectionError(
                request=httpx.Request("POST", "http://localhost:11434/v1/chat/completions")
            )):
                response = client.post("/api/v2/investigate", json={"ip_address": "10.0.5.50"})
                self.assertEqual(response.status_code, 503)
        self.assertEqual(self.service.store.history(), [])

    def test_scheduler_stops_and_surfaces_database_failure(self):
        called = threading.Event()

        def fail():
            called.set()
            raise sqlite3.OperationalError("test database unavailable")

        scheduler = HuntScheduler(self.service, 60)
        with patch.object(self.service, "hunt_recent", side_effect=fail):
            scheduler.start()
            self.assertTrue(called.wait(3))
            scheduler.stop()
        self.assertFalse(scheduler.thread.is_alive())
        self.assertIn("test database unavailable", self.service.last_hunt_error)


class BenchmarkTests(unittest.TestCase):
    def test_detection_metrics_keep_abstentions_and_errors_visible(self):
        from examples.benchmark_model import CaseResult, metrics

        results = [
            CaseResult("tp", True, "suspicious", True),
            CaseResult("fp", False, "suspicious", False),
            CaseResult("tn", False, "expected", False),
            CaseResult("fn", True, "expected", True),
            CaseResult("uncertain", True, "inconclusive", False),
            CaseResult("failed", False, None, False, error="Model failure"),
        ]
        measured = metrics(results)
        self.assertEqual(
            [measured[key] for key in ("true_positives", "false_positives", "true_negatives", "false_negatives")],
            [1, 1, 1, 1],
        )
        for key in ("precision_percent", "recall_percent", "f1_percent", "false_positive_rate_percent"):
            self.assertEqual(measured[key], 50.0)
        self.assertEqual(measured["decisive_coverage_percent"], 66.67)
        self.assertEqual(measured["all_positive_alert_recall_percent"], 33.33)
        self.assertEqual(measured["all_benign_false_alert_rate_percent"], 33.33)
        self.assertEqual(measured["abstentions"], 1)
        self.assertEqual(measured["errors"], 1)
        self.assertEqual(metrics(results, math_only=True)["recall_percent"], 66.67)
        self.assertIsNone(metrics([])["precision_percent"])
        abstained = metrics([CaseResult("uncertain", True, "inconclusive", False)])
        self.assertIsNone(abstained["recall_percent"])
        self.assertEqual(abstained["all_positive_alert_recall_percent"], 0.0)
        with self.assertRaises(ValueError):
            metrics([CaseResult("missing", True, None, False)])

    def test_synthetic_cases_are_isolated_and_model_failures_are_not_predictions(self):
        from examples.benchmark_model import SCENARIOS, evaluate_case

        now = utc_now()
        with patch.object(HunterService, "assess", side_effect=BehaviorAnalysisError("test model failure")):
            suspicious = evaluate_case(SCENARIOS[0], now)
            routine = evaluate_case(SCENARIOS[6], now)
        self.assertFalse(suspicious.math_alert)
        self.assertFalse(routine.math_alert)
        for result in (suspicious, routine):
            self.assertIsNone(result.prediction)
            self.assertIn("test model failure", result.error)
            self.assertEqual(result.analysis.status, "ABSTAIN_INSUFFICIENT_DATA")
            self.assertEqual(result.analysis.baseline.record_count, 0)
            self.assertIn(
                "unobserved_encryption",
                result.analysis.combined_facts[0]["abstention_reason_codes"],
            )
            self.assertEqual(result.analysis.encrypted_records, 0)
            self.assertEqual(result.analysis.source_kind, "demo")

    def test_all_benchmark_fixtures_are_valid_and_labels_are_not_rule_outputs(self):
        from examples.benchmark_model import SCENARIOS, make_batch

        now = utc_now()
        with tempfile.TemporaryDirectory() as tmp:
            for scenario in SCENARIOS:
                with self.subTest(scenario=scenario.name):
                    service = HunterService(str(Path(tmp) / f"{scenario.name}.sqlite3"))
                    batch = make_batch(scenario, now)
                    service.store.ingest(batch)
                    analysis = service.context(InvestigationRequest(
                        ip_address="10.0.5.50", source_kind="demo", as_of=now, use_llm=False,
                    ))
                    self.assertEqual(analysis.baseline.record_count, 0)
                    self.assertEqual(
                        analysis.combined_facts[0]["detection_status"],
                        "ABSTAIN_INSUFFICIENT_DATA",
                    )
                    self.assertIn(
                        "unobserved_encryption",
                        analysis.combined_facts[0]["abstention_reason_codes"],
                    )
                    self.assertEqual(analysis.encrypted_records, 0)
                    self.assertFalse(analysis.signals)


class MCPTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_stdio_mcp_handshake_tools_and_validation(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "mcp.sqlite3")
            store = Store(path)
            now = utc_now()
            store.ingest(MetadataBatch.model_validate({
                "exporter_id": "mcp-test", "source_kind": "live", "counter_mode": "delta",
                "records": [record("current", now - timedelta(seconds=1), tls_version="TLS 1.3")],
            }))
            params = StdioServerParameters(
                command=sys.executable, args=[str(root / "mcp_server.py")],
                env={**os.environ, "ETA_DB_PATH": path},
            )
            async with asyncio.timeout(30):
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = await session.list_tools()
                        self.assertEqual(
                            {tool.name for tool in tools.tools},
                            {"analyze_host", "fetch_host_baseline", "retrieve_playbooks", "assess_host_behavior"},
                        )
                        result = await session.call_tool("analyze_host", {"ip_address": "10.0.5.50"})
                        self.assertFalse(result.isError)
                        if result.structuredContent is None:
                            self.fail("Analysis must have structured MCP output")
                        self.assertEqual(result.structuredContent["encrypted_records"], 1)
                        baseline = await session.call_tool(
                            "fetch_host_baseline", {"ip_address": "10.0.5.50"}
                        )
                        self.assertFalse(baseline.isError)
                        if baseline.structuredContent is None:
                            self.fail("Baseline must have structured MCP output")
                        self.assertEqual(baseline.structuredContent["status"], "insufficient_history")
                        playbooks = await session.call_tool("retrieve_playbooks", {"query": "beaconing"})
                        self.assertFalse(playbooks.isError)
                        self.assertTrue(any(
                            isinstance(block, TextContent) and "PB-C2" in block.text
                            for block in playbooks.content
                        ))
                        invalid = await session.call_tool("analyze_host", {"ip_address": "invalid"})
                        self.assertTrue(invalid.isError)


if __name__ == "__main__":
    unittest.main()
