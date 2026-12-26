import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

import pytest
from openai import OpenAIError

from eta_behavior import (
    BaselineQuery, TOOLS,
    BehaviorDecisionMissingError,
    BehaviorToolArgumentsError,
    assess_behavior,
)
from eta_engine import utc_now
from eta_service import HunterService, InvestigationRequest
from examples.benchmark_model import (
    SCENARIOS,
    CaseResult,
    make_batch,
    make_scoring_batch,
    metrics,
)


class FakeOllama:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def create(self, **kwargs):
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


def response_with_tools(*calls):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content=None, tool_calls=list(calls),
    ))])


def tool_call(call_id, name, arguments):
    return SimpleNamespace(
        type="function", id=call_id,
        function=SimpleNamespace(name=name, arguments=json.dumps(arguments)),
    )


def decision_response():
    decision = {
        "verdict": "suspicious",
        "summary": "The current flow has measured outbound and timing anomalies.",
        "findings": [{
            "category": "C2 Beaconing", "confidence": "medium",
            "fact_ids": ["flow1.timing_cv"],
            "baseline_fact_ids": ["baseline.record_count"],
            "playbook_ids": ["PB-C2"],
            "rationale": "Timing evidence differs from the established baseline.",
            "alternative_explanations": ["An authorized scheduled task may explain the pattern."],
            "missing_context": ["Endpoint process ownership"],
        }],
    }
    return SimpleNamespace(choices=[SimpleNamespace(
        finish_reason="stop",
        message=SimpleNamespace(content=json.dumps(decision), tool_calls=None),
    )])


def scoring_analysis(scenario):
    now = utc_now()
    with tempfile.TemporaryDirectory(prefix="eta-scoring-test-") as tmp:
        service = HunterService(str(Path(tmp) / "case.sqlite3"))
        service.store.ingest(make_scoring_batch(scenario, now))
        return service.context(InvestigationRequest(
            ip_address="10.0.5.50", source_kind="demo", as_of=now, use_llm=False,
        ))


def test_threat_and_benign_cases_pass_gate_before_ollama():
    threat = scoring_analysis(SCENARIOS[0])
    benign = scoring_analysis(SCENARIOS[6])

    assert threat.eligible_records == benign.eligible_records == 1
    assert threat.status != "ABSTAIN_INSUFFICIENT_DATA"
    assert benign.status != "ABSTAIN_INSUFFICIENT_DATA"
    assert threat.combined_facts[0]["evidence_confidence_score"] > 0.8
    assert benign.combined_facts[0]["evidence_confidence_score"] > 0.8
    assert any(value is True for value in threat.combined_facts[0]["flags"].values())
    assert not any(value is True for value in benign.combined_facts[0]["flags"].values())


def test_original_missing_evidence_fixture_remains_gate_regression():
    now = utc_now()
    with tempfile.TemporaryDirectory(prefix="eta-missing-evidence-") as tmp:
        service = HunterService(str(Path(tmp) / "case.sqlite3"))
        service.store.ingest(make_batch(SCENARIOS[0], now))
        analysis = service.context(InvestigationRequest(
            ip_address="10.0.5.50", source_kind="demo", as_of=now, use_llm=False,
        ))

    assert analysis.status == "ABSTAIN_INSUFFICIENT_DATA"
    assert "unobserved_encryption" in analysis.combined_facts[0]["abstention_reason_codes"]


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_all_scoring_cases_reach_deterministic_scoring(scenario):
    analysis = scoring_analysis(scenario)

    assert analysis.eligible_records == 1
    assert analysis.status != "ABSTAIN_INSUFFICIENT_DATA"
    assert analysis.combined_facts[0]["evidence_confidence_score"] > 0.8


def test_valid_ollama_decision_is_strictly_validated():
    analysis = scoring_analysis(SCENARIOS[0])
    responses = [response_with_tools(
        tool_call("baseline", "fetch_host_baseline", {"ip_address": analysis.ip_address}),
        tool_call("playbooks", "retrieve_playbooks", {"query": "timing beaconing outbound ratio"}),
    ), decision_response()]

    with patch("eta_behavior.OpenAI", return_value=FakeOllama(responses)):
        assessment = assess_behavior(analysis)

    assert assessment.decision.verdict == "suspicious"
    assert assessment.tools_used == ["fetch_host_baseline", "retrieve_playbooks"]


def test_baseline_schema_and_validator_accept_only_ip_addresses():
    baseline_schema = cast(dict[str, Any], TOOLS[0]["function"])["parameters"]["properties"]["ip_address"]

    assert baseline_schema["format"] == "ip-address"
    assert str(BaselineQuery.model_validate({"ip_address": "10.0.5.50"}).ip_address) == "10.0.5.50"
    assert str(BaselineQuery.model_validate({"ip_address": "2001:db8::50"}).ip_address) == "2001:db8::50"
    with pytest.raises(ValueError):
        BaselineQuery.model_validate({"ip_address": "not-an-ip"})


def test_playbook_tool_schema_does_not_accept_baseline_argument():
    playbook_schema = cast(dict[str, Any], TOOLS[1]["function"])["parameters"]

    assert playbook_schema["required"] == ["query"]
    assert playbook_schema["additionalProperties"] is False


def test_invalid_tool_arguments_are_terminal_and_classified():
    analysis = scoring_analysis(SCENARIOS[0])
    response = response_with_tools(tool_call(
        "bad", "fetch_host_baseline", {"ip_address": "not-an-ip"},
    ))

    with patch("eta_behavior.OpenAI", return_value=FakeOllama([response])):
        with pytest.raises(BehaviorToolArgumentsError, match="Invalid behavioral tool arguments"):
            assess_behavior(analysis)


def test_tool_only_output_has_missing_decision_error():
    analysis = scoring_analysis(SCENARIOS[0])
    responses = [response_with_tools(
        tool_call("baseline", "fetch_host_baseline", {"ip_address": analysis.ip_address}),
        tool_call("playbooks", "retrieve_playbooks", {"query": "timing beaconing outbound ratio"}),
    ), SimpleNamespace(choices=[SimpleNamespace(
        finish_reason="stop", message=SimpleNamespace(content=None, tool_calls=None),
    )])]

    with patch("eta_behavior.OpenAI", return_value=FakeOllama(responses)):
        with pytest.raises(BehaviorDecisionMissingError, match="no behavioral decision content"):
            assess_behavior(analysis)


def test_ollama_transport_failure_is_distinct():
    analysis = scoring_analysis(SCENARIOS[0])
    with patch("eta_behavior.OpenAI", return_value=FakeOllama([OpenAIError("connection refused")])):
        with pytest.raises(OpenAIError, match="connection refused"):
            assess_behavior(analysis)


def test_metrics_separate_valid_predictions_abstentions_and_errors():
    results = [
        CaseResult("threat", True, "suspicious", True),
        CaseResult("benign", False, "inconclusive", False),
        CaseResult("failed", True, None, False, error="invalid arguments"),
    ]

    result = metrics(results)

    assert result["errors"] == 1
    assert result["abstentions"] == 1
    assert result["valid_prediction_coverage_percent"] == 33.33
    assert result["accuracy_percent"] == 100.0
    assert result["accuracy_denominator"] == 1
    assert result["false_negatives"] == 0
