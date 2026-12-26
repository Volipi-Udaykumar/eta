"""Evaluate local Ollama on labeled synthetic scenarios, never live metadata."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import platform
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from typing import Literal
from urllib.request import urlopen

from openai import OpenAIError

from eta_behavior import (
    MODEL, BehaviorAnalysisError, BehaviorDecision, BehaviorDecisionMissingError,
    BehaviorToolArgumentsError, inference_timeout,
)
from eta_engine import Analysis, MetadataBatch, MetadataRecord, utc_now
from eta_service import HunterService, InvestigationRequest

log = logging.getLogger("eta-hunter")
Prediction = Literal["suspicious", "expected", "inconclusive"]


@dataclass(frozen=True)
class Scenario:
    name: str
    expected_threat: bool
    description: str
    tx_bytes: int = 600
    rx_bytes: int = 1200
    timing_std_dev: float = 10.0
    new_destination: bool = False
    protocol: str = "TLS 1.3"
    baseline_tx_bytes: int = 600
    baseline_rx_bytes: int = 1200
    baseline_timing_std_dev: float = 10.0


SCENARIOS = (
    Scenario("c2_and_upload", True, "Simulated unauthorized regular callback and upload.",
             tx_bytes=500000, timing_std_dev=0.02, new_destination=True),
    Scenario("low_volume_c2", True, "Simulated unauthorized low-volume periodic callback.",
             timing_std_dev=0.02, new_destination=True),
    Scenario("jittered_c2", True, "Simulated unauthorized callback just above the timing rule threshold.",
             timing_std_dev=3.6, new_destination=True),
    Scenario("new_destination_exfil", True, "Simulated unauthorized irregular upload to a new destination.",
             tx_bytes=500000, new_destination=True),
    Scenario("zero_reply_exfil", True, "Simulated unauthorized outbound transfer with no received bytes.",
             tx_bytes=500000, rx_bytes=0, new_destination=True),
    Scenario("known_destination_exfil", True, "Simulated unauthorized upload through a previously seen destination.",
             tx_bytes=500000),
    Scenario("routine_tls", False, "Simulated routine encrypted traffic matching history."),
    Scenario("routine_ssh", False, "Simulated authorized SSH traffic matching history.",
             protocol="SSH-2.0", tx_bytes=45000, rx_bytes=210000,
             baseline_tx_bytes=45000, baseline_rx_bytes=210000),
    Scenario("routine_quic_download", False, "Simulated authorized download matching history.",
             protocol="QUIC", tx_bytes=18400, rx_bytes=2350000,
             baseline_tx_bytes=18400, baseline_rx_bytes=2350000),
    Scenario("established_backup", False, "Simulated authorized asymmetric backup matching history.",
             tx_bytes=500000, baseline_tx_bytes=500000),
    Scenario("established_health_check", False, "Simulated authorized periodic health check matching history.",
             timing_std_dev=0.02, baseline_timing_std_dev=0.02),
    Scenario("new_authorized_health_check", False,
             "Simulated authorized new periodic service; authorization is not observable in metadata.",
             timing_std_dev=0.02, new_destination=True),
)


@dataclass
class CaseResult:
    name: str
    expected_threat: bool
    prediction: Prediction | None
    math_alert: bool
    error: str | None = None
    decision: BehaviorDecision | None = None
    analysis: Analysis | None = None
    gate_status: str = "unknown"
    gate_reason: str | None = None
    deterministic_status: str = "not_run"
    comparator_outcome: str = "not_run"
    model_error_kind: str | None = None


def make_batch(scenario: Scenario, as_of: datetime) -> MetadataBatch:
    def observation(key: str, end: datetime, current: bool) -> MetadataRecord:
        return MetadataRecord(
            record_id=key, src_ip="10.0.5.50",
            dst_ip="198.51.100.40" if current and scenario.new_destination else "192.0.2.10",
            dst_port=22 if scenario.protocol == "SSH-2.0" else 443,
            protocol=scenario.protocol, started_at=end - timedelta(minutes=30), ended_at=end,
            tx_bytes=scenario.tx_bytes if current else scenario.baseline_tx_bytes,
            rx_bytes=scenario.rx_bytes if current else scenario.baseline_rx_bytes,
            timing_std_dev=scenario.timing_std_dev if current else scenario.baseline_timing_std_dev,
            interval_mean=60.0, interval_samples=30,
        )

    return MetadataBatch(
        exporter_id="synthetic-evaluation", source_kind="demo", counter_mode="delta",
        records=[
            observation(f"history-{i}", as_of - timedelta(days=i), False) for i in range(1, 6)
        ] + [observation("current", as_of - timedelta(seconds=10), True)],
    )


def make_scoring_batch(scenario: Scenario, as_of: datetime) -> MetadataBatch:
    """Build test-only evidence that satisfies the verified-observation contract.

    This is intentionally separate from ``make_batch``: the latter remains a
    missing-evidence regression fixture and must continue to exercise abstention.
    """
    batch = make_batch(scenario, as_of)
    records = []
    for record in batch.records:
        current = record.record_id == "current"
        if not current:
            index = int(record.record_id.rsplit("-", 1)[1])
            offset = index - 3
            record = record.model_copy(update={
                "tx_bytes": max(1, record.tx_bytes + offset * max(1, record.tx_bytes // 10)),
                "rx_bytes": max(1, record.rx_bytes + offset * max(1, record.rx_bytes // 10)),
                "timing_std_dev": record.timing_std_dev * (1 + offset * 0.05),
            })
        records.append(record.model_copy(update={
            "tls_version": "TLS 1.3", "cipher_suite": "TLS_AES_128_GCM_SHA256",
            "dst_asn": 999 if current and scenario.new_destination else 100,
            "dst_country": "US",
            "ja3_hash": "a" * 32, "ja3s_hash": "b" * 32,
        }))
    return batch.model_copy(update={"records": records})


def evaluate_case(scenario: Scenario, as_of: datetime, *, scoring: bool = False) -> CaseResult:
    # Every case gets independent history, regardless of ETA_DB_PATH or previous demos.
    with tempfile.TemporaryDirectory(prefix="eta-benchmark-") as tmp:
        service = HunterService(str(Path(tmp) / "eta.sqlite3"))
        service.store.ingest(make_scoring_batch(scenario, as_of) if scoring else make_batch(scenario, as_of))
        request = InvestigationRequest(ip_address="10.0.5.50", source_kind="demo", as_of=as_of)
        analysis = service.context(request)
        gate_status = "pass" if analysis.eligible_records else "abstain"
        gate_reason = None if analysis.eligible_records else "; ".join(
            dict.fromkeys(code for fact in analysis.combined_facts for code in fact["abstention_reason_codes"])
        ) or analysis.status
        result = CaseResult(
            name=scenario.name, expected_threat=scenario.expected_threat,
            prediction=None, math_alert=bool(analysis.signals), analysis=analysis,
            gate_status=gate_status, gate_reason=gate_reason,
            deterministic_status=analysis.status,
            comparator_outcome="alert" if analysis.signals else "no_alert",
        )
        try:
            report = service.investigate(request)
            if report.behavior_analysis is None or report.decision_source != "llm_behavioral":
                raise BehaviorAnalysisError("Benchmark did not receive an LLM behavioral decision")
            result.decision = report.behavior_analysis.decision
            result.prediction = result.decision.verdict
        except (OpenAIError, BehaviorAnalysisError) as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            result.model_error_kind = (
                "invalid_arguments" if isinstance(exc, BehaviorToolArgumentsError) else
                "missing_decision" if isinstance(exc, BehaviorDecisionMissingError) else
                "transport" if isinstance(exc, OpenAIError) else
                "contract"
            )
            log.error("Benchmark case %s failed: %s", scenario.name, result.error)
        return result


def metrics(results: list[CaseResult], *, math_only: bool = False) -> dict[str, int | float | None]:
    tp = fp = tn = fn = abstentions = errors = 0
    for result in results:
        if math_only:
            alert = result.math_alert
        elif result.error is not None:
            errors += 1
            continue
        elif result.prediction == "inconclusive":
            abstentions += 1
            continue
        elif result.prediction in {"suspicious", "expected"}:
            alert = result.prediction == "suspicious"
        else:
            raise ValueError("A case without a prediction must have an explicit error")
        if result.expected_threat:
            tp += int(alert)
            fn += int(not alert)
        else:
            fp += int(alert)
            tn += int(not alert)

    def percent(numerator: int, denominator: int) -> float | None:
        return round(100 * numerator / denominator, 2) if denominator else None

    total = len(results)
    attempted = len(results) if math_only else sum(
        result.error is None and result.prediction in {"suspicious", "expected"}
        for result in results
    )
    positives = sum(result.expected_threat for result in results)
    return {
        "total_cases": total, "true_positives": tp, "false_positives": fp,
        "true_negatives": tn, "false_negatives": fn,
        "abstentions": abstentions, "errors": errors,
        "decisive_coverage_percent": percent(tp + fp + tn + fn, total),
        "precision_percent": percent(tp, tp + fp),
        "recall_percent": percent(tp, tp + fn),
        "f1_percent": percent(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate_percent": percent(fp, fp + tn),
        "all_positive_alert_recall_percent": percent(tp, positives),
        "all_benign_false_alert_rate_percent": percent(fp, total - positives),
        "valid_prediction_coverage_percent": percent(attempted, total),
        "accuracy_percent": percent(tp + tn, attempted),
        "accuracy_denominator": attempted,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("benchmark-results.json"))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    with urlopen("http://localhost:11434/api/tags", timeout=5) as response:
        installed = json.load(response)["models"]
    model = next((item for item in installed if item["name"] == MODEL), None)
    if model is None:
        parser.error(f"Local {MODEL} model not found; run ollama pull {MODEL}")

    as_of = utc_now()
    results = []
    for index, scenario in enumerate(SCENARIOS, start=1):
        print(f"[{index}/{len(SCENARIOS)}] {scenario.name}", flush=True)
        result = evaluate_case(scenario, as_of, scoring=True)
        results.append(result)
        print(f"  expected={'threat' if scenario.expected_threat else 'benign'}; "
              f"model={result.prediction or 'ERROR'}; math_alert={result.math_alert}", flush=True)

    root = Path(__file__).resolve().parents[1]
    report = {
        "benchmark": "eta-synthetic-v1", "started_at": as_of.isoformat(),
        "completed_at": utc_now().isoformat(), "model": model,
        "python": platform.python_version(),
        "packages": {name: version(name) for name in ("openai", "pydantic")},
        "inference_timeout_seconds": inference_timeout(),
        "source_sha256": {
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("eta_engine.py", "eta_behavior.py", "eta_service.py", "examples/benchmark_model.py")
        },
        "limitations": [
            "12 hand-authored synthetic scenarios; not an independent or representative real-world dataset.",
            "Labels reflect scenario intent, not Python rule outputs; labels/descriptions are not sent to Ollama.",
            "Authorization and malicious intent cannot be established from these metadata alone.",
            "One run per scenario; no statistical confidence or real-world detection accuracy is established.",
            "Binary suspicious-versus-expected evaluation, not accuracy of individual threat categories or reasoning.",
            "Conditional precision/recall/F1/FPR exclude inconclusive and error cases; always report coverage.",
            "All-positive alert recall includes threats with abstentions/errors as not detected.",
            "All-benign false-alert rate is not a clearance rate; abstentions/errors are not safe verdicts.",
            "Math comparator is a separate rule engine, never the model's ground-truth label.",
        ],
        "model_metrics": metrics(results), "math_metrics": metrics(results, math_only=True),
        "cases": [
            {
                "name": result.name, "expected_threat": result.expected_threat,
                "scenario_description": scenario.description,
                "prediction": result.prediction, "math_alert": result.math_alert,
                "error": result.error,
                "model_error_kind": result.model_error_kind,
                "gate_status": result.gate_status, "gate_reason": result.gate_reason,
                "deterministic_status": result.deterministic_status,
                "comparator_outcome": result.comparator_outcome,
                "decision": result.decision.model_dump(mode="json") if result.decision else None,
                "analysis": result.analysis.model_dump(mode="json") if result.analysis else None,
            }
            for scenario, result in zip(SCENARIOS, results, strict=True)
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({"model_metrics": report["model_metrics"], "math_metrics": report["math_metrics"]}, indent=2))
    print(f"Saved synthetic benchmark: {args.output.resolve()}")
    return 1 if any(result.error for result in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
