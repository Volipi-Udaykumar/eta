"""Shared live investigation service for REST, the scheduler, and MCP."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Literal
from uuid import uuid4

from openai import OpenAIError
from pydantic import Field, TypeAdapter, ValidationError, field_validator

from eta_engine import (
    Analysis, AnalysisLimitError, MetadataRecord, PLAYBOOKS, Playbook, SourceKind, Store, StrictModel,
    analyze, in_live_scope, live_scope, utc_now, valid_ip,
)
from eta_behavior import BehaviorAnalysisError, BehaviorAssessment, assess_behavior
from eta_prediction import PredictionError
from langchain_core.exceptions import OutputParserException

log = logging.getLogger("eta-hunter")


class InvestigationRequest(StrictModel):
    ip_address: str
    source_kind: SourceKind = "live"
    window_minutes: int = Field(default=60, strict=True, ge=1, le=1440)
    as_of: datetime | None = None
    use_llm: bool = True

    _ip = field_validator("ip_address")(valid_ip)

    @field_validator("as_of")
    @classmethod
    def aware_as_of(cls, value: datetime | None) -> datetime | None:
        return MetadataRecord.aware_time(value) if value is not None else None


class Narrative(StrictModel):
    summary: str = Field(min_length=1, max_length=4000)
    cited_evidence_ids: list[str] = Field(min_length=1, max_length=100)
    cited_playbook_ids: list[str] = Field(min_length=1, max_length=3)


class RetentionRecommendation(StrictModel):
    dry_run: Literal[True] = True
    action: Literal["retain", "summarize"]
    reason: str
    input_metadata_bytes: int
    proposed_metadata_bytes: int
    reduction_percent: float
    proposed_summary: dict[str, str | int] | None = None
    measurement: str = (
        "UTF-8 serialized normalized record JSON only, not network bytes, "
        "SIEM billing, compressed transport, or realized savings."
    )


class InvestigationReport(StrictModel):
    eligibility_policy: Literal["coverage-aware-v2"] = "coverage-aware-v2"
    id: str
    created_at: datetime
    ip_address: str
    source_kind: SourceKind
    is_threat: bool | None
    threat_type: str
    evidence_math: str
    remediation: str
    analysis: Analysis
    playbooks: list[Playbook]
    # Kept for previously persisted reports; new model runs use behavior_analysis.
    llm_narrative: Narrative | None = None
    narrative_status: Literal[
        "generated_unverified", "not_requested", "skipped_no_candidate", "replaced_by_behavioral_analysis",
    ]
    retention: RetentionRecommendation
    behavior_analysis: BehaviorAssessment | None = None
    llm_explanation: str | None = None
    decision_source: Literal["local_math", "llm_behavioral"] = "local_math"
    behavior_status: Literal["assessed", "explained", "not_requested", "skipped_no_data"] = "not_requested"


def recommend_retention(
    analysis: Analysis, behavior: BehaviorAssessment | None = None
) -> RetentionRecommendation:
    input_bytes = sum(flow.serialized_bytes for flow in analysis.evidence)
    summary: dict[str, str | int] = {
        "ip_address": analysis.ip_address,
        "source_kind": analysis.source_kind,
        "window_start": analysis.window_start.isoformat(),
        "window_end": analysis.window_end.isoformat(),
        "records": analysis.total_records,
        "encrypted_records": analysis.encrypted_records,
        "status": analysis.status,
    }
    summary_bytes = len(json.dumps(summary, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    # Missing telemetry/history is never a reason to discard evidence.
    summarize = (
        analysis.status == "no_anomaly" and analysis.total_records == analysis.encrypted_records
        and summary_bytes < input_bytes
        and (behavior is None or behavior.decision.verdict == "expected")
    )
    proposed = summary_bytes if summarize else input_bytes
    return RetentionRecommendation(
        action="summarize" if summarize else "retain",
        reason="No configured indicators; summary is smaller." if summarize else
               "Preserve evidence for suspicious, incomplete, unassessed, or non-reducing windows.",
        input_metadata_bytes=input_bytes, proposed_metadata_bytes=proposed,
        reduction_percent=round(100 * (input_bytes - proposed) / input_bytes, 2) if input_bytes else 0,
        proposed_summary=summary if summarize else None,
    )


class HunterService:
    def __init__(self, path: str) -> None:
        self.store = Store(path)
        self.hunt_lock = threading.Lock()
        self.last_hunt_at: str | None = None
        self.last_hunt_error: str | None = None

    def context(self, request: InvestigationRequest) -> Analysis:
        end = request.as_of or utc_now()
        return analyze(
            self.store, request.ip_address, request.source_kind,
            end - timedelta(minutes=request.window_minutes), end,
        )

    def assess(self, analysis: Analysis) -> BehaviorAssessment:
        return assess_behavior(analysis)

    def investigate(
        self, request: InvestigationRequest, processed: list[str] | None = None
    ) -> InvestigationReport:
        analysis = self.context(request)
        behavior = self.assess(analysis) if (
            request.use_llm and analysis.eligible_records and analysis.status != "NOT_EVALUATED"
        ) else None
        relevant = {signal.playbook_id for signal in analysis.signals}
        playbooks = (
            behavior.retrieved_playbooks if behavior is not None
            else [playbook for playbook in PLAYBOOKS if playbook.id in relevant]
        )
        if behavior is not None:
            decision = behavior.decision
            if analysis.status == "ABSTAIN_INSUFFICIENT_DATA":
                is_threat, threat_type = None, "Undetermined"
            elif decision.verdict == "suspicious":
                is_threat = True
                threat_types = {"C2 Beaconing", "Data Exfiltration", "Unknown Anomaly"}
                threat_type = next(
                    (finding.category for finding in decision.findings if finding.category in threat_types),
                    "Unknown Anomaly",
                )
            elif decision.verdict == "expected":
                is_threat, threat_type = False, "None"
            else:
                is_threat, threat_type = False, "Undetermined"
            evidence_math = "\n".join(
                f"{fact.id}={json.dumps(fact.value, allow_nan=False)}"
                f"{f' {fact.unit}' if fact.unit else ''}"
                for fact in behavior.fact_catalog
            )
        else:
            is_threat = (
                None if analysis.status in {"ABSTAIN_INSUFFICIENT_DATA", "NOT_EVALUATED", "no_data"}
                else bool(analysis.signals)
            )
            threat_type = (
                "Behavioral Deviation" if is_threat else
                "Undetermined" if is_threat is None else "None"
            )
            evidence_math = "\n".join(f"{signal.evidence_id}: {signal.math}" for signal in analysis.signals)
            if not evidence_math:
                evidence_math = "\n".join(
                    f"{fact['evidence_id']}: {fact['detection_status']}, "
                    f"evidence_confidence_score={fact['evidence_confidence_score']}"
                    for fact in analysis.combined_facts
                )
        remediation = " ".join(playbook.mitigation for playbook in playbooks) or (
            "Collect missing metadata and clean history before drawing a conclusion."
            if analysis.status in {"ABSTAIN_INSUFFICIENT_DATA", "NOT_EVALUATED"} else
            "Review the model-cited observations and gather endpoint context."
            if behavior is not None and behavior.decision.verdict == "suspicious" else
            "Continue monitoring; no configured indicators in this window."
            if analysis.status == "no_anomaly" else
            "Collect missing metadata and clean history before drawing a conclusion."
        )
        if (analysis.baseline.unverified_record_count
                or any(f.record.encryption_status == "unverified" for f in analysis.evidence)):
            evidence_math = (
                "Encryption is assumed, not observed, for unverified TCP in current or baseline data; "
                "associated encryption-dependent indicators are conditional.\n" + evidence_math
            )
        report = InvestigationReport(
            id=str(uuid4()), created_at=utc_now(), ip_address=request.ip_address,
            source_kind=request.source_kind,
            is_threat=is_threat, threat_type=threat_type,
            evidence_math=evidence_math or f"No configured indicators. Analysis status: {analysis.status}.",
            remediation=remediation, analysis=analysis, playbooks=playbooks,
            narrative_status="replaced_by_behavioral_analysis" if behavior is not None else
                             "skipped_no_candidate" if request.use_llm else "not_requested",
            retention=recommend_retention(analysis, behavior),
            behavior_analysis=behavior, llm_explanation=None,
            decision_source=(
                "llm_behavioral"
                if behavior is not None and analysis.status != "ABSTAIN_INSUFFICIENT_DATA"
                else "local_math"
            ),
            behavior_status="assessed" if behavior is not None else
                            "skipped_no_data" if request.use_llm else "not_requested",
        )
        self.store.save(report.model_dump(mode="json"), processed)
        return report

    def hunt_recent(self, window_minutes: int = 60, use_llm: bool | None = None) -> dict:
        if use_llm is None:
            use_llm = scheduled_llm_enabled()
        # A single process has one scanner; deploy a single scheduler worker.
        if not self.hunt_lock.acquire(blocking=False):
            return {"status": "already_running", "report_ids": []}
        try:
            end = utc_now()
            pending = self.store.pending(end - timedelta(minutes=window_minutes), end)
            scope = live_scope()
            groups: dict[tuple[str, SourceKind], list[str]] = {}
            for row in pending:
                # Persisted values were validated by MetadataBatch at ingestion.
                kind = TypeAdapter(SourceKind).validate_python(row["source_kind"])
                record = MetadataRecord.model_validate_json(row["record_json"])
                if not record.eta_eligible:
                    log.info("Ignored: Unencrypted")
                    continue
                if kind == "live" and not in_live_scope(
                    record, scope
                ):
                    continue
                groups.setdefault((row["src_ip"], kind), []).append(row["evidence_id"])
            report_ids = []
            for (ip, kind), keys in groups.items():
                report = self.investigate(InvestigationRequest(
                    ip_address=ip, source_kind=kind, window_minutes=window_minutes,
                    as_of=end, use_llm=use_llm,
                ), processed=keys)
                report_ids.append(report.id)
            self.last_hunt_at = utc_now().isoformat()
            self.last_hunt_error = None
            return {"status": "complete", "report_ids": report_ids}
        finally:
            self.hunt_lock.release()


@lru_cache(maxsize=1)
def get_service() -> HunterService:
    return HunterService(os.environ.get("ETA_DB_PATH", "data/eta.sqlite3"))


def scheduled_llm_enabled() -> bool:
    value = os.environ.get("ETA_HUNT_USE_LLM", "true").lower()
    if value not in {"true", "false"}:
        raise ValueError("ETA_HUNT_USE_LLM must be true or false")
    return value == "true"


class HuntScheduler:
    """Opt-in scheduler with configurable model assessment; no network actions."""

    def __init__(self, service: HunterService, interval_seconds: int) -> None:
        if interval_seconds < 1:
            raise ValueError("Scheduler interval must be positive")
        self.service = service
        self.interval_seconds = interval_seconds
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.run, name="eta-hunts", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.service.hunt_recent()
            except (sqlite3.Error, ValidationError, OpenAIError, BehaviorAnalysisError, AnalysisLimitError,
                    PredictionError, OutputParserException) as exc:
                self.service.last_hunt_error = f"{type(exc).__name__}: {exc}"
                log.exception("Autonomous ETA hunt failed")
            if self.stop_event.wait(self.interval_seconds):
                break

    def stop(self) -> None:
        self.stop_event.set()
        self.thread.join()
