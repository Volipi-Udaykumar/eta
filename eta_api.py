"""Authenticated advanced REST API; old demo routes remain independent."""

from __future__ import annotations

import logging
import os
import re
import secrets
from collections.abc import Callable
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from openai import APIConnectionError, APITimeoutError, OpenAIError
from pydantic import ValidationError

from eta_engine import (
    Analysis, AnalysisLimitError, IngestConflict, MetadataBatch, Playbook, SourceKind, retrieve_playbooks,
)
from eta_hunt import summarize
from eta_behavior import BehaviorAnalysisError
from eta_prediction import PredictionError
from langchain_core.exceptions import OutputParserException
from eta_service import (
    HunterService, InvestigationReport, InvestigationRequest, get_service, scheduled_llm_enabled,
)

log = logging.getLogger("eta-hunter")
bearer = HTTPBearer(auto_error=False)


def read_only_mode() -> bool:
    return os.environ.get("ETA_READ_ONLY", "true").lower() != "false"


async def read_only_guard(request: Request, call_next):
    # Only the narrowly guarded local session-control endpoints may write their
    # separate coordination store in read-only mode. Their own dependency
    # validates the peer, origin and non-simple request headers.
    session_control = (request.method == "POST" and re.fullmatch(
        r"/api/local/live-sessions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/(?:start|stop)",
        request.scope.get("path", "")) is not None)
    if read_only_mode() and request.method not in {"GET", "HEAD", "OPTIONS"} and not session_control:
        return JSONResponse(status_code=403, content={"detail": "Read-only mode refuses write actions."})
    return await call_next(request)


def require_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> None:
    expected = os.environ.get("ETA_API_TOKEN")
    if not expected:
        raise HTTPException(503, "Set ETA_API_TOKEN before using the advanced API.")
    if credentials is None or not secrets.compare_digest(
        credentials.credentials.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(401, "Valid bearer token required.", headers={"WWW-Authenticate": "Bearer"})


def make_router(
    provider: Callable[[], HunterService] = get_service,
) -> APIRouter:
    router = APIRouter(prefix="/api/v2", dependencies=[Depends(require_token)])

    @router.post("/metadata", status_code=201)
    def ingest(batch: MetadataBatch, service: HunterService = Depends(provider)) -> dict[str, int]:
        """Store eligible records; simulated enrichment is limited to demo data."""
        try:
            return service.store.ingest(batch)
        except IngestConflict as exc:
            log.warning("Rejected conflicting metadata: %s", exc)
            raise HTTPException(409, str(exc)) from exc

    @router.post("/investigate", response_model=InvestigationReport)
    def investigate(
        request: InvestigationRequest, service: HunterService = Depends(provider)
    ) -> InvestigationReport:
        try:
            return service.investigate(request)
        except AnalysisLimitError as exc:
            raise HTTPException(413, str(exc)) from exc
        except APITimeoutError as exc:
            log.error("Ollama behavioral analysis timed out")
            raise HTTPException(504, "Ollama inference timed out; no report saved. Check model load and ETA_LLM_TIMEOUT_SECONDS.") from exc
        except APIConnectionError as exc:
            log.error("Cannot reach local Ollama: %s", exc)
            raise HTTPException(503, "Cannot reach local Ollama. Run ollama serve or use use_llm=false.") from exc
        except (OpenAIError, BehaviorAnalysisError, PredictionError, OutputParserException) as exc:
            log.error("Local model investigation failed: %s", exc)
            raise HTTPException(502, f"Ollama behavioral analysis failed: {exc}; no report saved.") from exc

    @router.post("/analysis")
    def analysis(
        request: InvestigationRequest, service: HunterService = Depends(provider)
    ) -> Analysis:
        """Deterministic math/context only; never invokes Ollama or saves a report."""
        try:
            return service.context(request)
        except AnalysisLimitError as exc:
            raise HTTPException(413, str(exc)) from exc

    @router.get("/hunt-observations")
    def hunt_observations(
        ip_address: str, source_kind: SourceKind = "live",
        window_minutes: Annotated[int, Query(ge=1, le=1440)] = 60,
        as_of: datetime | None = None, service: HunterService = Depends(provider),
    ):
        """Read-only hunt findings, separate from verdicts; no model call or saved report."""
        try:
            request = InvestigationRequest(ip_address=ip_address, source_kind=source_kind,
                                           window_minutes=window_minutes, as_of=as_of, use_llm=False)
        except ValidationError as exc:
            raise HTTPException(422, "A valid IP address and timezone-aware as_of are required.") from exc
        if os.environ.get("ETA_HUNT_OBSERVATION", "0") != "1":
            return {"enabled": False, "ip_address": request.ip_address, "source_kind": source_kind,
                    "detectors": []}
        try:
            result = service.context(request)
        except AnalysisLimitError as exc:
            raise HTTPException(413, str(exc)) from exc
        return {
            "enabled": True, "ip_address": result.ip_address, "source_kind": result.source_kind,
            "window_start": result.window_start, "window_end": result.window_end,
            "analysis_status": result.status, "severity_affected": False,
            "detectors": summarize(result.hunt_observations),
        }

    @router.get("/investigations", response_model=list[InvestigationReport])
    def history(
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        service: HunterService = Depends(provider),
    ):
        return service.store.history(limit)

    @router.get("/investigations/{report_id}", response_model=InvestigationReport)
    def report(report_id: str, service: HunterService = Depends(provider)):
        result = service.store.report(report_id)
        if result is None:
            raise HTTPException(404, "Investigation not found")
        return result

    @router.get("/playbooks", response_model=list[Playbook])
    def playbooks(query: Annotated[str, Query(min_length=1, max_length=500)]):
        return retrieve_playbooks(query)

    @router.post("/hunts")
    def hunt(service: HunterService = Depends(provider)):
        try:
            return service.hunt_recent()
        except AnalysisLimitError as exc:
            raise HTTPException(413, str(exc)) from exc
        except APITimeoutError as exc:
            log.error("Ollama behavioral hunt timed out")
            raise HTTPException(504, "Ollama hunt timed out; failed host remains unprocessed.") from exc
        except APIConnectionError as exc:
            log.error("Cannot reach local Ollama during hunt: %s", exc)
            raise HTTPException(503, "Cannot reach local Ollama; pending records remain unprocessed.") from exc
        except (OpenAIError, BehaviorAnalysisError, PredictionError, OutputParserException) as exc:
            log.error("Behavioral hunt failed: %s", exc)
            raise HTTPException(502, "Behavioral hunt failed; failed host was not marked processed.") from exc

    @router.get("/status")
    def status(service: HunterService = Depends(provider)):
        return {
            "source": "ingested_metadata_only",
            "last_hunt_at": service.last_hunt_at,
            "last_hunt_error": service.last_hunt_error,
            "scheduler_interval_seconds": int(os.environ.get("ETA_HUNT_INTERVAL_SECONDS", "0")),
            "scheduled_llm_enabled": scheduled_llm_enabled(),
            "actions": "dry_run_only",
        }

    return router
