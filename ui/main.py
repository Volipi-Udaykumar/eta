"""Layered dashboard for explicitly selected demo or live telemetry."""
import os
import secrets
import threading
import hashlib
import json
import logging
import sqlite3
import requests
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from functools import lru_cache

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.security import HTTPAuthorizationCredentials
from starlette.concurrency import run_in_threadpool
from langchain_core.exceptions import OutputParserException
from openai import APIConnectionError, APITimeoutError, OpenAIError
from pydantic import Field, SecretStr, ValidationError, field_validator
from uuid import UUID, uuid4
from urllib.parse import urlsplit
from typing import Literal

from eta_api import bearer, require_token, read_only_mode, read_only_guard
from eta_ai_attribution import ai_assessment
from eta_telemetry import (
    EnrichmentStore, FM_FIELDS, MATCH_TOLERANCE_SECONDS, derived_fields,
    field_evidence, flow_tuple, hunt_fields, match_observation,
)
from eta_capture import CaptureStore
from eta_decrypt import analyze_vault_capture, decrypt_flow
from evidence_vault import EvidenceVault
from eta_engine import (
    COVERAGE_INDICATORS, AnalysisLimitError, FLAG_NAMES, MetadataRecord, SourceKind, StrictModel,
    MAX_WINDOW_RECORDS, StoredFlow, analyze, fingerprint_record, utc_now, valid_ip,
)
from eta_prediction import PredictionError, assess_window, explain_capture, explain_fleet, save_assessment
from eta_service import get_service
from eta_processor_runtime import lock_owner
import eta_live_session
from fm_precryption_service import (
    CaptureConfigurationError, FMTransportError, GigamonLivePrecryption,
)

router = APIRouter()
precryption_lock = threading.Lock()
decrypt_lock = threading.BoundedSemaphore(5)
decrypt_states: dict[tuple[str, str], str] = {}
log = logging.getLogger("eta-hunter")


def get_evidence_vault() -> EvidenceVault:
    return EvidenceVault(get_service().store, os.environ.get("ETA_EVIDENCE_VAULT_DIR", "data/evidence-vault"))


def capture_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    if credentials is None:
        raise HTTPException(401, "Valid bearer token required.")
    return hashlib.sha256(credentials.credentials.encode("utf-8")).hexdigest()


@lru_cache(maxsize=1)
def get_capture_store() -> CaptureStore:
    return CaptureStore(os.environ.get("ETA_CAPTURE_DB_PATH", "data/captures.sqlite3"))


def prior_stage_report(report_id: str, ip: str, principal: str, *,
                       source_kind: str | None = None, window_start: str | None = None,
                       window_end: str | None = None) -> dict:
    report = get_service().store.report(report_id, report_type="triage")
    if (report is None or report.get("owner") != principal
            or report["result"].get("stage", 1) != 1):
        raise HTTPException(404, "Matching Stage 1 report not found.")
    if source_kind is not None:
        if (report["ip_address"] != ip or report["source_kind"] != source_kind
                or report["window_start"] != window_start or report["window_end"] != window_end
                or report.get("origin") != "dashboard"):
            raise HTTPException(409, "Stage 1 report does not match the dashboard target, source or window.")
    elif report["ip_address"] != ip:
        raise HTTPException(404, "Matching Stage 1 report not found.")
    return report


@router.get("/")
def dashboard():
    return FileResponse(Path(__file__).with_name("index.html"))


def snapshot(ip: str, end: datetime, source_kind: SourceKind = "live", time_window_minutes: int = 10):
    try:
        return analyze(get_service().store, ip, source_kind, end - timedelta(minutes=time_window_minutes), end)
    except AnalysisLimitError as exc:
        raise HTTPException(413, str(exc)) from exc


def dashboard_private_field(name: str) -> bool:
    return (bool(set(name.split("_")) & {"identity", "instance", "geoip", "asn", "country"})
            or name in {"src_ip_scope", "dst_ip_scope", "simulated_enrichment"})


def dashboard_fields(fields: dict) -> dict:
    """Keep endpoint addresses and telemetry, but omit identity and IP enrichment."""
    return {name: value for name, value in fields.items() if not dashboard_private_field(name)}


def dashboard_simulated_enrichment(record: MetadataRecord, source_kind: str) -> dict | None:
    if source_kind != "demo" or record.simulated_enrichment is None:
        return None
    return record.simulated_enrichment.model_dump(
        mode="json", include={"provenance", "mock_flow_id", "data_source", "is_simulated"},
    )


def require_local_metadata(request: Request) -> None:
    def loopback(host):
        if host == "localhost":
            return True
        try:
            return ip_address(host).is_loopback
        except ValueError:
            return False

    if (request.client is None or not loopback(request.client.host)
            or not loopback(request.url.hostname or "")
            or request.headers.get("sec-fetch-site") == "cross-site"
            or any(header in request.headers for header in ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"))):
        raise HTTPException(403, "Read-only metadata is available only on localhost.")
    origin = request.headers.get("origin")
    if origin is not None:
        try:
            parsed = urlsplit(origin)
        except ValueError:
            raise HTTPException(403, "Cross-origin metadata access is not allowed.") from None
        if parsed.scheme != request.url.scheme or parsed.netloc != request.url.netloc:
            raise HTTPException(403, "Cross-origin metadata access is not allowed.")


def require_local_session(request: Request) -> None:
    require_local_metadata(request)
    if (request.headers.get("x-eta-session-request") != "1"
            or request.headers.get("sec-fetch-site", "none") not in {"same-origin", "none"}):
        raise HTTPException(403, "Same-origin session request header required.")
    if request.method == "POST" and (not request.headers.get("origin")
            or request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
        raise HTTPException(403, "Same-origin JSON session request required.")


def session_operation(operation, session_id: str):
    try:
        result = operation(session_id)
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Session already exists or another session is active.") from None
    except (ValueError, sqlite3.Error, OSError):
        raise HTTPException(503, "Session store unavailable or invalid.") from None
    if result is None:
        raise HTTPException(404, "Session not found.")
    return result


@router.post("/api/local/live-sessions/{session_id}/start", dependencies=[Depends(require_local_session)])
def start_live_session(session_id: UUID, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return session_operation(eta_live_session.start, str(session_id))


@router.post("/api/local/live-sessions/{session_id}/stop", dependencies=[Depends(require_local_session)])
def stop_live_session(session_id: UUID, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return session_operation(eta_live_session.stop, str(session_id))


@router.get("/api/local/live-sessions/{session_id}", dependencies=[Depends(require_local_session)])
def get_live_session(session_id: UUID, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return session_operation(eta_live_session.get, str(session_id))


@router.get("/api/local/active-live-session", dependencies=[Depends(require_local_session)])
def get_active_live_session(response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        session = eta_live_session.active_session()
        return eta_live_session.get(session["session_id"]) if session else None
    except (ValueError, sqlite3.Error, OSError):
        raise HTTPException(503, "Session store unavailable or invalid.") from None


def required_live_session(session_id: UUID | None) -> dict:
    if session_id is None:
        raise HTTPException(422, "live_session_id is required for live views.")
    session = session_operation(eta_live_session.get, str(session_id))
    if session["state"] != "active":
        raise HTTPException(409, "Live session is disconnected.")
    return session


def session_page(session_id: UUID | None, limit: int, offset: int, *, destination_port=None, since=None) -> dict:
    if session_id is None:
        raise HTTPException(422, "live_session_id is required for live views.")
    try:
        result = eta_live_session.page(str(session_id), limit=limit, offset=offset,
                                       destination_port=destination_port, since=since)
    except RuntimeError:
        raise HTTPException(409, "Live session is disconnected.") from None
    except (ValueError, sqlite3.Error, OSError):
        raise HTTPException(503, "Session store unavailable or invalid.") from None
    if result is None:
        raise HTTPException(404, "Session not found.")
    return result


@router.get("/api/local/pure-live", dependencies=[Depends(require_local_metadata)])
def pure_live_metadata(response: Response, limit: int = Query(default=100, ge=1, le=200),
                       destination_port: int | None = Query(default=None, ge=1, le=65535),
               offset: int = Query(default=0, ge=0, le=10000),
                       live_session_id: UUID | None = None):
    """Return only observations isolated in the explicitly selected session."""
    response.headers["Cache-Control"] = "no-store"
    session = session_page(live_session_id, limit, offset, destination_port=destination_port)
    return {**session, "status": "unverified", "reason": eta_live_session.UNVERIFIED,
        "health": None}


def sync_status(db, now: datetime) -> dict:
    missing = {"status": "not_configured", "last_synced_at": None, "lag_seconds": None,
               "newest_received_at": None}
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vm_sync_state'").fetchone():
        return missing
    row = db.execute("SELECT last_success_at,newest_received_at FROM vm_sync_state WHERE id=1").fetchone()
    if row is None:
        return missing
    try:
        last_sync = datetime.fromisoformat(row["last_success_at"])
        if last_sync.utcoffset() is None:
            raise ValueError("Naive sync timestamp")
        lag = (now - last_sync).total_seconds()
    except (TypeError, ValueError):
        return {**missing, "status": "unknown"}
    if lag < 0:
        return {**missing, "status": "unknown", "last_synced_at": row["last_success_at"]}
    return {"status": "stale" if lag > 300 else "current", "last_synced_at": row["last_success_at"],
            "lag_seconds": lag, "newest_received_at": row["newest_received_at"]}


@router.get("/api/local/sync-status", dependencies=[Depends(require_local_metadata)])
def local_sync_status(response: Response):
    response.headers["Cache-Control"] = "no-store"
    with get_service().store.connect() as db:
        return sync_status(db, utc_now())


@router.get("/api/local/pure-live/history", dependencies=[Depends(require_local_metadata)])
def historical_projection_metadata(response: Response, limit: int = Query(default=100, ge=1, le=200),
                       destination_port: int | None = Query(default=None, ge=1, le=65535)):
    """Read an explicitly configured projection without initializing or modifying it."""
    response.headers["Cache-Control"] = "no-store"
    configured = os.environ.get("ETA_PURE_LIVE_DB", "").strip()
    if not configured:
        return {"status": "not_configured", "flows": [], "health": None}
    path = Path(configured).expanduser().resolve()
    if not path.is_file():
        return {"status": "not_initialized", "flows": [], "health": None}
    main_path = Path(os.environ.get("ETA_DB_PATH", "data/eta.sqlite3")).expanduser().resolve()
    if path == main_path or (main_path.exists() and os.path.samefile(path, main_path)):
        raise HTTPException(503, "Pure-live projection must be separate from the main database.")
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            db.row_factory = sqlite3.Row
            where = "WHERE f.dst_port = ?" if destination_port is not None else ""
            params = (destination_port, limit + 1) if destination_port is not None else (limit + 1,)
            rows = db.execute(f"""SELECT f.record_id, f.started_at, f.ended_at, f.src_ip,
                f.src_port, f.dst_ip, f.dst_port, f.protocol, f.tls_version,
                f.tx_bytes, f.rx_bytes, f.duration_seconds, f.tx_rate,
                f.timing_std_dev, f.interval_mean, f.interval_samples, f.peer_count
                FROM live_flows f
                {where} ORDER BY f.ended_at DESC, f.record_id DESC LIMIT ?""", params).fetchall()
            health = db.execute("SELECT checked_at, accepted, skipped_unverified, failure "
                                "FROM projection_health WHERE id=1").fetchone()
        finally:
            db.close()
    except sqlite3.Error:
        log.exception("Unable to read pure-live projection")
        raise HTTPException(503, "Pure-live projection is unavailable or has an invalid schema.") from None
    return {"status": "available", "scope": "historical_unverified", "flows": [dict(row) for row in rows[:limit]],
            "truncated": len(rows) > limit, "health": dict(health) if health else None}


@router.get("/api/local/baselines/{record_id}", dependencies=[Depends(require_local_metadata)])
def historical_baseline(record_id: str, response: Response):
    """Explicit baseline scope, separate from both live and historical row lists."""
    response.headers["Cache-Control"] = "no-store"
    configured = os.environ.get("ETA_PURE_LIVE_DB", "").strip()
    if not configured:
        raise HTTPException(503, "Baseline projection is not configured.")
    path = Path(configured).expanduser().resolve()
    main_path = Path(os.environ.get("ETA_DB_PATH", "data/eta.sqlite3")).expanduser().resolve()
    if path == main_path or (path.exists() and main_path.exists() and os.path.samefile(path, main_path)):
        raise HTTPException(503, "Baseline projection must be separate from the main database.")
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM live_baselines WHERE record_id=?", (record_id,)).fetchone()
        finally:
            db.close()
    except sqlite3.Error:
        raise HTTPException(503, "Baseline projection is unavailable.") from None
    if row is None:
        raise HTTPException(404, "Baseline not found.")
    return {"scope": "baseline", "baseline": dict(row)}


@router.get("/api/local/flows", dependencies=[Depends(require_local_metadata)])
def local_metadata(response: Response, limit: int = Query(default=200, ge=1, le=200),
                   window_minutes: int | None = Query(default=None, ge=1, le=1440),
                   offset: int = Query(default=0, ge=0, le=10000),
                   scope: Literal["live", "historical"] = "live", live_session_id: UUID | None = None):
    """Loopback-only read view; protected investigation and ingestion APIs are unchanged."""
    response.headers["Cache-Control"] = "no-store"
    if scope == "live":
        session = session_page(live_session_id, limit, offset,
                       since=utc_now() - timedelta(minutes=window_minutes) if window_minutes else None)
        flows = []
        for item in session["flows"]:
            record = MetadataRecord.model_validate({key: value for key, value in item.items()
                                                     if key not in {"received_at", "live_session_id", "duration_seconds",
                                                                    "tx_rate", "peer_count"}})
            fields = dashboard_fields(field_evidence(record, record.record_id))
            flows.append({**item, "flow_id": record.record_id, "source_kind": "live", "data_source": "live",
                  "is_simulated": False, "analysis_status": "not_evaluated", "fields": fields})
        return {**session, "source_scope": session["scope"], "scope": "live", "status": "unverified", "reason": eta_live_session.UNVERIFIED,
            "source_kind": "live", "as_of": utc_now(), "last_received_at": flows[0]["received_at"] if flows else None,
            "stored_live_records": session["record_count"], "flow_records": flows,
            "hosts": target_hosts({"flow_records": flows}),
            "flow_records_shown": len(flows), "flow_records_truncated": session["truncated"],
                "poller_health": {"status": "unknown", "message": eta_live_session.UNVERIFIED},
                "read_only": read_only_mode(), "precryption_mode": "unverified"}
    data = inventory("live", window_minutes) if window_minutes is not None else recent_live_flows(limit)
    data["read_only"] = read_only_mode()
    data["scope"] = "historical_unverified"
    data["precryption_mode"] = (
        "simulated" if os.environ.get("HACKATHON_DEMO_MODE") == "true"
        and not all(os.environ.get(name, "").strip() for name in (
            "FM_HOST", "FM_USERNAME", "FM_PASSWORD", "FM_CA_CERT_PATH",
        )) else "live"
    )
    data["hosts"] = target_hosts(data)
    return data


@router.get("/api/local/fingerprint-analysis", dependencies=[Depends(require_local_metadata)])
def fingerprint_analysis(response: Response, window_minutes: int = Query(ge=1, le=1440),
                         limit: int = Query(default=200, ge=1, le=200),
                         offset: int = Query(default=0, ge=0),
                         scope: Literal["live", "historical"] = "live", live_session_id: UUID | None = None):
    """Analyze the same complete, stored-metadata subset shown by this view."""
    response.headers["Cache-Control"] = "no-store"
    end = utc_now()
    start = end - timedelta(minutes=window_minutes)
    if scope == "live":
        session = required_live_session(live_session_id)
        return {**session, "scope": "live", "status": "unverified", "reason": eta_live_session.UNVERIFIED,
                "start": start, "end": end, "total_count": 0, "eligible_count": 0,
                "excluded_count": 0, "offset": offset, "flow_records": [],
                "flow_records_truncated": False, "findings": []}
    store = get_service().store
    with store.connect() as db:
        rows = db.execute(
            """SELECT m.*, s.session_key AS amx_session_key, s.generation AS amx_generation,
                      EXISTS (SELECT 1 FROM trusted_amx_records t WHERE t.evidence_id=m.evidence_id)
                          AS trusted_amx
               FROM metadata m LEFT JOIN metadata_sessions s ON s.evidence_id = m.evidence_id
               WHERE m.source_kind='live' AND m.ended_at >= ? AND m.ended_at < ?
               ORDER BY m.ended_at DESC, m.evidence_id DESC LIMIT ?""",
            (start.isoformat(), end.isoformat(), MAX_WINDOW_RECORDS + 1),
        ).fetchall()
    if len(rows) > MAX_WINDOW_RECORDS:
        raise HTTPException(413, "Fingerprint window exceeds the record limit; narrow the window. No partial analysis.")
    eligible = []
    for row in rows:
        record = fingerprint_record(json.loads(row["record_json"]))
        if record is None:
            continue
        if record.simulated_enrichment is not None:
            record = record.model_copy(update={"simulated_enrichment": None})
        eligible.append(StoredFlow(
            evidence_id=row["evidence_id"], exporter_id=row["exporter_id"],
            source_kind="live", record=record, serialized_bytes=row["serialized_bytes"],
            amx_session_key=row["amx_session_key"], amx_generation=row["amx_generation"],
            trusted_amx=bool(row["trusted_amx"]),
        ))
    by_host: dict[str, list[StoredFlow]] = {}
    for flow in eligible:
        by_host.setdefault(flow.record.src_ip, []).append(flow)
    if len(by_host) > 1000:
        raise HTTPException(413, "Fingerprint window exceeds 1000 source hosts; narrow the window. No partial analysis.")
    findings = []
    try:
        for ip, flows in by_host.items():
            result = analyze(store, ip, "live", start, end, current_flows=flows, fingerprint_only=True)
            findings.extend({
                "evidence_id": fact["evidence_id"], "src_ip": ip,
                "status": fact["detection_status"], "severity": fact["severity"],
                "indicators": fact["flags"], "abstention_reasons": fact["abstention_reasons"],
            } for fact in result.combined_facts)
    except AnalysisLimitError as exc:
        raise HTTPException(413, str(exc)) from exc
    page = []
    for flow in eligible[offset:offset + limit]:
        record = flow.record
        page.append({
            "flow_id": flow.evidence_id, "src_ip": record.src_ip, "dst_ip": record.dst_ip,
            "src_port": record.src_port, "dst_port": record.dst_port, "protocol": record.protocol,
            "ja3_hash": record.ja3_hash, "ja3s_hash": record.ja3s_hash,
            "tcp_rtt_ms": record.tcp_rtt_ms, "ended_at": record.ended_at,
        })
    return {
        "scope": "historical_unverified", "start": start, "end": end,
        "total_count": len(rows), "eligible_count": len(eligible),
        "excluded_count": len(rows) - len(eligible), "offset": offset, "flow_records": page,
        "flow_records_truncated": offset + len(page) < len(eligible), "findings": findings,
    }


def enrichment_path() -> Path:
    path = Path(os.environ.get(
        "ETA_ENRICHMENT_DB_PATH", str(Path(__file__).resolve().parents[1] / "data" / "telemetry-enrichment.sqlite3"),
    )).expanduser().resolve()
    protected = (Path(get_service().store.path).resolve(),
                 Path(os.environ.get("ETA_CAPTURE_DB_PATH", "data/captures.sqlite3")).expanduser().resolve())
    if any(path == other or (path.exists() and other.exists() and path.samefile(other)) for other in protected):
        raise ValueError("Enrichment storage must be separate from raw records and plaintext captures.")
    return path


@lru_cache(maxsize=1)
def get_enrichment_store() -> EnrichmentStore:
    return EnrichmentStore(enrichment_path())


def cached_flow_fields(rows, source_kind: str) -> dict[str, dict]:
    records = {row["evidence_id"]: MetadataRecord.model_validate_json(row["record_json"]) for row in rows}
    enrichment = {}
    if source_kind == "live" and records:
        try:
            enrichment = EnrichmentStore.read_existing_many(enrichment_path(), records, source_kind, utc_now())
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            raise HTTPException(503, "Separate telemetry enrichment storage is unavailable.") from exc
    return {
        flow_id: dashboard_fields(field_evidence(record, flow_id, enrichment=enrichment.get(flow_id)))
        for flow_id, record in records.items()
    }


@router.get("/api/local/hosts/{ip}", dependencies=[Depends(require_local_metadata)])
def host_telemetry(ip: str, response: Response,
                   window_minutes: int | None = Query(default=15, ge=1, le=1440),
                   as_of: datetime | None = None, sample: bool = False,
                   flow_id: str | None = Query(default=None, min_length=1, max_length=300),
                   scope: Literal["live", "historical"] = "live", live_session_id: UUID | None = None):
    response.headers["Cache-Control"] = "no-store"
    if scope == "live":
        required_live_session(live_session_id)
        raise HTTPException(404, "No verified live host data: " + eta_live_session.UNVERIFIED)
    try:
        ip = valid_ip(ip)
    except ValueError:
        raise HTTPException(422, "A valid target IP is required.") from None
    end = as_of or utc_now()
    if end.utcoffset() is None:
        raise HTTPException(422, "Window end requires a timezone.")
    end = end.astimezone(timezone.utc)
    start = end - timedelta(minutes=window_minutes) if window_minutes is not None and not sample else None
    window = {"start": start.isoformat() if start else None, "end": end.isoformat(),
              "sample": start is None}
    limit = MAX_WINDOW_RECORDS if start else 200
    with get_service().store.connect() as db:
        rows = db.execute(
            "SELECT evidence_id, record_json FROM metadata WHERE source_kind='live' "
            "AND (src_ip=? OR json_extract(record_json, '$.dst_ip')=?) "
            "AND (? IS NULL OR ended_at>=?) AND ended_at<? "
            "ORDER BY ended_at DESC, evidence_id DESC LIMIT ?",
            (ip, ip, window["start"], window["start"], window["end"], limit + 1),
        ).fetchall()
    if start and len(rows) > MAX_WINDOW_RECORDS:
        raise HTTPException(413, "More than 10000 records in this host window; narrow the window. No partial totals returned.")
    records = [MetadataRecord.model_validate_json(row["record_json"]) for row in rows[:limit]]
    selected = next((index for index, row in enumerate(rows[:limit]) if row["evidence_id"] == flow_id), None) if flow_id else 0
    if flow_id and selected is None:
        raise HTTPException(404, "Flow is outside this exact target and window.")
    latest = records[selected] if records and selected is not None else None
    flow_id = rows[selected]["evidence_id"] if records and selected is not None else None
    enrichment = None
    missing_reason = None
    fm_health = {}
    if latest is not None and flow_id is not None:
        try:
            cache = get_enrichment_store()
            enrichment, missing_reason = cache.read(flow_id, latest, "live", utc_now())
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            raise HTTPException(503, "Separate telemetry enrichment storage is unavailable.") from exc
        if any(getattr(latest, field) is None for field in FM_FIELDS):
            service = GigamonLivePrecryption()
            try:
                keys = ("src_ip", "src_port", "dst_ip", "dst_port", "protocol")
                query = {**dict(zip(keys, flow_tuple(latest))),
                         "started_at": latest.started_at.isoformat(),
                         "match_tolerance_seconds": MATCH_TOLERANCE_SECONDS}
                fetched = service.read_metadata(query, window)
            finally:
                service.close()
            fm_health = fetched["health"]
            observation, match_reason = match_observation(latest, fetched["rows"])
            missing_reason = fetched["reason"] or match_reason or missing_reason
            if observation is not None:
                try:
                    cache.save(flow_id, "live", observation, fetched["provenance"])
                except (OSError, sqlite3.Error, ValueError) as exc:
                    raise HTTPException(503, "FM metadata could not be saved in separate enrichment storage.") from exc
                enrichment = {"observation": observation.model_dump(), "provenance": fetched["provenance"]}
    fields = dashboard_fields(field_evidence(latest, flow_id, enrichment=enrichment, target_ip=ip))
    assessment_record = latest.model_copy(update={
        name: field.get_default(call_default_factory=True)
        for name, field in MetadataRecord.model_fields.items() if dashboard_private_field(name)
    }) if latest is not None else None
    return {
        "ip": ip, "label": ip, "source_kind": "live", "scope": "historical_unverified",
        "analysis_status": "not_evaluated", "window": window,
        "fields": fields, "derived": derived_fields(records, ip, window, complete=start is not None),
        "hunt_fields": hunt_fields(records, ip, latest, window, complete=start is not None),
        "ai_assessment": ai_assessment(assessment_record, flow_id, ip, window, complete=start is not None,
                           enrichment=enrichment),
        "fm_health": fm_health, "fm_data_reason": missing_reason,
        "record_count": len(records), "records_truncated": len(rows) > limit,
        "selected_flow_id": flow_id,
        "flow_inventory": [
            {"flow_id": row["evidence_id"], "started_at": record.started_at, "ended_at": record.ended_at,
             "available_fields": [name for name, field in dashboard_fields(field_evidence(record, row["evidence_id"])).items()
                                  if field["value"] is not None]}
            for row, record in zip(rows[:limit], records)
        ],
        "missing_fields": [name for name, field in fields.items() if field["value"] is None
                           and field["reason_code"] != "not_applicable"],
    }


def target_hosts(data: dict) -> list[dict]:
    hosts = {host["ip"]: host for host in data.get("hosts", [])}
    for flow in data["flow_records"]:
        for source in (True, False):
            ip = flow["src_ip" if source else "dst_ip"]
            if ip in hosts:
                continue
            hosts[ip] = {
                **flow, "ip": ip,
                "detection_status": "NOT EVALUATED", "severity": "NOT EVALUATED",
                "latest_flow_status": "NOT EVALUATED", "latest_flow_severity": "NOT EVALUATED",
                "confidence_score": None, "indicators": {}, "abstention_reasons": [],
                "has_indicators": False,
                "locked_reason": "No target with analyzed flows in this window",
            }
    for host in hosts.values():
        host["label"] = host["ip"]
        host["locked_reason"] = ("Read-only mode refuses write actions." if read_only_mode()
                                 else host.get("locked_reason"))
    return list(hosts.values())


def format_pattern_results(flags: dict[str, bool | None], unavailable: list[str] | None = None) -> str:
    if (set(flags) not in (set(FLAG_NAMES.values()), set(COVERAGE_INDICATORS))
            or any(value is not None and type(value) is not bool for value in flags.values())):
        raise ValueError("Expected the complete indicator set.")
    missing = set(unavailable or [])
    return " · ".join(
        f"{name}: {'flagged' if flags[name] else 'unavailable / lacks evidence' if name in missing or flags[name] is None else 'not flagged'}"
        for name in flags
    )


def live_health(db, end: datetime) -> tuple[str | None, dict]:
    last_received = db.execute(
        "SELECT MAX(received_at) FROM metadata WHERE source_kind='live'"
    ).fetchone()[0]
    health = db.execute(
        "SELECT checked_at, last_success_at, successful, interval_seconds, source "
        "FROM processor_health WHERE id=1"
    ).fetchone()
    poller = {"status": "unknown", "checked_at": None, "last_success_at": None, "source": None,
              "last_poll_succeeded": None,
              "failure_code": None, "processor": {"status": "unknown"},
              "message": "No processor poll has been recorded."}
    if health is not None:
        checked_at = datetime.fromisoformat(health["checked_at"])
        age = (end - checked_at).total_seconds()
        remote_mode = os.environ.get("ETA_REMOTE_SYNC_MODE", "0") == "1"
        freshness_limit = max(health["interval_seconds"] * 2, 120 if remote_mode else 60)
        status = ("stale" if age < 0 or age > freshness_limit
                  else "reachable" if health["successful"] else "error")
        messages = {
            "reachable": "The last processor poll succeeded; receiver delivery is not verified.",
            "error": "The last processor poll failed; check processor logs and collector configuration.",
            "stale": "Processor poll health is stale; check the processor and its logs.",
        }
        source = health["source"] if health["source"] in ("ssh", "local") else None
        poller = {"status": status, "checked_at": health["checked_at"],
                  "last_success_at": health["last_success_at"], "source": source,
                  "last_poll_succeeded": bool(health["successful"]),
                  "failure_code": None, "processor": {"status": "unknown"},
                  "message": messages[status]}
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='processor_owner_health'").fetchone():
            owner = db.execute("SELECT * FROM processor_owner_health WHERE id=1").fetchone()
            if owner is not None and owner["checked_at"] == health["checked_at"]:
                poller["failure_code"] = owner["failure_code"]
                if remote_mode:
                    poller["processor"] = {"status": "remote_unverified", "pid": owner["pid"],
                                           "updated_at": owner["checked_at"]}
                else:
                    database = db.execute("PRAGMA database_list").fetchone()["file"]
                    current_owner = lock_owner(database)
                    held = current_owner is not None and current_owner.get("instance_id") == owner["instance_id"]
                    poller["processor"] = {
                        "status": "running" if held else "unknown" if current_owner else "not_running",
                        "pid": owner["pid"],
                        "updated_at": owner["checked_at"],
                    }
                if owner["failure_code"] == "CONNECTIVITY_FAILED":
                    poller["message"] = (
                        "Collector connection failed; lab VPN/routing/connectivity requires "
                        "network administrator remediation. The UI API token cannot repair this."
                    )
    return last_received, poller


@router.get("/api/assessments", dependencies=[Depends(require_token)])
def assessments(source_kind: SourceKind = "live", limit: int = Query(default=10, ge=1, le=100),
                as_of: datetime | None = None, time_window_minutes: int = Query(default=10, ge=1, le=1440)):
    if as_of is not None and as_of.utcoffset() is None:
        raise HTTPException(422, "Window end requires a timezone.")
    end = as_of.astimezone(timezone.utc) if as_of else None
    return get_service().store.history(
        limit, report_type="triage", source_kind=source_kind,
        window_start=end - timedelta(minutes=time_window_minutes) if end else None, window_end=end,
    )


@router.get("/api/inventory", dependencies=[Depends(require_token)])
def inventory(source_kind: SourceKind = "live", time_window_minutes: int = Query(default=10, ge=1, le=1440)):
    end = utc_now()
    start = end - timedelta(minutes=time_window_minutes)
    with get_service().store.connect() as db:
        received = db.execute(
            "SELECT COUNT(*) FROM metadata WHERE source_kind=? AND ended_at >= ? AND ended_at < ?",
            (source_kind, start.isoformat(), end.isoformat()),
        ).fetchone()[0]
        live_received, poller = live_health(db, end)
        last_received = live_received if source_kind == "live" else db.execute(
            "SELECT MAX(received_at) FROM metadata WHERE source_kind=?", (source_kind,)
        ).fetchone()[0]
        ips = db.execute(
            "SELECT DISTINCT src_ip FROM metadata WHERE source_kind=? "
            "AND ended_at >= ? AND ended_at < ? ORDER BY src_ip LIMIT 1001",
            (source_kind, start.isoformat(), end.isoformat()),
        ).fetchall()
    if len(ips) > 1000:
        raise HTTPException(413, "Fleet window exceeds 1000 source hosts; narrow the window. No partial totals returned.")
    hosts = []
    for (ip,) in ips:
        result = snapshot(ip, end, source_kind, time_window_minutes)
        if not result.evidence:
            continue
        latest_index = max(range(len(result.evidence)), key=lambda index: result.evidence[index].record.ended_at)
        record = result.evidence[latest_index].record
        fact = result.combined_facts[latest_index]
        flagged_ids = {item["evidence_id"] for item in result.combined_facts
                       if any(value is True for value in item["flags"].values())}
        tcp_flags = record.tcp_flags
        flags = None
        if tcp_flags:
            if tcp_flags.isascii() and tcp_flags.isdecimal():
                flags = int(tcp_flags)
            elif tcp_flags.lower().startswith("0x") and all(
                char in "0123456789abcdefABCDEF" for char in tcp_flags[2:]
            ) and len(tcp_flags) > 2:
                flags = int(tcp_flags, 16)
        hosts.append({
            "ip": ip,
            "simulated_enrichment": dashboard_simulated_enrichment(record, source_kind),
            "data_source": source_kind,
            "apps": sorted({f.record.application for f in result.evidence if f.record.application}),
            "protocols": sorted({f.record.protocol for f in result.evidence}),
            "alerts": [f"{result.severity} behavioral deviation"] if result.severity != "NONE" else [],
            "detection_status": result.status,
            "severity": result.severity,
            "encryption_unverified": bool(result.baseline.unverified_record_count)
                                     or any(f.record.encryption_status == "unverified" for f in result.evidence),
            "tx": (None if any(flow.session_error for flow in result.evidence)
                   else sum(flow.record.tx_bytes for flow in result.evidence)),
            "rx": (None if any(flow.session_error for flow in result.evidence)
                   else sum(flow.record.rx_bytes for flow in result.evidence)),
            "rtt": record.tcp_rtt_ms,
            "flags": flags,
            "tcp_flags_raw": tcp_flags,
            "cipher": record.cipher_suite,
            "ja3": record.ja3_hash,
            "ja3s": record.ja3s_hash,
            "confidence_score": fact["evidence_confidence_score"],
            "latest_flow_status": fact["detection_status"],
            "latest_flow_severity": fact["severity"],
            "flow_count": len(result.combined_facts),
            "evaluated_count": sum(f["detection_status"] == "EVALUATED" for f in result.combined_facts),
            "abstained_count": sum(
                f["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA" for f in result.combined_facts
            ),
            "not_evaluated_count": sum(
                f["detection_status"] == "NOT_EVALUATED" for f in result.combined_facts
            ),
            "baseline_status": fact["behavioral_deviation_metrics"].get("baseline_status"),
            "baseline_reason_code": fact["behavioral_deviation_metrics"].get("baseline_reason_code"),
            "baseline_raw_record_count": fact["behavioral_deviation_metrics"].get("baseline_raw_record_count"),
            "baseline_lookback_seconds": fact["behavioral_deviation_metrics"].get("baseline_lookback_seconds"),
            "baseline_protocol": fact["behavioral_deviation_metrics"].get("baseline_protocol"),
            "baseline_destination_port": fact["behavioral_deviation_metrics"].get("baseline_destination_port"),
            "indicator_count": len(flagged_ids),
            "indicators": fact["flags"],
            "abstention_reasons": fact["abstention_reasons"],
            "abstention_reason_codes": fact["abstention_reason_codes"],
            "hostname": None,
            "source_kind": source_kind,
            "encryption_status": fact["encryption_status"],
            "session_started_at": None if result.evidence[latest_index].session_error else record.started_at,
            "session_ended_at": None if result.evidence[latest_index].session_error else record.ended_at,
            "dst_ip": record.dst_ip,
            "dst_port": record.dst_port,
            "flow_id": result.evidence[latest_index].evidence_id,
            "flagged": any(value is True for value in fact["flags"].values()),
            "has_indicators": bool(flagged_ids),
            "decrypt_flows": [
                {"flow_id": flow.evidence_id, "dst_ip": flow.record.dst_ip,
                 "dst_port": flow.record.dst_port}
                for flow in result.evidence
                if flow.evidence_id in flagged_ids
            ],
            "tls_version": record.tls_version,
            "dns_query_name": record.dns_query_name,
        })
    flow_limit = 1000
    with get_service().store.connect() as db:
        flow_rows = db.execute(
            "SELECT evidence_id, record_json FROM metadata "
            "WHERE source_kind=? AND ended_at >= ? AND ended_at < ? "
            "ORDER BY ended_at DESC, evidence_id DESC LIMIT ?",
            (source_kind, start.isoformat(), end.isoformat(), flow_limit + 1),
        ).fetchall()
    flow_fields = cached_flow_fields(flow_rows[:flow_limit], source_kind)
    flows = []
    for row in flow_rows[:flow_limit]:
        record = MetadataRecord.model_validate_json(row["record_json"])
        flows.append({
            "flow_id": row["evidence_id"],
            "source_kind": source_kind,
            "data_source": "mock" if source_kind == "demo" else "live",
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "src_port": record.src_port,
            "dst_port": record.dst_port,
            "application": flow_fields[row["evidence_id"]]["application"]["value"],
            "protocol": record.protocol,
            "tls_version": flow_fields[row["evidence_id"]]["tls_version"]["value"],
            "ja3_hash": flow_fields[row["evidence_id"]]["ja3"]["value"],
            "ja3s_hash": flow_fields[row["evidence_id"]]["ja3s"]["value"],
            "tcp_rtt_ms": flow_fields[row["evidence_id"]]["tcp_rtt_ms"]["value"],
            "fields": flow_fields[row["evidence_id"]],
            "started_at": record.started_at,
            "ended_at": record.ended_at,
            "simulated_enrichment": dashboard_simulated_enrichment(record, source_kind),
        })
    return {
        "start": start, "end": end, "source_kind": source_kind,
        "stored_records_in_event_window": received, "last_received_at": last_received,
        "live_last_received_at": live_received,
        "summary": {
            "delivered_records": None,
            "stored_records": received,
            "eligible_sessions": sum(host["flow_count"] for host in hosts),
            "evaluated_sessions": sum(host["evaluated_count"] for host in hosts),
            "abstained_sessions": sum(host["abstained_count"] for host in hosts),
            "not_evaluated_sessions": sum(host["not_evaluated_count"] for host in hosts),
            "indicator_sessions": sum(host["indicator_count"] for host in hosts),
            "indicator_hosts": sum(host["has_indicators"] for host in hosts),
        },
        "collector_health": "unknown", "poller_health": poller,
        "flow_records": flows,
        "flow_records_shown": len(flows),
        "flow_records_truncated": len(flow_rows) > flow_limit,
        "hosts": hosts,
    }


@router.get("/api/live/flows", dependencies=[Depends(require_token)])
def recent_live_flows(limit: int = Query(default=50, ge=1, le=200)):
    now = utc_now()
    with get_service().store.connect() as db:
        last_received, poller = live_health(db, now)
        stored = db.execute("SELECT COUNT(*) FROM metadata WHERE source_kind='live'").fetchone()[0]
        rows = db.execute(
            "SELECT evidence_id, record_json, received_at FROM metadata "
            "WHERE source_kind='live' ORDER BY ended_at DESC, evidence_id DESC LIMIT ?",
            (limit + 1,),
        ).fetchall()

    flow_fields = cached_flow_fields(rows[:limit], "live")
    flows = []
    for row in rows[:limit]:
        record = MetadataRecord.model_validate_json(row["record_json"])
        flows.append({
            "flow_id": row["evidence_id"],
            "record_id": record.record_id,
            "source_kind": "live",
            "data_source": "live",
            "is_simulated": False,
            "analysis_status": "not_evaluated",
            "received_at": row["received_at"],
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "src_port": record.src_port,
            "dst_port": record.dst_port,
            "application": flow_fields[row["evidence_id"]]["application"]["value"],
            "protocol": record.protocol,
            "started_at": record.started_at,
            "ended_at": record.ended_at,
            "simulated_enrichment": None,
            "tls_version": flow_fields[row["evidence_id"]]["tls_version"]["value"],
            "ja3_hash": flow_fields[row["evidence_id"]]["ja3"]["value"],
            "ja3s_hash": flow_fields[row["evidence_id"]]["ja3s"]["value"],
            "tcp_rtt_ms": flow_fields[row["evidence_id"]]["tcp_rtt_ms"]["value"],
            "fields": flow_fields[row["evidence_id"]],
        })

    return {
        "source_kind": "live",
        "data_source": "live",
        "analysis_status": "not_evaluated",
        "as_of": now,
        "last_received_at": last_received,
        "stored_live_records": stored,
        "poller_health": poller,
        "limit": limit,
        "flow_records_shown": len(flows),
        "flow_records_truncated": len(rows) > limit,
        "flow_records": flows,
    }


@router.get("/api/flows/{flow_id}/decrypt/status", dependencies=[Depends(require_token)])
def decrypt_status(flow_id: str, principal: str = Depends(capture_principal)):
    return {"status": decrypt_states.get((principal, flow_id), "idle")}


@router.post("/api/flows/{flow_id}/decrypt", dependencies=[Depends(require_token)])
def decrypt(
    flow_id: str, response: Response, source_kind: SourceKind = "live",
    time_window_minutes: int = Query(default=10, ge=1, le=1440),
    as_of: datetime | None = None, report_id: UUID | None = None,
    principal: str = Depends(capture_principal),
):
    response.headers["Cache-Control"] = "no-store"
    with get_service().store.connect() as db:
        row = db.execute("SELECT record_json FROM metadata WHERE evidence_id=? AND source_kind=?",
                         (flow_id, source_kind)).fetchone()
    if row is None:
        raise HTTPException(404, "Flow not found.")
    record = json.loads(row["record_json"])
    end = as_of or utc_now()
    if end.utcoffset() is None:
        raise HTTPException(422, "Window end requires a timezone.")
    end = end.astimezone(timezone.utc)
    analysis = snapshot(record["src_ip"], end, source_kind, time_window_minutes)
    fact = next((f for f in analysis.combined_facts if f["evidence_id"] == flow_id), None)
    if fact is None:
        raise HTTPException(404, "Flow is outside the selected window.")
    if not any(value is True for value in fact["flags"].values()):
        raise HTTPException(409, "Decrypt is only available for flagged flows.")
    prediction = prior_stage_report(str(report_id), record["src_ip"], principal) if report_id else None
    prior = {
        "source_kind": source_kind, "ip_address": record["src_ip"],
        "window_start": (end - timedelta(minutes=time_window_minutes)).isoformat(),
        "window_end": end.isoformat(),
        "result": {
            "detection_status": fact["detection_status"], "severity": fact["severity"],
            "evidence_confidence_scores": [fact["evidence_confidence_score"]],
            "behavioral_deviation_metrics": [fact["behavioral_deviation_metrics"]],
            "facts": [fact["flags"]], "flow_count": 1,
            "stage1_prediction": prediction["result"].get("assessment") if prediction else None,
        },
    }
    if prediction and (prediction["source_kind"] != source_kind or
                       prediction["window_start"] != prior["window_start"] or
                       prediction["window_end"] != prior["window_end"]):
        raise HTTPException(409, "Stage 1 report does not match the capture window.")
    if not decrypt_lock.acquire(blocking=False):
        raise HTTPException(409, "Five demo decrypt requests are already running.")

    def progress(status: str):
        decrypt_states[(principal, flow_id)] = status

    try:
        if len(decrypt_states) >= 256:
            decrypt_states.clear()
        progress("requesting")
        result = decrypt_flow(record, fact, prior, flow_id, principal, get_evidence_vault(), progress)
        saved = save_assessment(
            get_service().store, record["src_ip"], source_kind,
            datetime.fromisoformat(prior["window_start"]), end, result,
            run_id=str(uuid4()), origin="stage2", owner=principal,
        )
        progress("done")
        return {**result, "report_id": saved["id"]}
    except APITimeoutError as exc:
        progress("failed")
        log.exception("Demo Stage 2 timed out")
        raise HTTPException(504, "Local Stage 2 inference timed out; capture remains vaulted.") from exc
    except (requests.RequestException, APIConnectionError, OpenAIError, OutputParserException,
            PredictionError, OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        progress("failed")
        log.exception("Demo decrypt failed for flow %s", flow_id)
        raise HTTPException(502, "Demo decrypt failed; check server logs, agent cleanup and collector configuration.") from exc
    finally:
        decrypt_lock.release()


@router.get("/api/captures/{capture_id}/verify", dependencies=[Depends(require_token)])
def verify_capture(capture_id: UUID, response: Response, principal: str = Depends(capture_principal)):
    response.headers["Cache-Control"] = "no-store"
    try:
        result = get_evidence_vault().verify(str(capture_id), principal)
    except (OSError, sqlite3.Error, ValueError) as exc:
        log.exception("Vault verification failed")
        raise HTTPException(503, "Evidence vault verification unavailable.") from exc
    if result is None:
        raise HTTPException(404, "Capture not found.")
    return result


class PrecryptConfirmation(StrictModel):
    confirmed: bool = Field(strict=True)
    ip_address: str
    report_id: UUID

    _ip = field_validator("ip_address")(valid_ip)


class PrecryptRequest(StrictModel):
    ip_address: str
    auth_token: SecretStr = Field(min_length=1, max_length=1024)
    report_id: UUID | None = None
    confirmation: PrecryptConfirmation | None = None
    source_kind: SourceKind = "live"
    as_of: datetime | None = None
    time_window_minutes: int = Field(default=15, strict=True, ge=1, le=1440)

    _ip = field_validator("ip_address")(valid_ip)


@router.post("/api/precrypt", dependencies=[Depends(require_token)])
async def precrypt(
    req: PrecryptRequest, response: Response, request: Request,
    principal: str = Depends(capture_principal),
):
    if read_only_mode():
        raise HTTPException(403, "Read-only mode refuses Precryption.")
    config = {name: os.environ.get(name, "") for name in (
        "FM_HOST", "FM_USERNAME", "FM_PASSWORD", "FM_CA_CERT_PATH",
    )}
    has_config = all(value.strip() for value in config.values())
    demo_only = not has_config and os.environ.get("HACKATHON_DEMO_MODE") == "true"
    expected = ((os.environ.get("ETA_PRECRYPT_DEMO_TOKEN") or os.environ.get("ETA_API_TOKEN"))
                if demo_only else os.environ.get("ETA_PRECRYPT_LIVE_TOKEN"))
    if not expected:
        raise HTTPException(503, "Configure ETA_PRECRYPT_DEMO_TOKEN or ETA_API_TOKEN." if demo_only
                            else "Configure ETA_PRECRYPT_LIVE_TOKEN; live authorization never falls back.")
    key = req.auth_token.get_secret_value()
    if not secrets.compare_digest(key.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(403, "Invalid Precryption authorization token.")
    if not has_config and not demo_only:
        raise HTTPException(503, "Set FM_HOST, FM_USERNAME, FM_PASSWORD and FM_CA_CERT_PATH.")
    if demo_only and req.ip_address != "172.20.0.3":
        raise HTTPException(503, "Offline demo mode only supports the explicitly simulated hackathon target.")
    prior = None
    if demo_only:
        prior = prior_stage_report(str(req.report_id), req.ip_address, principal) if req.report_id else None
    else:
        require_local_metadata(request)
        if req.ip_address == "172.20.0.3":
            raise HTTPException(409, "This target uses the SIMULATED hackathon fixture, not live capture.")
        confirmation = req.confirmation
        if (not req.report_id or confirmation is None or not confirmation.confirmed
                or confirmation.ip_address != req.ip_address or confirmation.report_id != req.report_id):
            raise HTTPException(409, "Confirm this run for the same target IP and Stage 1 report ID.")
        if req.as_of is None or req.as_of.utcoffset() is None:
            raise HTTPException(422, "An explicit timezone-aware Stage 1 window end is required.")
        end = req.as_of.astimezone(timezone.utc)
        prior = prior_stage_report(
            str(req.report_id), req.ip_address, principal, source_kind=req.source_kind,
            window_start=(end - timedelta(minutes=req.time_window_minutes)).isoformat(),
            window_end=end.isoformat(),
        )
        if req.source_kind != "live":
            raise HTTPException(409, "Live Precryption requires a live Stage 1 report.")
        if not os.environ.get("CAPTURE_INTERFACE", "").strip():
            raise HTTPException(503, "Set CAPTURE_INTERFACE to the owner-verified target traffic interface.")
        if not os.environ.get("FM_TARGET_INVENTORY_PATH", "").strip():
            raise HTTPException(503, "Set the owner-verified FM_TARGET_INVENTORY_PATH before any deployment.")

    def execute():
        if not precryption_lock.acquire(blocking=False):
            raise HTTPException(409, "Another Precryption request is already running.")
        service = None
        try:
            service = GigamonLivePrecryption()
            if not demo_only:
                service.authenticate(
                    config["FM_HOST"], config["FM_USERNAME"], config["FM_PASSWORD"], config["FM_CA_CERT_PATH"],
                )
                if not service.confirm_target(req.ip_address):
                    raise FMTransportError("FM did not confirm the exact target; no profile was deployed.")
                service.deploy_ebpf_profile(req.ip_address)
            return service.capture_live_plaintext(
                req.ip_address, interface=os.environ.get("CAPTURE_INTERFACE", "en0"),
            )
        finally:
            if service is not None:
                service.close()
            precryption_lock.release()

    try:
        extracted = await run_in_threadpool(execute)
    except TimeoutError as exc:
        raise HTTPException(404, "No matching capture received before timeout.") from exc
    except FMTransportError as exc:
        raise HTTPException(502, "FM authentication, target confirmation or deployment failed; no capture returned.") from exc
    except (CaptureConfigurationError, ValueError) as exc:
        raise HTTPException(503, "Capture configuration failed; verify FM trust and CAPTURE_INTERFACE.") from exc
    response.headers["Cache-Control"] = "no-store"
    result = {
        "status": "success",
        "simulation": extracted["simulation"],
        "attribution_verified": extracted["attribution_verified"],
        "source": extracted["source"],
        "fm_deployment": "not_requested_demo_mode" if demo_only else "request_accepted_not_verified",
        "authorization": "API bearer token and demo token verified locally" if demo_only else "Dedicated live token and per-run confirmation verified",
        "stages": ["simulation_complete"] if extracted["simulation"] else [
            "fm_authenticated", "target_confirmed", "deployment_request_accepted", "capture_received",
        ],
        "message": ("Simulated hackathon payload; no live packet was parsed." if extracted["simulation"]
                    else "Live packet parsed experimentally; PID and target attribution are unverified."),
        "pid": extracted["pid"],
        "process_name": extracted["process_name"],
        "plaintext_payload": extracted["plaintext"],
    }
    now = utc_now()
    try:
        record = {
            **result, "ip_address": req.ip_address, "report_id": str(req.report_id) if req.report_id else None,
            "source_kind": "demo" if extracted["simulation"] else "live",
            "window_start": prior["window_start"] if prior else (now - timedelta(minutes=10)).isoformat(),
            "window_end": prior["window_end"] if prior else now.isoformat(),
        }
        capture_id = await run_in_threadpool(lambda: get_capture_store().save(principal, record))
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise HTTPException(503, "Capture could not be stored within private storage limits.") from exc
    return {**result, "capture_id": capture_id}


class Chat(StrictModel):
    use_llm: bool = Field(default=False, strict=True)
    message: str = Field(min_length=1, max_length=128)
    selected_ip: str | None = None
    as_of: datetime | None = None
    source_kind: SourceKind = "live"
    time_window_minutes: int = Field(default=10, strict=True, ge=1, le=1440)
    capture_id: UUID | None = None


def fleet_context(end: datetime, source_kind: SourceKind, minutes: int) -> dict:
    start = end - timedelta(minutes=minutes)
    with get_service().store.connect() as db:
        rows = db.execute(
            "SELECT DISTINCT src_ip FROM metadata WHERE source_kind=? AND ended_at>=? AND ended_at<? "
            "ORDER BY src_ip LIMIT 1001", (source_kind, start.isoformat(), end.isoformat()),
        ).fetchall()
    if len(rows) > 1000:
        raise HTTPException(413, "Fleet window exceeds 1000 source hosts; narrow the window. No partial totals returned.")
    counts = {"NONE": 0, "MEDIUM": 0, "HIGH": 0}
    affected = []
    observed = abstained = evaluated = 0
    indicators = set()
    for row in rows:
        ip = row["src_ip"]
        result = snapshot(ip, end, source_kind, minutes)
        if not result.combined_facts:
            continue
        observed += 1
        counts[result.severity] += 1
        abstained += sum(fact["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA" for fact in result.combined_facts)
        evaluated += sum(fact["detection_status"] == "EVALUATED" for fact in result.combined_facts)
        if result.severity != "NONE":
            triggered = sorted({
                key for fact in result.combined_facts for key, value in fact["flags"].items() if value is True
            })
            indicators.update(triggered)
            affected.append({"ip": ip, "severity": result.severity, "indicators": triggered})
    affected.sort(key=lambda host: (host["severity"] != "HIGH", host["ip"]))
    return {
        "source_kind": source_kind, "window_start": start.isoformat(), "window_end": end.isoformat(),
        "observed_hosts": observed, "severity_counts": counts, "affected_host_count": len(affected),
        "abstained_flows": abstained, "evaluated_flows": evaluated,
        "affected_hosts": affected[:20], "host_details_omitted": max(0, len(affected) - 20),
        "triggered_indicators": sorted(indicators),
    }


@router.post("/api/chat", dependencies=[Depends(require_token)])
def chat(req: Chat, response: Response, principal: str = Depends(capture_principal)):
    response.headers["Cache-Control"] = "no-store"
    if req.capture_id is not None:
        try:
            capture = get_capture_store().get(str(req.capture_id), principal)
        except (OSError, sqlite3.Error) as exc:
            raise HTTPException(503, "Private capture storage is unavailable.") from exc
        try:
            vault = get_evidence_vault() if capture is None else None
            metadata = vault.metadata(str(req.capture_id), principal) if vault is not None else None
            if metadata is not None:
                context = json.loads(metadata["context_json"])
                if req.selected_ip != context["ip_address"] or req.source_kind != context["source_kind"]:
                    raise HTTPException(409, "Capture does not match the selected IP and source.")
                if not req.use_llm:
                    raise HTTPException(422, "Stage 2 explanation requires use_llm=true.")
                if vault is not None:
                    return analyze_vault_capture(vault, str(req.capture_id), principal)
        except (OSError, sqlite3.Error, ValueError) as exc:
            log.exception("Vault capture context failed")
            raise HTTPException(503, "Evidence vault unavailable or integrity verification failed.") from exc
        except (OpenAIError, OutputParserException, PredictionError) as exc:
            log.exception("Vault Stage 2 analysis failed")
            raise HTTPException(502, "Stage 2 inference failed.") from exc
        if capture is None:
            raise HTTPException(404, "Capture not found or expired.")
        if req.selected_ip != capture["ip_address"] or req.source_kind != capture["source_kind"]:
            raise HTTPException(409, "Capture does not match the selected IP and source.")
        if not capture["report_id"]:
            raise HTTPException(409, "Capture must be bound to a Stage 1 report before explanation.")
        prior = prior_stage_report(capture["report_id"], capture["ip_address"], principal)
        if (capture["window_start"] != prior["window_start"] or capture["window_end"] != prior["window_end"]
                or (req.as_of is not None and req.as_of.isoformat() != capture["window_end"])
                or (datetime.fromisoformat(capture["window_end"]) - timedelta(minutes=req.time_window_minutes))
                   .isoformat() != capture["window_start"]):
            raise HTTPException(409, "Capture does not match the Stage 1 window.")
        if not req.use_llm:
            raise HTTPException(422, "Stage 2 explanation requires use_llm=true.")
        try:
            result = explain_capture(capture, prior)
            report = save_assessment(
                get_service().store, capture["ip_address"], capture["source_kind"],
                datetime.fromisoformat(capture["window_start"]), datetime.fromisoformat(capture["window_end"]),
                result, run_id=str(uuid4()), origin="stage2", owner=principal,
            )
            return {**result, "report_id": report["id"]}
        except APITimeoutError as exc:
            raise HTTPException(504, "Local Stage 2 inference timed out.") from exc
        except APIConnectionError as exc:
            raise HTTPException(503, "Cannot reach local Ollama.") from exc
        except (OpenAIError, OutputParserException, ValidationError, PredictionError, ValueError) as exc:
            raise HTTPException(502, "Stage 2 explanation failed evidence validation; no report saved.") from exc
    words = req.message.strip().split()
    end = req.as_of or utc_now()
    if end.utcoffset() is None:
        raise HTTPException(422, "Window end requires a timezone.")
    end = end.astimezone(timezone.utc)
    if not words:
        raise HTTPException(422, "Enter a question or investigate <IP>.")
    if words[0].lower() != "investigate" and not req.selected_ip:
        summary = fleet_context(end, req.source_kind, req.time_window_minutes)
        if not req.use_llm:
            return {"stage": "fleet", "agent": "fleet_soc_lead", "summary": summary}
        try:
            return explain_fleet(summary, req.message)
        except APITimeoutError as exc:
            raise HTTPException(504, "Local fleet inference timed out.") from exc
        except APIConnectionError as exc:
            raise HTTPException(503, "Cannot reach local Ollama.") from exc
        except (OpenAIError, OutputParserException, ValidationError, PredictionError, ValueError) as exc:
            raise HTTPException(502, "Fleet explanation failed evidence validation.") from exc
    if words[0].lower() == "investigate" and len(words) > 2:
        raise HTTPException(422, "Use investigate <IP> or select a host.")
    try:
        ip = str(ip_address(
            words[1] if words[0].lower() == "investigate" and len(words) == 2 else req.selected_ip or ""
        ))
    except ValueError as exc:
        raise HTTPException(422, "Select a host or enter a valid IP.") from exc
    analysis = snapshot(ip, end, req.source_kind, req.time_window_minutes)
    facts = analysis.combined_facts
    if not facts:
        raise HTTPException(404, f"No observations in this {req.source_kind} window.")
    result = {
        "stage": 1,
        "agent": "metadata_triage",
        "ip": ip,
        "window_start": (end - timedelta(minutes=req.time_window_minutes)).isoformat(),
        "window_end": end.isoformat(),
        "encryption_unverified": any(
            f["encryption_status"] == "unverified"
            or f["limitations"].get("baseline_includes_unverified_encryption") for f in facts
        ),
        "detection_status": analysis.status,
        "severity": analysis.severity,
        "evidence_confidence_scores": [f["evidence_confidence_score"] for f in facts],
        "behavioral_deviation_metrics": [f["behavioral_deviation_metrics"] for f in facts],
        "detection_statuses": [f["detection_status"] for f in facts],
        "flow_count": sum("protocol_behavior" not in f for f in facts),
        "protocol_window_count": sum("protocol_behavior" in f for f in facts),
        "facts": [f["flags"] for f in facts],
        "alerts": [
            {"evidence_id": f["evidence_id"], "severity": f["severity"],
             "evidence_confidence_score": f["evidence_confidence_score"],
             "indicators": [name for name, value in f["flags"].items() if value is True]}
            for f in facts if f["severity"] != "NONE"
        ],
        "pattern_states": [f["flags"] for f in facts],
        "formatted_flows": [
            f"{'Protocol window' if 'protocol_behavior' in f else 'Flow'} {i}: "
            f"{f['detection_status']} | severity: {f['severity']} | "
            f"confidence: {f['evidence_confidence_score']} | "
            f"{format_pattern_results(f['flags'], f['unavailable_checks'])} | "
            f"application: {f['application'] or 'not supplied'} | protocol: {f['protocol']} | "
            f"encryption: {'assumed, not observed; flags conditional' if f['encryption_status'] == 'unverified' else 'observed classification'}" +
            (" | baseline includes unverified encryption; comparisons conditional"
             if f["limitations"].get("baseline_includes_unverified_encryption") else "") +
            (f" | measured: {f['protocol_behavior']}" if "protocol_behavior" in f else "")
            for i, f in enumerate(facts, 1)
        ],
        "unavailable_checks": [f["unavailable_checks"] for f in facts],
    }
    if not req.use_llm:
        return result
    try:
        result = {**result, **assess_window(facts)}
        report = save_assessment(
            get_service().store, ip, req.source_kind, end - timedelta(minutes=req.time_window_minutes), end,
            result, run_id=str(uuid4()), origin="dashboard",
            owner=principal,
        )
        return {**result, "report_id": report["id"], "created_at": report["created_at"],
                "window_start": report["window_start"], "window_end": report["window_end"]}
    except APITimeoutError as exc:
        raise HTTPException(504, "Ollama timed out.") from exc
    except APIConnectionError as exc:
        raise HTTPException(503, "Cannot reach local Ollama.") from exc
    except OpenAIError as exc:
        raise HTTPException(502, "Ollama rejected the assessment request.") from exc
    except (OutputParserException, ValidationError, PredictionError, ValueError) as exc:
        raise HTTPException(502, "Ollama assessment failed structured evidence validation.") from exc


async def safe_precrypt_validation(request: Request, exc: RequestValidationError):
    if request.url.path == "/api/precrypt":
        return JSONResponse(status_code=422, content={"detail": "Invalid Precryption request."})
    return await request_validation_exception_handler(request, exc)


async def audit_precrypt(request: Request, call_next):
    if request.url.path != "/api/precrypt" or request.method != "POST":
        return await call_next(request)
    target = report_id = None
    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        body = {}
    if isinstance(body, dict):
        try:
            target = str(ip_address(body.get("ip_address", "")))
        except ValueError:
            pass
        try:
            report_id = str(UUID(str(body.get("report_id", ""))))
        except ValueError:
            pass
    outcome = "internal_error"
    try:
        response = await call_next(request)
        outcome = f"http_{response.status_code}"
        return response
    finally:
        log.info("precryption_audit %s", json.dumps({
            "time": utc_now().isoformat(), "target_ip": target, "report_id": report_id, "outcome": outcome,
        }))


app = FastAPI()
app.include_router(router)
app.middleware("http")(read_only_guard)
app.middleware("http")(audit_precrypt)
app.add_exception_handler(RequestValidationError, safe_precrypt_validation)
