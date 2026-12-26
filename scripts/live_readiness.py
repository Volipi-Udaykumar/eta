#!/usr/bin/env python3
"""Read-only ETA live readiness assessment.

Usage: live_readiness.py --db PATH --host IP [--host IP ...]
    --start UTC --end UTC [--manifest PATH]
    [--evidence-snapshot PATH] [--spool-snapshot PATH]

All timestamps are ISO 8601 UTC with Z or +00:00; the window is [start,end).
The manifest is JSON with exactly five attempts, each a unique directional TCP
tuple. Example structure (repeat the attempt five times with unique tuples):

{"attempts": [{
  "src_ip":"192.0.2.1", "src_port":12345, "dst_ip":"192.0.2.2",
  "dst_port":443, "transport":"TCP", "start":"2026-01-01T00:00:00Z",
  "end":"2026-01-01T00:01:00Z",
    "https_verified":true, "verification_ref":"curl output and trust configuration",
  "capture": {"evidence_ref":"capture and frame references",
    "src_ip":"192.0.2.1", "src_port":12345, "dst_ip":"192.0.2.2",
    "dst_port":443, "transport":"TCP", "start":"2026-01-01T00:00:00Z",
    "end":"2026-01-01T00:01:00Z", "ja3_hash":"32 hex characters",
    "ja3s_hash":"32 hex characters", "tls_version":"observed version",
    "tcp_rtt_ms":1.0},
  "raw_amx": {"evidence_ref":"raw AMX record location",
    "src_ip":"192.0.2.1", "src_port":12345, "dst_ip":"192.0.2.2",
    "dst_port":443, "transport":"TCP", "start":"2026-01-01T00:00:00Z",
    "end":"2026-01-01T00:01:00Z", "record_id":"ETA record_id",
    "exporter_id":"amx-assumed:...", "ssl_fingerprint_ja3":"32 hex characters",
    "ssl_fingerprint_ja3s":"32 hex characters", "ssl_protocol_version":"observed version",
    "tcp_rtt":"0.001"},
  "ui": {"evidence_ref":"UI observation location",
    "src_ip":"192.0.2.1", "src_port":12345, "dst_ip":"192.0.2.2",
    "dst_port":443, "transport":"TCP", "start":"2026-01-01T00:00:00Z",
    "end":"2026-01-01T00:01:00Z", "flow_id":"stored evidence_id",
    "source_kind":"live", "ja3_hash":"32 hex characters",
    "ja3s_hash":"32 hex characters", "tls_version":"observed version",
    "tcp_rtt_ms":1.0}
}]}

Optional local service evidence is a JSON object with api, ui, processor and
receiver entries, each {"status":"healthy" or "unhealthy", "observed_at":"...Z",
"evidence_ref":"..."}. Each attempt may also contain separate ami_extraction,
amx_export and collector_mapping objects with evidence_ref and the same tuple
and start/end format as capture. Each has a fields object with actual values
keyed by ja3_hash, ja3s_hash, tls_version, tcp_rtt_ms or timing. For
collector_mapping each field is an object containing raw_field, stored_field,
raw_value and stored_value. Timing is an object with interval_mean,
timing_std_dev and interval_samples. Missing fields are unknown, not absent.
These are owner attestations, not live probes.
The optional spool snapshot is an existing local receiver SQLite database;
its retained records are not a complete history. An absent snapshot is unknown.

Stage values, time intervals and references must be independently observed,
not inferred from other stages. transport is an explicit TCP attestation even
when ETA's application-normalized protocol is HTTPS/TLS. Raw AMX field names
are those used by amx_processor. Its RTT is assumed seconds; capture RTT is a
separate measurement and is not compared with exporter RTT. Storage and UI RTT
are compared with the exporter conversion. Manifest assertions are supplied by
the caller, require independent trust, and are not cryptographic proof. No data
is generated. Caller attestations cannot establish independently verified
service health, so this version always returns NOT EVALUATED (exit 1).
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import re
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from eta_engine import (  # noqa: E402
    BASELINE_QUERY_SECONDS, MAX_WINDOW_RECORDS, MIN_TIMING_SAMPLES,
    AnalysisLimitError, MetadataRecord, Store, StoredFlow, analyze,
    fetch_host_baseline, in_live_scope, live_scope, protocol_window_facts, rtt_milliseconds,
)

MAX_SNAPSHOT_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
MAX_READ_BYTES = 32 * 1024 * 1024
RECENT_DURATION = timedelta(minutes=15)


class ReadOnlyStore(Store):
    """One query-only connection and snapshot; never invoke Store.__init__."""

    def __init__(self, path):
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        self.db = sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_RECORD_BYTES)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("BEGIN")
            self.db.execute("SELECT 1 FROM metadata LIMIT 1").fetchone()
        except Exception:
            self.db.close()
            raise

    @contextmanager
    def connect(self):
        yield self.db

    def close(self):
        self.db.close()

    def _read(self, where, params, deadline, include_context=False, network=None, include_all=False):
        limit = monotonic() + BASELINE_QUERY_SECONDS
        deadline = min(deadline, limit) if deadline is not None else limit
        self.db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        try:
            rows = self.db.execute(
                "SELECT m.*, s.session_key AS amx_session_key, s.generation AS amx_generation "
                "FROM metadata m LEFT JOIN metadata_sessions s ON s.evidence_id=m.evidence_id "
                f"WHERE {where} ORDER BY m.ended_at, m.evidence_id LIMIT ?",
                (*params, MAX_WINDOW_RECORDS + 1),
            )
            result = []
            read_bytes = 0
            for index, row in enumerate(rows):
                if monotonic() >= deadline:
                    raise AnalysisLimitError("Raw read deadline exceeded")
                if index >= MAX_WINDOW_RECORDS:
                    # The plain base error prevents analyze()'s aggregation fallback.
                    raise AnalysisLimitError("Raw read exceeds 10,000 rows; no aggregation fallback")
                read_bytes += sum(len(value.encode("utf-8")) if isinstance(value, str) else len(value)
                                  if isinstance(value, bytes) else 32 for value in row)
                if read_bytes > MAX_READ_BYTES:
                    raise AnalysisLimitError("Raw read exceeds byte limit")
                if row["source_kind"] != "live" or not row["exporter_id"].startswith("amx-assumed:"):
                    raise AnalysisLimitError("Unknown or non-AMX live provenance in detector input")
                raw = json.loads(row["record_json"])
                if raw.get("simulated_enrichment") is not None:
                    raise AnalysisLimitError("Simulated enrichment in live detector input")
                record = MetadataRecord.model_validate(raw)
                if record.src_ip != row["src_ip"]:
                    raise AnalysisLimitError("Stored host disagrees with record")
                stored_end = datetime.fromisoformat(row["ended_at"].replace("Z", "+00:00"))
                if stored_end.utcoffset() is None or stored_end != record.ended_at:
                    raise AnalysisLimitError("Stored timestamp disagrees with record")
                if network is not None and ipaddress.ip_address(record.src_ip) not in network:
                    continue
                if not include_all and not record.eta_eligible and not (include_context and record.context_eligible):
                    continue
                result.append(StoredFlow(
                    evidence_id=row["evidence_id"], exporter_id=row["exporter_id"],
                    source_kind=row["source_kind"], record=record, serialized_bytes=row["serialized_bytes"],
                    amx_session_key=row["amx_session_key"], amx_generation=row["amx_generation"],
                ))
            if monotonic() >= deadline:
                raise AnalysisLimitError("Raw read deadline exceeded")
            return result
        except sqlite3.OperationalError as exc:
            raise AnalysisLimitError(f"Read unavailable or deadline exceeded: {exc}") from exc
        finally:
            self.db.set_progress_handler(None, 0)

    def flows(self, ip, kind, start, end, *, include_context=False, baseline_deadline=None):
        if kind != "live":
            raise AnalysisLimitError("Only live data is allowed")
        return self._read(
            "m.src_ip=? AND m.source_kind=? AND m.ended_at>=? AND m.ended_at<?",
            (ip, kind, start.isoformat(), end.isoformat()), baseline_deadline, include_context,
        )

    def raw_window(self, ip, start, end):
        return self._read(
            "m.src_ip=? AND m.source_kind=? AND m.ended_at>=? AND m.ended_at<?",
            (ip, "live", start.isoformat(), end.isoformat()), None, include_all=True,
        )

    def peer_flows(self, ip, kind, start, end, *, baseline_deadline=None):
        if kind != "live":
            raise AnalysisLimitError("Only live data is allowed")
        address = ipaddress.ip_address(ip)
        if address.version != 4:
            return []
        network = ipaddress.ip_network(f"{address}/24", strict=False)
        prefix = ".".join(str(network.network_address).split(".")[:3]) + ".%"
        return self._read(
            "m.source_kind=? AND m.ended_at>=? AND m.ended_at<? AND m.src_ip LIKE ? AND m.src_ip!=?",
            (kind, start.isoformat(), end.isoformat(), prefix, ip), baseline_deadline, network=network,
        )


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", value
    ):
        raise ValueError("Timestamp must be ISO 8601 UTC with Z or +00:00")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def interval(obj):
    start, end = utc(obj["start"]), utc(obj["end"])
    if start >= end:
        raise ValueError("Interval must have positive duration")
    return start, end


def overlap(a, b):
    return max(a[0], b[0]) < min(a[1], b[1])


def tuple_of(obj):
    if obj.get("transport") != "TCP":
        raise ValueError("Transport must explicitly be TCP")
    ports = (obj["src_port"], obj["dst_port"])
    if any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("TCP ports must be integers between 1 and 65535")
    return (str(ipaddress.ip_address(obj["src_ip"])), ports[0],
            str(ipaddress.ip_address(obj["dst_ip"])), ports[1], "TCP")


def observed_text(obj, name):
    value = obj.get(name)
    if (not isinstance(value, str) or not value.strip() or value != value.strip()
            or value.casefold() in {"0", "none", "null", "unknown", "n/a", "not available", "not evaluated"}):
        raise ValueError(f"Missing or invalid observed {name}")
    return value


def fingerprint(obj, name):
    value = observed_text(obj, name)
    if not re.fullmatch(r"[a-fA-F0-9]{32}", value) or value == "0" * 32:
        raise ValueError(f"Invalid or zero {name}")
    return value.lower()


def version(obj, name):
    value = observed_text(obj, name)
    if re.fullmatch(r"(?:0[xX])?0+(?:\.0+)*", value):
        raise ValueError(f"Zero TLS version in {name}")
    return value


def positive_number(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"Missing or nonpositive {name}")
    return float(value)


def flow_tuple(record):
    return (record.src_ip, record.src_port, record.dst_ip, record.dst_port, "TCP")


def tcp_record(record):
    return record.protocol in {"6", "TCP", "HTTPS", "TLS", "SSL", "SSL/TLS"} or record.protocol.startswith(
        ("TLS ", "TLSV", "SSL ", "SSLV")
    )


def check_attempt(attempt, window, hosts, candidates, scope, progress):
    progress["checking"] = "attempt"
    key, bounds = tuple_of(attempt), interval(attempt)
    if key[0] not in hosts or bounds[0] < window[0] or bounds[1] > window[1]:
        raise ValueError("Attempt outside requested host scope or window")
    if attempt.get("https_verified") is not True:
        raise ValueError("Successful certificate-verified HTTPS not attested")
    observed_text(attempt, "verification_ref")
    stages = {}
    values = {}
    for name in ("capture", "raw_amx"):
        progress["checking"] = name
        stage = attempt.get(name)
        if not isinstance(stage, dict):
            raise ValueError(f"{name} stage absent or ambiguous")
        observed_text(stage, "evidence_ref")
        if tuple_of(stage) != key or not overlap(interval(stage), bounds):
            raise ValueError(f"{name} tuple or time mismatch")
        stages[name] = stage
        if name == "capture":
            values[name] = (fingerprint(stage, "ja3_hash"), fingerprint(stage, "ja3s_hash"),
                            version(stage, "tls_version"))
            capture_rtt = positive_number(stage.get("tcp_rtt_ms"), "capture RTT ms")
        else:
            values[name] = (fingerprint(stage, "ssl_fingerprint_ja3"),
                            fingerprint(stage, "ssl_fingerprint_ja3s"),
                            version(stage, "ssl_protocol_version"))
            raw_rtt = stage.get("tcp_rtt")
            if isinstance(raw_rtt, (int, float)) and not isinstance(raw_rtt, bool):
                raw_rtt = str(raw_rtt)
            raw_rtt = observed_text({"tcp_rtt": raw_rtt}, "tcp_rtt")
            exporter_ms = rtt_milliseconds(raw_rtt)
            if exporter_ms <= 0:
                raise ValueError("Missing or nonpositive exporter RTT")
        progress["stages"][name] = "REQUIRED FIELDS ATTESTED; CROSS-STAGE CHECKS PENDING"
    progress["checking"] = "storage"
    matches = [f for f in candidates.get(key[0], []) if flow_tuple(f.record) == key
               and tcp_record(f.record) and overlap((f.record.started_at, f.record.ended_at), bounds)]
    if len(matches) != 1:
        raise ValueError(f"Storage match absent or ambiguous ({len(matches)} matches)")
    flow = matches[0]
    record = flow.record
    values["storage"] = (fingerprint(record.model_dump(), "ja3_hash"),
                         fingerprint(record.model_dump(), "ja3s_hash"),
                         version(record.model_dump(), "tls_version"))
    if record.tcp_rtt != raw_rtt or record.tcp_rtt_ms != exporter_ms:
        raise ValueError("Exporter/storage RTT absent or mismatch")
    progress["stages"]["storage"] = "REQUIRED FIELDS PRESENT; CROSS-STAGE CHECKS PENDING"
    progress["checking"] = "ui"
    stage = attempt.get("ui")
    if not isinstance(stage, dict):
        raise ValueError("ui stage absent or ambiguous")
    observed_text(stage, "evidence_ref")
    if tuple_of(stage) != key or not overlap(interval(stage), bounds):
        raise ValueError("ui tuple or time mismatch")
    stages["ui"] = stage
    values["ui"] = (fingerprint(stage, "ja3_hash"), fingerprint(stage, "ja3s_hash"),
                    version(stage, "tls_version"))
    if positive_number(stage.get("tcp_rtt_ms"), "UI RTT ms") != exporter_ms:
        raise ValueError("UI/exporter RTT mismatch")
    progress["stages"]["ui"] = "REQUIRED FIELDS ATTESTED; CROSS-STAGE CHECKS PENDING"
    progress["checking"] = "cross-stage consistency"
    intervals = [bounds, (record.started_at, record.ended_at), *(interval(stage) for stage in stages.values())]
    if max(item[0] for item in intervals) >= min(item[1] for item in intervals):
        raise ValueError("Attempt and all stage intervals do not share an unambiguous overlap")
    if not in_live_scope(record, scope) or not record.encrypted:
        raise ValueError("Stored flow outside actual detector scope or encryption unverified")
    if not flow.amx_session_key or not flow.amx_generation:
        raise ValueError("Stored AMX session key/generation missing")
    session_rows = [f for f in candidates[key[0]] if f.amx_session_key == flow.amx_session_key
                    and f.amx_generation == flow.amx_generation]
    if any(flow_tuple(f.record) != key or not tcp_record(f.record) for f in session_rows):
        raise ValueError("AMX session contains different tuples or transports")
    if stages["raw_amx"].get("record_id") != record.record_id or stages["raw_amx"].get("exporter_id") != flow.exporter_id:
        raise ValueError("Raw AMX record/exporter identity does not match storage")
    if stages["ui"].get("flow_id") != flow.evidence_id or stages["ui"].get("source_kind") != "live":
        raise ValueError("UI flow identity or source mismatch")
    for index, field in enumerate(("ja3_hash", "ja3s_hash", "tls_version")):
        if len({item[index] for item in values.values()}) != 1:
            raise ValueError(f"{field} differs across stages")
    progress["stages"] = {name: "REQUIRED CHECKS PASSED; CAPTURE RTT NOT CROSS-COMPARED"
                          for name in progress["stages"]}
    return flow, {"evidence_id": flow.evidence_id, "stage_refs": {
        name: stage["evidence_ref"] for name, stage in stages.items()},
        "capture_rtt_ms": capture_rtt, "exporter_rtt_ms_assuming_seconds": exporter_ms,
        "interval_mean": record.interval_mean, "timing_std_dev": record.timing_std_dev,
        "interval_samples": record.interval_samples}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Ambiguous duplicate JSON field: {key}")
        result[key] = value
    return result


def without_missing(value):
    if isinstance(value, dict):
        return {key: without_missing(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [without_missing(item) for item in value if item is not None]
    return value


def load_snapshot(path):
    """Read an explicitly supplied local attestation, never discover a service."""
    with open(path, "rb") as source:
        data = source.read(MAX_SNAPSHOT_BYTES + 1)
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Evidence snapshot exceeds size limit")
    return json.loads(data, object_pairs_hook=unique_object)


def service_attestations(snapshot, as_of):
    result = {}
    for name in ("api", "ui", "processor", "receiver"):
        item = snapshot.get(name)
        try:
            if not isinstance(item, dict) or item.get("status") not in ("healthy", "unhealthy"):
                raise ValueError("service observation absent or invalid")
            ref = observed_text(item, "evidence_ref")
            when = utc(item.get("observed_at"))
            if not as_of - RECENT_DURATION <= when <= as_of:
                raise ValueError("observation outside current 15-minute freshness window")
            result[name] = {"status": "ATTESTED " + item["status"].upper(), "observed_at": when.isoformat(),
                            "evidence_ref": ref}
        except (ValueError, KeyError, TypeError) as exc:
            result[name] = {"status": "UNKNOWN", "reason": str(exc)}
    return result


def stage_attestations(attempt, window):
    """Separate upstream extraction/export from collector field mapping."""
    result = {}
    for name in ("ami_extraction", "amx_export", "collector_mapping"):
        try:
            if not isinstance(attempt, dict):
                raise ValueError("attempt absent")
            item = attempt.get(name)
            if not isinstance(item, dict):
                raise ValueError("independent stage evidence absent")
            ref = observed_text(item, "evidence_ref")
            bounds = interval(item)
            if (tuple_of(item) != tuple_of(attempt) or not overlap(bounds, interval(attempt))
                    or not overlap(bounds, window)):
                raise ValueError("stage tuple or time mismatch")
            stage = {"status": "ATTESTED", "evidence_ref": ref,
                     "start": bounds[0].isoformat(), "end": bounds[1].isoformat()}
            result[name] = stage
        except (ValueError, KeyError, TypeError) as exc:
            result[name] = {"status": "UNKNOWN", "reason": str(exc)}
    return result


FIELD_NAMES = ("ja3_hash", "ja3s_hash", "tls_version", "tcp_rtt_ms", "timing")
FIELD_STAGES = ("capture", "ami_extraction", "amx_export", "collector_mapping", "storage", "ui")
MAPPING_NAMES = {"ja3_hash": "ssl_fingerprint_ja3", "ja3s_hash": "ssl_fingerprint_ja3s",
                 "tls_version": "ssl_protocol_version", "tcp_rtt_ms": "tcp_rtt"}


def field_value(field, value):
    if field in ("ja3_hash", "ja3s_hash"):
        return fingerprint({field: value}, field)
    if field == "tls_version":
        return version({field: value}, field)
    if field == "tcp_rtt_ms":
        return positive_number(value, field)
    if not isinstance(value, dict):
        raise ValueError("timing requires measured interval statistics")
    mean = positive_number(value.get("interval_mean"), "interval_mean")
    std = value.get("timing_std_dev")
    samples = value.get("interval_samples")
    if (isinstance(std, bool) or not isinstance(std, (int, float)) or not math.isfinite(std) or std < 0
            or type(samples) is not int or samples < 1):
        raise ValueError("invalid timing statistics")
    return {"interval_mean": mean, "timing_std_dev": std, "interval_samples": samples}


def field_coverage(attempt, window, candidates):
    """Report each field independently; an unobserved stage is never a disappearance."""
    output = {field: {"stages": {}, "first_disappearance": "UNKNOWN"} for field in FIELD_NAMES}
    try:
        key, bounds = tuple_of(attempt), interval(attempt)
        if not overlap(bounds, window):
            raise ValueError("attempt outside requested window")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        for field in output.values():
            field["stages"] = {name: {"status": "UNKNOWN", "reason": str(exc)} for name in FIELD_STAGES}
        return output

    for name in FIELD_STAGES:
        try:
            if name == "storage":
                matches = [f for f in candidates.get(key[0], []) if flow_tuple(f.record) == key
                           and tcp_record(f.record) and overlap((f.record.started_at, f.record.ended_at), bounds)]
                if len(matches) != 1:
                    raise ValueError(f"Storage match absent or ambiguous ({len(matches)} matches)")
                flow = matches[0]
                data = flow.record.model_dump()
                ref = flow.evidence_id
                stage_bounds = (flow.record.started_at, flow.record.ended_at)
            else:
                item = attempt.get(name)
                if not isinstance(item, dict):
                    raise ValueError("independent stage evidence absent")
                ref = observed_text(item, "evidence_ref")
                if tuple_of(item) != key or not overlap(interval(item), bounds) or not overlap(interval(item), window):
                    raise ValueError("stage tuple or time mismatch")
                stage_bounds = interval(item)
                data = item if name in ("capture", "ui") else item.get("fields", {})
                if not isinstance(data, dict):
                    raise ValueError("stage fields must be an object")
            error = None
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            error = str(exc)
            data, ref = {}, None
        for field in FIELD_NAMES:
            try:
                if error:
                    raise ValueError(error)
                value = data.get(field)
                if name != "storage" and isinstance(value, dict) and value.get("absent") is True:
                    output[field]["stages"][name] = {"status": "ATTESTED ABSENT", "evidence_ref": ref,
                        "tuple": list(key), "start": stage_bounds[0].isoformat(),
                        "end": stage_bounds[1].isoformat()}
                    continue
                if field == "timing" and name in ("storage", "capture", "ui") and value is None:
                    value = {part: data.get(part) for part in ("interval_mean", "timing_std_dev", "interval_samples")}
                if name == "collector_mapping":
                    if not isinstance(value, dict) or field not in MAPPING_NAMES:
                        raise ValueError("field mapping evidence unavailable")
                    if (value.get("raw_field") != MAPPING_NAMES[field]
                            or value.get("stored_field") != ("tcp_rtt" if field == "tcp_rtt_ms" else field)):
                        raise ValueError("field mapping names mismatch")
                    raw_value, stored_value = value.get("raw_value"), value.get("stored_value")
                    if field == "tcp_rtt_ms":
                        raw_ms = rtt_milliseconds(str(raw_value))
                        stored_ms = rtt_milliseconds(str(stored_value))
                        if raw_ms != stored_ms:
                            raise ValueError("mapping values differ")
                        value = raw_ms
                    else:
                        value = field_value(field, raw_value)
                        if value != field_value(field, stored_value):
                            raise ValueError("mapping values differ")
                value = field_value(field, value)
                output[field]["stages"][name] = {"status": "OBSERVED" if name == "storage" else "ATTESTED",
                    "value": value, "evidence_ref": ref, "tuple": list(key),
                    "start": stage_bounds[0].isoformat(), "end": stage_bounds[1].isoformat()}
            except (ValueError, TypeError, OverflowError) as exc:
                output[field]["stages"][name] = {"status": "UNKNOWN", "reason": str(exc)}
    for field in output.values():
        previous_known = True
        for name in FIELD_STAGES:
            status = field["stages"][name]["status"]
            if status == "ATTESTED ABSENT":
                if previous_known:
                    field["first_disappearance"] = name
                break
            if status not in ("OBSERVED", "ATTESTED"):
                previous_known = False
    return output


def bounded_rows(db, sql, params=()):
    """Bound both scan time and materialized rows; never return a partial result."""
    deadline = monotonic() + BASELINE_QUERY_SECONDS
    db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
    try:
        rows = []
        total_bytes = 0
        for row in db.execute(sql, (*params, MAX_WINDOW_RECORDS + 1)):
            if monotonic() >= deadline:
                raise AnalysisLimitError("Snapshot read deadline exceeded")
            if len(rows) >= MAX_WINDOW_RECORDS:
                raise AnalysisLimitError("Snapshot read exceeds 10,000 rows")
            total_bytes += sum(len(value.encode("utf-8")) if isinstance(value, str) else len(value)
                               if isinstance(value, bytes) else 32 for value in row)
            if total_bytes > MAX_READ_BYTES:
                raise AnalysisLimitError("Snapshot read exceeds byte limit")
            rows.append(row)
        if monotonic() >= deadline:
            raise AnalysisLimitError("Snapshot read deadline exceeded")
        return rows
    finally:
        db.set_progress_handler(None, 0)


def aggregate_rows(db, sql, params=()):
    """Return exact SQL aggregates, or fail without reporting partial results."""
    deadline = monotonic() + BASELINE_QUERY_SECONDS
    db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
    try:
        rows = db.execute(sql, params).fetchall()
        if monotonic() >= deadline:
            raise AnalysisLimitError("Aggregate read deadline exceeded")
        return rows
    except sqlite3.OperationalError as exc:
        raise AnalysisLimitError(f"Aggregate read unavailable or deadline exceeded: {exc}") from exc
    finally:
        db.set_progress_handler(None, 0)


def storage_snapshot(store, hosts, window, as_of=None):
    as_of = as_of or datetime.now(timezone.utc)
    recent_window = (as_of - RECENT_DURATION, as_of)
    aggregates = aggregate_rows(store.db,
        "SELECT source_kind, COUNT(*) AS count, MAX(replace(ended_at, 'Z', '+00:00')) AS newest "
        "FROM metadata GROUP BY source_kind")
    recent_total = aggregate_rows(store.db,
        "SELECT COUNT(*) AS count FROM metadata WHERE source_kind='live' "
        "AND julianday(ended_at)>=julianday(?) AND julianday(ended_at)<julianday(?)",
        (recent_window[0].isoformat(), recent_window[1].isoformat()))[0]["count"]
    counts = {}
    newest = None
    for row in aggregates:
        kind = row["source_kind"]
        if not isinstance(kind, str) or not kind:
            raise ValueError("Storage source kind missing")
        counts[kind] = row["count"]
        if row["newest"] is not None:
            ended = utc(row["newest"])
            newest = max(newest, ended) if newest else ended

    def validated(bounds):
        if not hosts:
            return []
        placeholders = ",".join("?" for _ in hosts)
        # Broaden the index range to whole seconds, then apply exact UTC bounds.
        # This includes equivalent Z/+00:00 and zero-fraction representations.
        scan_start = bounds[0].replace(microsecond=0)
        scan_end = bounds[1].replace(microsecond=0) + timedelta(seconds=1)
        rows = bounded_rows(store.db,
            "SELECT m.evidence_id, m.exporter_id, m.source_kind, m.src_ip, m.ended_at, m.received_at, "
            "CASE WHEN length(CAST(m.record_json AS BLOB))<=? THEN m.record_json END AS record_json, "
            "s.session_key, s.generation FROM metadata m LEFT JOIN metadata_sessions s "
            "ON s.evidence_id=m.evidence_id "
            f"WHERE m.source_kind='live' AND m.src_ip IN ({placeholders}) "
            "AND m.ended_at>=? AND m.ended_at<? LIMIT ?",
            (MAX_RECORD_BYTES, *sorted(hosts), scan_start.isoformat(), scan_end.isoformat()))
        result = []
        for row in rows:
            ended = utc(row["ended_at"])
            if not bounds[0] <= ended < bounds[1]:
                continue
            if not isinstance(row["exporter_id"], str) or not row["exporter_id"].startswith("amx-assumed:"):
                raise ValueError("Unknown or non-AMX live provenance in storage snapshot")
            if row["record_json"] is None:
                raise ValueError("Missing or oversized storage record")
            raw = json.loads(row["record_json"], object_pairs_hook=unique_object)
            if not isinstance(raw, dict) or raw.get("simulated_enrichment") is not None:
                raise ValueError("Invalid or simulated enrichment in live storage snapshot")
            record = MetadataRecord.model_validate(raw)
            received = utc(row["received_at"])
            if record.src_ip != row["src_ip"] or record.ended_at != ended:
                raise ValueError("Storage record disagrees with indexed host or timestamp")
            result.append((row, record, received))
        return result

    recent_error = attempted_error = None
    try:
        recent = validated(recent_window)
    except Exception as exc:
        recent, recent_error = [], str(exc)
    try:
        attempted = validated(window)
    except Exception as exc:
        attempted, attempted_error = None, str(exc)
    recent_by_host = {host: 0 for host in sorted(hosts)}
    for row, _, _ in recent:
        recent_by_host[row["src_ip"]] += 1
    coverage = {}
    for field in ("ja3_hash", "ja3s_hash", "tls_version", "tcp_rtt", "timing"):
        present = 0
        for _, record, _ in recent:
            try:
                data = record.model_dump()
                if field in ("ja3_hash", "ja3s_hash"):
                    fingerprint(data, field)
                elif field == "tls_version":
                    version(data, field)
                elif field == "tcp_rtt":
                    if rtt_milliseconds(observed_text(data, field)) <= 0:
                        raise ValueError("Nonpositive RTT")
                else:
                    field_value("timing", {part: data.get(part) for part in
                                           ("interval_mean", "timing_std_dev", "interval_samples")})
                present += 1
            except ValueError:
                pass
        coverage[field] = {"status": "OBSERVED" if recent else "UNKNOWN",
                           "present": present if not recent_error else None,
                           "missing_or_invalid": len(recent) - present if not recent_error else None}
    return {"status": "OBSERVED", "total_count": sum(counts.values()), "counts_by_source": counts,
            "newest_ended_at": newest.isoformat() if newest else "UNKNOWN",
            "as_of": as_of.isoformat(), "recent_start": recent_window[0].isoformat(),
            "recent_end_exclusive": recent_window[1].isoformat(),
            "live_labelled_recent_fleet_count": recent_total,
            "fleet_count_basis": "ended_at UTC; SQLite julianday precision; label alone does not establish provenance",
            "recent_status": "UNKNOWN" if recent_error else "OBSERVED", "recent_reason": recent_error,
            "attempt_window_status": "UNKNOWN" if attempted_error else "OBSERVED",
            "attempt_window_reason": attempted_error,
            "attempt_window_count": len(attempted) if attempted is not None else None,
            "live_recent_count": len(recent) if not recent_error else None,
            "live_recent_by_host": recent_by_host if not recent_error else None,
            "field_coverage": coverage}, attempted


def spool_snapshot(path, recent, window):
    if not path:
        return {"status": "UNKNOWN", "reason": "Local spool snapshot not supplied"}
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_RECORD_BYTES)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        count = aggregate_rows(db, "SELECT COUNT(*) AS count FROM flow_records")[0]["count"]
        try:
            rows = bounded_rows(db,
                "SELECT r.session_key, s.generation, r.seen, "
                "CASE WHEN length(r.body)<=? THEN r.body END AS body "
                "FROM flow_records r INDEXED BY flow_records_seen "
                "LEFT JOIN flow_sessions s ON s.session_key=r.session_key "
                "WHERE r.seen>=? AND r.seen<? LIMIT ?",
                (MAX_RECORD_BYTES, window[0].timestamp(), window[1].timestamp()))
        except (sqlite3.Error, AnalysisLimitError) as exc:
            return {"status": "OBSERVED", "record_count": count,
                    "processor_delivery": {"status": "UNKNOWN", "reason": str(exc)}}
        stored = {}
        for row, record, received in recent:
            if record.record_id in stored:
                raise ValueError("Ambiguous stored record_id")
            stored[record.record_id] = (row, record, received)
        matches = []
        seen_digests = set()
        for row in rows:
            body, seen = row["body"], row["seen"]
            if not isinstance(body, bytes):
                raise ValueError("Missing or oversized raw spool bytes")
            if (isinstance(seen, bool) or not isinstance(seen, (float, int))
                    or not math.isfinite(seen) or seen <= 0):
                raise ValueError("Missing or invalid spool receipt timestamp")
            when = datetime.fromtimestamp(seen, timezone.utc)
            raw = json.loads(body, object_pairs_hook=unique_object)
            if not isinstance(raw, dict) or raw.get("simulated_enrichment") is not None:
                raise ValueError("Invalid or simulated enrichment in spool snapshot")
            key, generation = row["session_key"], row["generation"]
            if not isinstance(key, str) or not key or not isinstance(generation, str) or not generation:
                raise ValueError("Spool session identity missing")
            digest = hashlib.sha256(body).hexdigest()
            if digest in seen_digests:
                raise ValueError("Ambiguous duplicate raw spool record")
            seen_digests.add(digest)
            exporter = "amx-assumed:" + hashlib.sha256(
                json.dumps([key, generation], separators=(",", ":")).encode()).hexdigest()[:32]
            if digest in stored:
                stored_row, record, received = stored[digest]
                if (stored_row["session_key"] == key and stored_row["generation"] == generation
                        and stored_row["exporter_id"] == exporter
                        and window[0] <= when < window[1] and window[0] <= received < window[1]
                        and received >= when):
                    matches.append({"record_id": digest, "evidence_id": stored_row["evidence_id"],
                                    "spool_seen_at": when.isoformat(), "stored_received_at": received.isoformat()})
        return {"status": "OBSERVED", "record_count": count, "window_record_count": len(rows),
                "processor_delivery": {"status": "MATCHED" if matches else "UNKNOWN",
                                       "matches": matches}}
    finally:
        db.close()


def run(args):
    as_of = datetime.now(timezone.utc)
    window = (utc(args.start), utc(args.end))
    if window[0] >= window[1]:
        raise ValueError("Window must have positive duration")
    hosts = {str(ipaddress.ip_address(host)) for host in args.host}
    if len(hosts) != len(args.host):
        raise ValueError("Hosts must be unique")
    manifest_path = getattr(args, "manifest", None)
    manifest = load_snapshot(manifest_path) if manifest_path else {"attempts": [None] * 5}
    attempts = manifest.get("attempts") if isinstance(manifest, dict) else None
    if not isinstance(attempts, list) or len(attempts) != 5:
        raise ValueError("Manifest must contain exactly five attempts")
    report = {"status": "NOT EVALUATED", "attempt_denominator": 5, "as_of": as_of.isoformat(),
              "evidence_trust": "caller-supplied stage attestations require independent trust; not cryptographic proof",
              "limitations": ["AMX RTT units are assumed seconds; capture RTT is not compared to exporter RTT.",
                              "Five requests supply at most four inter-request intervals, not per-record timing.",
                              "SQLite read-only WAL access may require existing readable WAL/shared-memory files."],
              "attempts": [], "hosts": {}, "blockers": []}
    store = ReadOnlyStore(args.db)
    try:
        try:
            snapshot = load_snapshot(args.evidence_snapshot) if getattr(args, "evidence_snapshot", None) else {}
            if not isinstance(snapshot, dict):
                raise ValueError("Evidence snapshot must be an object")
        except Exception as exc:
            snapshot = {}
            report["blockers"].append(f"Service evidence snapshot unavailable: {exc}")
        report["service_attestations"] = service_attestations(snapshot, as_of)
        report["blockers"].append(
            "Service health and upstream extraction/export evidence are caller-attested, "
            "not independently verified; READY cannot be established"
        )
        for name, result in report["service_attestations"].items():
            if result["status"] != "ATTESTED HEALTHY":
                if result["status"] == "ATTESTED UNHEALTHY":
                    report["blockers"].append(f"{name}: service attested unhealthy")
                else:
                    report["blockers"].append(f"{name}: service status unknown")
        report["limitations"].extend([
            "Service and upstream stage status is owner-attested, not independently probed or authenticated.",
            "Spool matching proves matching snapshot content and timestamps, not service health or causality.",
            "Recent counts use the last 15 minutes as of the report clock; delivery uses the separate attempt window.",
            "Snapshots may not represent the current state; SQLite WAL files must be consistent and readable.",
            "Timing and RTT measurements are not necessarily equivalent across stages; unavailable mappings remain unknown.",
            "READY does not assert RTT or timing presence at stages where these measurements are unavailable.",
            "Storage index scans include boundary seconds before exact UTC filtering; an oversized scan fails closed.",
            "First disappearance is unknown without explicit reliable absence evidence across the preceding stages.",
        ])
        if window[0] < as_of - RECENT_DURATION or window[1] > as_of:
            report["blockers"].append("Attempt window is not wholly within the current 15-minute freshness window")
        try:
            report["storage"], recent = storage_snapshot(store, hosts, window, as_of)
            for name in ("recent", "attempt_window"):
                if report["storage"].get(name + "_status") == "UNKNOWN":
                    report["blockers"].append(
                        f"Storage {name} unavailable: {report['storage'][name + '_reason']}")
        except Exception as exc:
            report["storage"] = {"status": "UNKNOWN", "reason": str(exc)}
            recent = None
            report["blockers"].append(f"Storage snapshot unavailable: {exc}")
        try:
            report["spool"] = spool_snapshot(getattr(args, "spool_snapshot", None), recent or [], window)
            if recent is None and report["spool"]["status"] == "OBSERVED":
                report["spool"]["processor_delivery"]["reason"] = "Storage snapshot unavailable"
        except Exception as exc:
            report["spool"] = {"status": "UNKNOWN", "reason": str(exc)}
        report["spool"].setdefault("processor_delivery", {"status": "UNKNOWN"})
        if report["spool"].get("processor_delivery", {}).get("status") != "MATCHED":
            report["blockers"].append("Processor delivery not independently matched")
        scope = live_scope()
        candidates = {}
        for host in sorted(hosts):
            try:
                candidates[host] = store.raw_window(host, *window)
            except Exception as exc:
                report["blockers"].append(f"{host}: current read unavailable: {exc}")
                candidates[host] = []
        selected = {}
        seen_keys = set()
        for index, attempt in enumerate(attempts, 1):
            progress = {"checking": "attempt", "stages": {
                name: "NOT EVALUATED" for name in ("capture", "raw_amx", "storage", "ui")}}
            upstream = stage_attestations(attempt, window)
            coverage = field_coverage(attempt, window, candidates)
            for name, result in upstream.items():
                if result["status"] != "ATTESTED":
                    report["blockers"].append(f"Attempt {index}: {name} unverified")
            for field in ("ja3_hash", "ja3s_hash", "tls_version"):
                stages = coverage[field]["stages"]
                missing = [name for name, item in stages.items()
                           if item["status"] not in ("OBSERVED", "ATTESTED")]
                if missing:
                    report["blockers"].append(f"Attempt {index}: {field} unverified at {', '.join(missing)}")
                elif len({item["value"] for item in stages.values()}) != 1:
                    report["blockers"].append(f"Attempt {index}: {field} differs across field stages")
            try:
                if not isinstance(attempt, dict):
                    raise ValueError("Attempt must be an object")
                key = tuple_of(attempt)
                if key in seen_keys:
                    raise ValueError("Duplicate attempt tuple")
                seen_keys.add(key)
                flow, details = check_attempt(attempt, window, hosts, candidates, scope, progress)
                all_intervals = [interval(attempt), (flow.record.started_at, flow.record.ended_at)]
                for stage_name in ("capture", "raw_amx", "ami_extraction", "amx_export", "collector_mapping", "ui"):
                    all_intervals.append(interval(attempt[stage_name]))
                if max(start for start, _ in all_intervals) >= min(end for _, end in all_intervals):
                    raise ValueError("All stage intervals do not share an unambiguous overlap")
                selected[index] = flow
                report["attempts"].append({"attempt": index, "status": "ATTESTED",
                    "stages": progress["stages"], "upstream_attestations": upstream,
                    "field_coverage": coverage,
                    **details})
            except Exception as exc:
                report["attempts"].append({"attempt": index, "status": "NOT EVALUATED",
                    "first_unverified": progress["checking"], "reason": str(exc), "stages": progress["stages"],
                    "upstream_attestations": upstream, "field_coverage": coverage})
                report["blockers"].append(f"Attempt {index} ({progress['checking']}): {exc}")
        report["attested_attempts"] = len(selected)
        delivered = {match["evidence_id"] for match in report["spool"].get("processor_delivery", {}).get("matches", [])}
        for index, flow in selected.items():
            if flow.evidence_id not in delivered:
                report["blockers"].append(f"Attempt {index}: spool-to-storage delivery not matched")
        sessions = [(f.record.src_ip, f.amx_session_key, f.amx_generation) for f in selected.values()]
        if len(set(sessions)) != len(sessions):
            report["blockers"].append("Attempts map to the same AMX session; interval attribution is ambiguous")
        for host in sorted(hosts):
            try:
                current = [f for f in candidates[host] if f.record.eta_eligible]
                before = min([window[0], *(f.record.started_at for f in current)])
                analysis = analyze(store, host, "live", *window, current_flows=current, baseline_before=before)
                baseline = fetch_host_baseline(store, host, "live", before, bounded=True)
                timing = protocol_window_facts([
                    f for f in current if in_live_scope(f.record, scope)
                ])
                host_report = {"analysis_status": analysis.status, "limitations": analysis.limitations,
                               "short_baseline": baseline.model_dump(mode="json", exclude_none=True),
                               "selected_flows": []}
                for index, flow in selected.items():
                    if flow.record.src_ip != host:
                        continue
                    matches = [(session, fact) for session, fact in zip(analysis.evidence, analysis.combined_facts)
                               if session.amx_session_key == flow.amx_session_key
                               and session.amx_generation == flow.amx_generation]
                    if len(matches) != 1:
                        report["blockers"].append(f"Attempt {index}: no_evaluation_flow or ambiguous session")
                        continue
                    session, fact = matches[0]
                    item = {"attempt": index, "evidence_id": session.evidence_id,
                            "detection_status": fact["detection_status"],
                            "abstention_reasons": fact["abstention_reasons"],
                            "abstention_reason_codes": fact["abstention_reason_codes"],
                            "baseline": fact["behavioral_deviation_metrics"]}
                    timing_matches = [value for value in timing.values()
                                      if value["destination_ip"] == flow.record.dst_ip
                                      and value["destination_port"] == flow.record.dst_port
                                      and value["transport"] == "TCP" and value["encrypted"]]
                    item["connection_timing"] = timing_matches[0] if len(timing_matches) == 1 else None
                    if len(timing_matches) != 1 or timing_matches[0]["total_intervals"] < MIN_TIMING_SAMPLES:
                        report["blockers"].append(
                            f"Attempt {index}: fewer than {MIN_TIMING_SAMPLES} measured inter-burst intervals "
                            "or timing group unavailable/ambiguous")
                    host_report["selected_flows"].append(item)
                    if session.session_error or fact["detection_status"] != "EVALUATED":
                        report["blockers"].append(
                            f"Attempt {index}: detector status {fact['detection_status']}; "
                            f"session error={session.session_error}; reasons={fact['abstention_reason_codes']}")
                if not host_report["selected_flows"]:
                    report["blockers"].append(f"{host}: no_evaluation_flow")
                report["hosts"][host] = host_report
            except Exception as exc:
                report["hosts"][host] = {"analysis_status": "NOT EVALUATED", "reason": str(exc)}
                report["blockers"].append(f"{host}: detector unavailable: {exc}")
        if not report["blockers"] and len(selected) == 5:
            report["status"] = "READY"
        return report
    finally:
        store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", required=True, help="existing source SQLite database (read-only)")
    parser.add_argument("--host", action="append", required=True, help="source IP; repeat for each host")
    parser.add_argument("--start", required=True, help="inclusive UTC window start")
    parser.add_argument("--end", required=True, help="exclusive UTC window end")
    parser.add_argument("--manifest", help="caller-supplied JSON stage attestations; absent attempts remain unknown")
    parser.add_argument("--evidence-snapshot", help="local JSON owner-attested service observations")
    parser.add_argument("--spool-snapshot", help="existing local receiver spool SQLite snapshot (read-only)")
    args = parser.parse_args(argv)
    try:
        report = run(args)
    except Exception as exc:
        report = {"status": "NOT EVALUATED", "attempt_denominator": 5, "blockers": [str(exc)]}
    print(json.dumps(without_missing(report), indent=2, allow_nan=False))
    return 0 if report["status"] == "READY" else 1


if __name__ == "__main__":
    sys.exit(main())