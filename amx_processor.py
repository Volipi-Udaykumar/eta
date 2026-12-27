"""Poll active AMX sessions with explicitly provisional lab counter assumptions."""

import argparse
import hashlib
import json
import logging
import math
import os
import re
import signal
import shlex
import sqlite3
import subprocess
import threading
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from langchain_core.exceptions import OutputParserException
from openai import OpenAIError
from pydantic import ValidationError

from amx_receiver import FlowSpooler, application_metadata
from eta_engine import (
    AMX_DETAIL_FIELDS, AnalysisLimitError, MetadataBatch, MetadataRecord, StoredFlow, analyze,
    in_live_scope, live_scope,
    rtt_milliseconds,
)
from eta_prediction import assess_window, save_assessment
from eta_service import get_service
from eta_processor_runtime import ProcessorAlreadyRunning, ProcessorLock, database_path
from eta_live_store import PureLiveStore
import eta_live_session


LOG = logging.getLogger("amx-processor")


class CollectorError(OSError):
    """A sanitized collector failure suitable for logging."""

    def __init__(self, message, code="POLL_FAILED"):
        super().__init__(message)
        self.code = code


def unsigned(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not str(value).isdigit():
        raise ValueError("expected an unsigned integer")
    return int(value)


def application_id(raw):
    value = raw.get("app_id")
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        LOG.warning("Ignoring invalid AMX application ID; original record retained in spool")
        return None
    value = str(value).strip()
    if not value.isascii() or not value.isdigit() or len(value) > 80:
        LOG.warning("Ignoring nonnumeric or invalid AMX application ID; original record retained in spool")
        return None
    return value


def tls_server_name(raw):
    value = raw.get("ssl_server_name")
    if value is None or value == "":
        return None
    if (not isinstance(value, str) or not value.strip() or len(value) > 253
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        LOG.warning("Ignoring invalid AMX TLS server name; original record retained in spool")
        return None
    return value


AMX_FIELDS = {
    "ja3_hash": ("ssl_fingerprint_ja3", 32),
    "ja3s_hash": ("ssl_fingerprint_ja3s", 32),
    "cipher_suite": ("ssl_cipher_suite_id", 1024),
    "cipher_suite_list": ("ssl_cipher_suite_list", 4096),
    "tls_version": ("ssl_protocol_version", 64),
    "tls_certificate_subject": ("ssl_certificate_dn_subject", 2048),
    "tls_certificate_issuer": ("ssl_certificate_dn_issuer", 2048),
    "tls_validity_not_before": ("ssl_validity_not_before", 128),
    "tls_validity_not_after": ("ssl_validity_not_after", 128),
    "dns_query_name": ("dns_query", 253),
    "dns_reply_code": ("dns_reply_code", 64),
    "dns_ttl": ("dns_ttl", 64),
    "tcp_flags": ("tcp_flags", 64),
    "tcp_rtt": ("tcp_rtt", 64),
    "http_uri": ("http_uri", 4096),
    "http_user_agent": ("http_user_agent", 1024),
    "http_response_code": ("http_response_code", 64),
    "http_host": ("http_host", 253),
}


def exported_details(raw):
    details = {}
    for target, (source, limit) in AMX_FIELDS.items():
        value = raw.get(source)
        if value is None or value == "":
            continue
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            value = str(value)
        if (not isinstance(value, str) or not value.strip() or len(value) > limit
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                or (target in {"ja3_hash", "ja3s_hash"} and not re.fullmatch(r"[a-fA-F0-9]{32}", value))):
            LOG.warning("Ignoring invalid AMX field %s; original record retained in spool", source)
            continue
        if target == "tcp_rtt":
            try:
                rtt_milliseconds(value)
            except ValueError:
                LOG.warning("Ignoring invalid AMX field %s; original record retained in spool", source)
                continue
        details[target] = value
    return details


def normalize_record(body):
    raw = json.loads(body)
    if not isinstance(raw, dict):
        raise ValueError("record is not an object")
    try:
        start = datetime.strptime(raw["start_time"], "%Y:%m:%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        end = datetime.strptime(raw["end_time"], "%Y:%m:%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        tx, rx = unsigned(raw["src_bytes"]), unsigned(raw["dst_bytes"])
        dst = raw.get("dst_ip") or raw.get("dest_ip") or raw.get("dst_ipv6") or raw.get("dest_ipv6")
        src = raw.get("src_ip") or raw.get("src_ipv6")
        if not isinstance(src, str) or not isinstance(dst, str):
            raise ValueError("missing IP address")
        port = raw.get("dst_port") if raw.get("dst_port") is not None else raw["dest_port"]
        application, protocol = application_metadata(raw)
        return MetadataRecord(
            record_id=hashlib.sha256(body).hexdigest(),
            src_ip=src, dst_ip=dst, dst_port=unsigned(port), protocol=protocol, application=application,
            src_port=unsigned(raw["src_port"]) if raw.get("src_port") is not None else None,
            application_id=application_id(raw),
            tls_server_name=tls_server_name(raw),
            **exported_details(raw),
            started_at=start, ended_at=end, tx_bytes=tx, rx_bytes=rx,
            duration_unavailable=start == end,
        )
    except (KeyError, TypeError, ValueError, ValidationError) as exc:
        raise ValueError("record cannot satisfy the engine contract") from exc


class RemoteSpool:
    def __init__(self, host, jump, key, known_hosts):
        if not re.fullmatch(r"[a-zA-Z0-9._@:-]+", host):
            raise ValueError("invalid SSH host")
        if jump is not None and not re.fullmatch(r"[a-zA-Z0-9._@:-]+", jump):
            raise ValueError("invalid SSH jump host")
        if host.rsplit("@", 1)[-1] == "10.0.1.175":
            raise ValueError("stale collector address 10.0.1.175; configure the current collector")
        self.command = [
            "ssh", "-i", key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + known_hosts,
        ]
        if jump is not None:
            proxy = "ssh -i {} -o BatchMode=yes -o StrictHostKeyChecking=yes -W %h:%p {}".format(
                shlex.quote(key), shlex.quote(jump))
            self.command.extend(["-o", "ProxyCommand=" + proxy])
        self.command.extend([
            host,
            "sudo -A -u eta-amx /usr/bin/python3 /opt/eta-amx/amx_spool_cli.py",
        ])

    def request(self, payload):
        try:
            result = subprocess.run(self.command, input=json.dumps(payload).encode("utf-8"),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=True)
        except subprocess.TimeoutExpired:
            raise CollectorError(
                "Collector SSH request timed out; check ETA_COLLECTOR_SSH_JUMP and "
                "ETA_COLLECTOR_SSH_HOST connectivity.", "CONNECTIVITY_FAILED"
            ) from None
        except subprocess.CalledProcessError as exc:
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr or ""
            if any(reason in stderr.lower() for reason in (
                    "connection timed out", "no route to host", "network is unreachable", "connection refused")):
                raise CollectorError(
                    "Collector SSH connection failed; lab VPN/routing/connectivity requires "
                    "network administrator remediation.", "CONNECTIVITY_FAILED"
                ) from None
            raise CollectorError(
                "Collector SSH request failed; check ETA_COLLECTOR_SSH_HOST, "
                "ETA_COLLECTOR_SSH_JUMP, ETA_COLLECTOR_SSH_KEY and "
                "ETA_COLLECTOR_SSH_KNOWN_HOSTS.", "SSH_FAILED"
            ) from None
        try:
            return json.loads(result.stdout)
        except (ValueError, UnicodeDecodeError):
            raise CollectorError("Collector returned invalid JSON.") from None

    def active_window(self, now=None):
        if now is not None:
            raise ValueError("remote snapshot uses the collector clock")
        data = self.request({"operation": "snapshot"})
        if not isinstance(data, dict) or not isinstance(data.get("records"), list):
            raise CollectorError("Collector returned an invalid snapshot.")
        try:
            return data["now"], [(key, generation, revision, seen, body.encode("utf-8"))
                                 for key, generation, revision, seen, body in data["records"]]
        except (KeyError, TypeError, ValueError, AttributeError):
            raise CollectorError("Collector returned an invalid snapshot.") from None

    def mark_llm_processed(self, sessions):
        data = self.request({"operation": "mark", "sessions": list(sessions)})
        if data != {"marked": True}:
            raise ValueError("collector returned an invalid acknowledgement")


def triage_host(spool, host, facts, sessions, assess, store, run_id, window_start, window_end):
    try:
        assessment = assess(facts)
        report = save_assessment(
            store, host, "live", window_start, window_end, assessment,
            run_id=run_id, origin="amx_processor",
        )
        LOG.warning("AMX behavioral triage run_id=%s report_id=%s window_start=%s window_end=%s host=%s",
                    run_id, report["id"], window_start.isoformat(), window_end.isoformat(),
                    host)
        spool.mark_llm_processed(sessions)
        return True
    except (ValueError, sqlite3.Error, OpenAIError, OutputParserException, OSError):
        LOG.exception("LLM triage failed run_id=%s window_start=%s window_end=%s host=%s; "
                      "raw records retained for retry", run_id, window_start, window_end, host)
        return False


def poll_window(spool, store, assess=assess_window, now=None, dispatch=None, run_id=None,
                pure_live_store: PureLiveStore | None = None):
    run_id = run_id or str(uuid4())
    configured_cutoff = os.environ.get("ETA_LIVE_AFTER_UTC", "").strip()
    cutoff = None
    if configured_cutoff:
        try:
            cutoff = datetime.fromisoformat(configured_cutoff.replace("Z", "+00:00"))
            if cutoff.utcoffset() is None:
                raise ValueError("cutoff has no timezone")
            cutoff = cutoff.astimezone(timezone.utc)
        except ValueError as exc:
            raise ValueError("ETA_LIVE_AFTER_UTC must be a timezone-aware ISO timestamp") from exc
    session_snapshot = None
    session_start = None
    if os.environ.get("ETA_LIVE_SESSION_DB", "").strip():
        try:
            session_snapshot = eta_live_session.active_session()
            if session_snapshot:
                session_start = datetime.fromisoformat(session_snapshot["started_at"])
                if session_start.utcoffset() is None:
                    raise ValueError("Invalid session timestamp")
        except (ValueError, sqlite3.Error, OSError):
            LOG.warning("Live-session coordination unavailable; no session records accepted")
            session_snapshot = None
    observed_at, rows = spool.active_window(now=now)
    end = datetime.fromtimestamp(observed_at, timezone.utc)
    start = end - timedelta(seconds=60)
    by_exporter = defaultdict(list)
    sessions = defaultdict(list)
    delayed_hosts = set()
    invalid = 0
    excluded = 0
    unencrypted = 0
    pure_live_records = []
    session_candidates = []
    fresh_amx_record_ids = set()
    scope = live_scope()
    for key, generation, revision, seen, body in rows:
        try:
            record = normalize_record(body)
        except ValueError:
            invalid += 1
            continue
        if session_snapshot and len(session_candidates) < eta_live_session.MAX_POLL_CANDIDATES:
            raw = json.loads(body)
            if ((raw.get("simulation") is None or raw.get("simulation") is False)
                    and (raw.get("is_simulated") is None or raw.get("is_simulated") is False)
                    and raw.get("simulated_enrichment") is None
                    and raw.get("source_kind") in (None, "live")
                    and raw.get("data_source") in (None, "live")
                    and record.src_ip == eta_live_session.SOURCE and record.dst_ip == eta_live_session.DESTINATION
                    and record.dst_port == eta_live_session.PORT and record.encrypted
                    and session_start is not None and record.started_at > session_start
                    and isinstance(seen, (int, float)) and not isinstance(seen, bool) and math.isfinite(seen)
                    and session_start.timestamp() < seen <= observed_at
                    and isinstance(key, str) and key and isinstance(generation, str) and generation):
                session_candidates.append((record, seen))
        if cutoff is not None and (record.started_at < cutoff or seen < cutoff.timestamp()):
            excluded += 1
            continue
        if not record.storage_eligible:
            unencrypted += 1
            continue
        if not in_live_scope(record, scope):
            excluded += 1
            continue
        if not isinstance(key, str) or not key or not isinstance(generation, str) or not generation:
            LOG.warning("Skipped spool record without a session key or generation")
            invalid += 1
            continue
        pure_live_records.append(record)
        if start.timestamp() <= record.ended_at.timestamp() <= observed_at + 300:
            fresh_amx_record_ids.add(record.record_id)
        legacy_exporter = "amx-assumed:" + hashlib.sha256(key.encode()).hexdigest()[:32]
        exporter = "amx-assumed:" + hashlib.sha256(
            json.dumps([key, generation], separators=(",", ":")).encode()
        ).hexdigest()[:32]
        by_exporter[(exporter, legacy_exporter, key, generation)].append(record)
        if record.eta_eligible and observed_at - 60 <= seen <= observed_at:
            sessions[(key, generation, revision, exporter, record.src_ip,
                      record.protocol, record.dst_port)].append(record)
            if record.ended_at < start:
                delayed_hosts.add(record.src_ip)
    if session_snapshot and session_candidates:
        try:
            accepted = eta_live_session.observe_unverified(
                session_candidates, main_path=store.path,
                projection_path=(pure_live_store.path if pure_live_store is not None
                                 else os.environ.get("ETA_PURE_LIVE_DB")), snapshot_at=observed_at,
                expected_session_id=session_snapshot["session_id"])
            if accepted:
                LOG.info("Stored %d best-effort session observations; collector provenance is unverified", accepted)
        except (ValueError, sqlite3.Error, OSError):
            LOG.warning("Live-session coordination unavailable; no session records accepted")
    if invalid:
        LOG.warning("Skipped %d records that cannot satisfy the engine contract; raw records retained", invalid)
    if unencrypted:
        LOG.info("Ignored: Unencrypted (%d records)", unencrypted)
    trusted_batches, other_batches = [], []
    for (exporter, legacy_exporter, key, generation), records in by_exporter.items():
        trusted_records = [record for record in records if record.record_id in fresh_amx_record_ids]
        other_records = [record for record in records if record.record_id not in fresh_amx_record_ids]
        for selected, trusted in ((trusted_records, True), (other_records, False)):
            for offset in range(0, len(selected), 1000):
                batch = MetadataBatch(
                    exporter_id=exporter, legacy_exporter_id=legacy_exporter, source_kind="live",
                    amx_session_key=key, amx_generation=generation,
                    counter_mode="delta", records=selected[offset:offset + 1000],
                )
                (trusted_batches if trusted else other_batches).append(batch)
    store.ingest_many(other_batches)
    store.ingest_many(trusted_batches, trusted_amx=True)
    if pure_live_store is not None:
        pure_live_records.sort(key=lambda record: (record.started_at, record.ended_at, record.record_id))
        pure_live_store.ingest(pure_live_records)
    hosts = defaultdict(list)
    session_keys = defaultdict(set)
    for (key, generation, revision, exporter, _src_ip, _protocol, _dst_port), records in sessions.items():
        records.sort(key=lambda item: (item.started_at, item.ended_at, item.record_id))
        if any(b.started_at < a.ended_at for a, b in zip(records, records[1:])):
            LOG.warning("Skipped session with overlapping AMX intervals; raw records retained")
            continue
        preferred = next((r for r in reversed(records) if not r.encrypted), records[-1])
        details = {}
        for field in (*AMX_DETAIL_FIELDS, "tls_server_name"):
            values = {getattr(record, field) for record in records if getattr(record, field) is not None}
            if len(values) > 1:
                LOG.warning("Conflicting AMX %s across session intervals; retaining only individual observations", field)
            details[field] = next(iter(values)) if len(values) == 1 else None
        record_id = hashlib.sha256(json.dumps([r.record_id for r in records]).encode()).hexdigest()
        try:
            aggregate = MetadataRecord.model_validate({
                **preferred.model_dump(), "record_id": record_id,
                **details,
                "started_at": min(r.started_at for r in records),
                "ended_at": max(r.ended_at for r in records),
                "tx_bytes": sum(r.tx_bytes for r in records),
                "rx_bytes": sum(r.rx_bytes for r in records),
                "duration_unavailable": any(r.duration_unavailable for r in records),
            })
        except ValidationError:
            LOG.warning("Skipped invalid AMX session aggregate; raw records retained")
            continue
        hosts[aggregate.src_ip].append(StoredFlow(
            evidence_id=record_id, exporter_id=exporter, source_kind="live",
            amx_session_key=key, amx_generation=generation,
            trusted_amx=all(record.record_id in fresh_amx_record_ids for record in records),
            record=aggregate, serialized_bytes=len(aggregate.model_dump_json().encode("utf-8")),
        ))
        session_keys[aggregate.src_ip].add((key, generation, revision))
    triggered = 0
    not_evaluated = 0
    for host, flows in hosts.items():
        before = min(start, min(flow.record.started_at for flow in flows))
        try:
            analysis = analyze(store, host, "live", start, end, current_flows=flows, baseline_before=before)
        except AnalysisLimitError as exc:
            not_evaluated += 1
            LOG.warning("Host %s NOT EVALUATED: %s No partial verdict or LLM assessment. "
                        "Collector records were retained.", host, exc)
            continue
        facts = analysis.combined_facts
        for fact in facts:
            fact["limitations"]["amx_receipt_time_window"] = True
            if host in delayed_hosts:
                fact["limitations"]["amx_export_delayed_over_60_seconds"] = True
        if analysis.status == "NOT_EVALUATED":
            not_evaluated += 1
            reason = analysis.baseline.reason_code or "baseline_not_evaluated"
            LOG.warning("Host %s NOT EVALUATED: %s. No partial verdict or LLM assessment. "
                        "Collector records were retained.", host, reason)
            continue
        if not any(fact["severity"] in {"MEDIUM", "HIGH"} for fact in facts):
            continue
        triggered += 1
        if dispatch is None:
            triage_host(spool, host, facts, session_keys[host], assess, store, run_id, start, end)
        else:
            dispatch(host, facts, session_keys[host], start, end)
    return {"records": sum(map(len, by_exporter.values())), "invalid": invalid, "excluded": excluded,
            "unencrypted": unencrypted, "hosts": len(hosts), "triggered": triggered,
            "not_evaluated_hosts": not_evaluated}


def make_dispatch(executor, spool, store, run_id, pending_limit=100):
    pending = set()
    completed = {}
    expiry = deque()
    lock = threading.Lock()

    def dispatch(host, facts, sessions, window_start, window_end):
        sessions = tuple(sessions)
        with lock:
            now = time.monotonic()
            while expiry and expiry[0][0] <= now - 120:
                timestamp, key = expiry.popleft()
                if completed.get(key) == timestamp:
                    del completed[key]
            if host in pending:
                LOG.info("LLM triage already pending for %s", host)
                return
            if sessions and all(key in completed for key in sessions):
                LOG.info("No new session revisions for %s", host)
                return
            if len(pending) >= pending_limit:
                LOG.error("LLM triage backlog full; could not schedule %s", host)
                return
            pending.add(host)

        def finished(future):
            with lock:
                pending.discard(host)
                if future.exception() is None and future.result() is True:
                    timestamp = time.monotonic()
                    for key in sessions:
                        completed[key] = timestamp
                        expiry.append((timestamp, key))
            if future.exception() is not None:
                LOG.error("Unexpected LLM triage failure for %s: %s", host, future.exception())

        try:
            future = executor.submit(triage_host, spool, host, facts, sessions, assess_window,
                                     store, run_id, window_start, window_end)
        except RuntimeError:
            with lock:
                pending.discard(host)
            LOG.exception("Could not schedule LLM triage for %s; raw records retained", host)
            raise
        future.add_done_callback(finished)

    return dispatch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spool", help="Local receiver SQLite spool")
    parser.add_argument("--pure-live-db", default=os.environ.get("ETA_PURE_LIVE_DB"),
                        help="Optional separate allowlisted encrypted-live SQLite projection "
                             "(default: ETA_PURE_LIVE_DB)")
    parser.add_argument("--ssh-host", help="Collector SSH login")
    parser.add_argument("--ssh-jump", help="SSH jump login")
    parser.add_argument("--ssh-key", help="SSH identity file")
    parser.add_argument("--ssh-known-hosts", help="Verified collector known-hosts file")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=30)
    parser.add_argument("--workers", type=int, default=2, choices=range(1, 9),
                        help="Maximum concurrent model assessments (1-8; default: 2)")
    parser.add_argument("--no-triage", action="store_true",
                        help="Analyze and store records without model calls or spool marking")
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be positive")
    ssh_values = (args.ssh_host, args.ssh_key, args.ssh_known_hosts)
    remote = (args.ssh_host, args.ssh_jump, args.ssh_key, args.ssh_known_hosts)
    if bool(args.spool) and any(remote):
        parser.error("Provide --spool or the SSH collector options")
    if any(ssh_values) and not all(ssh_values):
        parser.error("Provide --ssh-host, --ssh-key, and --ssh-known-hosts together")
    if not args.spool and not all(ssh_values):
        parser.error("Provide --spool or --ssh-host/--ssh-key/--ssh-known-hosts")
    logging.basicConfig(level=logging.INFO, format="%(asctime)sZ %(levelname)s:%(name)s:%(message)s")
    logging.Formatter.converter = time.gmtime
    if os.environ.get("ETA_REMOTE_SYNC_MODE", "0") == "1":
        LOG.error("Remote sync mode forbids a laptop processor")
        return 1
    try:
        with ProcessorLock(database_path()) as owner:
            previous_database = os.environ.get("ETA_DB_PATH")
            os.environ["ETA_DB_PATH"] = str(owner.database)
            try:
                return run_processor(args, remote, owner)
            finally:
                if previous_database is None:
                    os.environ.pop("ETA_DB_PATH", None)
                else:
                    os.environ["ETA_DB_PATH"] = previous_database
    except ProcessorAlreadyRunning:
        LOG.error("Processor already running or ownership lost for this database; "
                  "no further polling or health updates.")
        return 1


def run_processor(args, remote, owner):
    scope = live_scope()
    run_id = str(uuid4())
    LOG.info("Processor started run_id=%s interval=%ss workers=%s", run_id, args.interval, args.workers)
    if scope:
        LOG.info("Live analysis routes: %s; DNS resolvers: %s",
                 ", ".join(f"{network}->{target}" for network, target in scope[0].items()),
                 ", ".join(sorted(str(ip) for ip in scope[1])))
        LOG.info("Valid JA3 and DNS classifications bypass live route restrictions")
    LOG.warning("AMX byte counters are assumed to be deltas and offset-free timestamps UTC; "
                "these lab assumptions remain unverified")
    LOG.warning("AMX freshness and replay-resistant provenance are unverified; legacy trusted "
                "and pure-live labels do not establish either property")
    ssh_values = (args.ssh_host, args.ssh_key, args.ssh_known_hosts)
    spool = RemoteSpool(*remote) if all(ssh_values) else FlowSpooler(args.spool)
    store = get_service().store
    pure_live_store = None
    if args.pure_live_db:
        pure_live_path = os.path.realpath(os.path.expanduser(args.pure_live_db))
        if pure_live_path == os.path.realpath(store.path):
            raise ValueError("Pure-live database must be separate from ETA-Hunter storage")
        pure_live_store = PureLiveStore(pure_live_path)
    stop = threading.Event()
    previous = {}
    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous[signum] = signal.signal(signum, lambda *_: stop.set())
    try:
        return poll_loop(args, remote, owner, spool, store, run_id, stop, pure_live_store)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def poll_loop(args, remote, owner, spool, store, run_id, stop, pure_live_store=None):
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        if getattr(args, "no_triage", False):
            LOG.info("Model triage and collector spool marking disabled")
            dispatch = lambda *args: None
        else:
            dispatch = make_dispatch(executor, spool, store, run_id)
        next_poll = time.monotonic()
        while not stop.is_set():
            failed = False
            try:
                result = poll_window(spool, store, dispatch=dispatch, run_id=run_id,
                                     pure_live_store=pure_live_store)
                store.record_processor_health(True, args.interval, "ssh" if all(remote) else "local",
                                              owner=owner)
                LOG.info("Active-window poll run_id=%s: %s", run_id, result)
            except (ValueError, sqlite3.Error, OSError) as exc:
                if isinstance(exc, CollectorError):
                    LOG.error("Active-window poll failed: %s", exc)
                else:
                    LOG.error("Active-window poll failed; check collector data and local database.")
                store.record_processor_health(False, args.interval, "ssh" if all(remote) else "local",
                                              owner=owner, failure_code=(
                                                  exc.code if isinstance(exc, CollectorError) else "POLL_FAILED"))
                failed = True
                if args.once:
                    return 1
            if args.once:
                break
            next_poll += args.interval
            delay = next_poll - time.monotonic()
            if delay < 0:
                LOG.warning("Active-window polling exceeded its interval")
                next_poll = time.monotonic()
                delay = 0
            if failed:
                delay = max(delay, args.interval)
                next_poll = time.monotonic() + delay
            stop.wait(delay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
