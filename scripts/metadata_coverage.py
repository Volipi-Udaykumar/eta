#!/usr/bin/env python3
"""Measure an AMX snapshot against a SQLite *backup*, without changing either.

Input snapshot format: {"now": epoch, "records": [[session_key, generation,
revision, seen, raw_json], ...], "stats": optional collector counters}.
Only sessions with an actual collector key and generation are counted. A field
is present for a session if at least one of its records contains it; zero is a
valid observed value. TLS is a metadata classification, not proof of a handshake.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amx_processor import normalize_record  # noqa: E402


FIELDS = {
    "ja3": ("ssl_fingerprint_ja3", "ja3_hash"),
    "ja3s": ("ssl_fingerprint_ja3s", "ja3s_hash"),
    "sni": ("ssl_server_name", "tls_server_name"),
    "tls_version": ("ssl_protocol_version", "tls_version"),
    "cipher": ("ssl_cipher_suite_id", "cipher_suite"),
    "dns_query": ("dns_query", "dns_query_name"),
    "dns_reply_code": ("dns_reply_code", "dns_reply_code"),
    "dns_ttl": ("dns_ttl", "dns_ttl"),
    "application": ("application", "application"),
    "src_port": ("src_port", "src_port"),
    "dst_port": ("dst_port", "dst_port"),
    "tx_bytes": ("src_bytes", "tx_bytes"),
    "rx_bytes": ("dst_bytes", "rx_bytes"),
    "rtt": ("tcp_rtt", "tcp_rtt"),
}
TLS_FIELDS = ("ja3", "ja3s", "sni", "tls_version", "cipher")
DNS_FIELDS = ("dns_query", "dns_reply_code", "dns_ttl")
ALL_FIELDS = ("application", "src_port", "dst_port", "tx_bytes", "rx_bytes", "duration", "rtt")


def present(value):
    return value is not None and value != "" and not isinstance(value, bool)


def duration_present(record, raw):
    if not raw:
        return (present(record.get("started_at")) and present(record.get("ended_at"))
                and not record.get("duration_unavailable", False))
    try:
        start = datetime.strptime(record["start_time"], "%Y:%m:%d %H:%M:%S.%f")
        end = datetime.strptime(record["end_time"], "%Y:%m:%d %H:%M:%S.%f")
        return end > start
    except (KeyError, TypeError, ValueError):
        return False


def field_presence(record, raw):
    found = {name: present(record.get(keys[0 if raw else 1])) for name, keys in FIELDS.items()}
    if raw:
        found["application"] = any(present(record.get(k)) for k in ("application", "app_name", "l7_proto", "app_id"))
        found["dst_port"] = found["dst_port"] or present(record.get("dest_port"))
    found["duration"] = duration_present(record, raw)
    return found


def classification(record, raw):
    app = next((str(record.get(k)).strip().casefold() for k in
                (("application", "app_name", "l7_proto", "app_id") if raw else ("application",))
                if present(record.get(k))), "")
    app_id = record.get("app_id" if raw else "application_id")
    dns = app == "dns" or str(app_id) == "32" or present(record.get("dns_query" if raw else "dns_query_name"))
    protocol = str(record.get("protocol") or "").upper().replace("_", " ")
    tls = (not dns and (any(field_presence(record, raw)[k] for k in TLS_FIELDS)
                        or protocol.startswith(("TLS", "SSL", "HTTPS"))
                        or app in {"https", "tls", "ssl", "ssl/tls"}))
    unknown = not app or app in {"classification-unknown", "unknown tcp", "unknown", "n/a"} or app.startswith("app_id:") or app.isdigit()
    return ("DNS" if dns else "TLS" if tls else "Other"), unknown


def summarize(sessions, raw):
    groups = defaultdict(list)
    missing_identity = 0
    for (key, generation), records in sessions.items():
        if not key or not generation:
            missing_identity += len(records)
            continue
        types = {classification(r, raw)[0] for r in records}
        kind = "DNS" if "DNS" in types else "TLS" if "TLS" in types else "Other"
        try:
            identity = json.loads(key)
            src, port = identity[2], identity[5]
        except (ValueError, TypeError, IndexError):
            src, port = "unavailable", "unavailable"
        size = "one-record" if len(records) == 1 else "multi-record"
        groups[(str(src), str(port), size)].append((kind, records))

    def report(items):
        counts = Counter()
        for kind, records in items:
            counts["sessions"] += 1
            counts[kind + "_sessions"] += 1
            counts["classification_unknown_sessions"] += any(classification(r, raw)[1] for r in records)
            states = [field_presence(r, raw) for r in records]
            for name in ALL_FIELDS:
                counts[name] += any(state[name] for state in states)
            for name in TLS_FIELDS if kind == "TLS" else DNS_FIELDS if kind == "DNS" else ():
                counts[name] += any(state[name] for state in states)
        def percent(fields, denominator):
            return {name: {"present": counts[name], "denominator": denominator,
                           "percent": round(100 * counts[name] / denominator, 2) if denominator else None}
                    for name in fields}
        return {"sessions": counts["sessions"], "tls_sessions": counts["TLS_sessions"],
                "dns_sessions": counts["DNS_sessions"], "other_sessions": counts["Other_sessions"],
                "classification_unknown_sessions": counts["classification_unknown_sessions"],
                "tls": percent(TLS_FIELDS, counts["TLS_sessions"]),
                "dns": percent(DNS_FIELDS, counts["DNS_sessions"]),
                "all": percent(ALL_FIELDS, counts["sessions"])}

    all_items = [item for items in groups.values() for item in items]
    return {"overall": report(all_items), "records_without_session_identity": missing_identity,
            "groups": [{"source_ip": src, "destination_port": port, "session_size": size, **report(items)}
                       for (src, port, size), items in sorted(groups.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", required=True, type=Path, help="saved raw collector snapshot JSON")
    parser.add_argument("--sqlite-backup", required=True, type=Path, help="SQLite backup, never the live database")
    args = parser.parse_args()
    snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
    uri = "file:" + quote(str(args.sqlite_backup.resolve()), safe="/") + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    raw_sessions, matched_raw, matched_sessions, database_sessions = (defaultdict(list) for _ in range(4))
    by_id = defaultdict(list)
    for row in connection.execute("SELECT m.record_json, s.session_key, s.generation FROM metadata m "
                                  "LEFT JOIN metadata_sessions s ON s.evidence_id=m.evidence_id "
                                  "WHERE m.source_kind='live'"):
        record = json.loads(row["record_json"])
        identity = (row["session_key"], row["generation"])
        if all(identity):
            database_sessions[identity].append(record)
            by_id[(record.get("record_id"), *identity)].append(record)
    latest_received = connection.execute(
        "SELECT MAX(received_at) FROM metadata WHERE source_kind='live'"
    ).fetchone()[0]
    snapshot_time = (datetime.fromtimestamp(snapshot["now"], timezone.utc).isoformat()
                     if isinstance(snapshot.get("now"), (int, float)) else None)
    snapshot_covered_by_backup = bool(
        snapshot_time and latest_received and datetime.fromisoformat(latest_received) >= datetime.fromisoformat(snapshot_time)
    )
    rejected = ineligible = matched = unmatched = 0
    unmatched_eligible = unmatched_ineligible = 0
    for key, generation, _revision, _seen, body in snapshot["records"]:
        raw = json.loads(body)
        raw_sessions[(key, generation)].append(raw)
        try:
            normalized = normalize_record(body.encode("utf-8"))
            ineligible += not normalized.storage_eligible
        except ValueError:
            normalized = None
            rejected += 1
        record_id = hashlib.sha256(body.encode("utf-8")).hexdigest()
        rows = by_id.get((record_id, key, generation), [])
        if rows:
            matched += 1
            matched_raw[(key, generation)].append(raw)
            matched_sessions[(key, generation)].append(rows[0])
        else:
            unmatched += 1
            if normalized is not None:
                if normalized.storage_eligible:
                    unmatched_eligible += 1
                else:
                    unmatched_ineligible += 1
    print(json.dumps({
        "measurement": "MEASURED", "snapshot_epoch": snapshot.get("now"),
        "snapshot_time_utc": snapshot_time, "backup_latest_received_at": latest_received,
        "backup_receipt_time_reaches_snapshot": snapshot_covered_by_backup,
        "definitions": {"session": "collector session_key plus generation; presence is any record in session",
                        "tls": "metadata TLS/SSL/HTTPS classification or TLS fields; not verified completed handshakes",
                        "dns": "DNS application/id or observed query; DNS takes precedence",
                        "unknown": "missing, unknown, classification-unknown, or numeric-only application",
                        "matched": "raw body SHA256 and identical session key/generation in backup",
                        "scope": "raw active-window snapshot and live rows in specified backup are different time populations"},
        "snapshot_records": len(snapshot["records"]), "snapshot_normalization_rejected_records": rejected,
        "snapshot_normalized_storage_ineligible_records": ineligible,
        "snapshot_matched_records": matched, "snapshot_unmatched_records": unmatched,
        "snapshot_unmatched_storage_eligible_records": unmatched_eligible,
        "snapshot_unmatched_storage_ineligible_records": unmatched_ineligible,
        "collector_cumulative_stats": snapshot.get("stats"),
        "raw_snapshot": summarize(raw_sessions, True),
        "matched_raw": summarize(matched_raw, True),
        "matched_sqlite": summarize(matched_sessions, False),
        "all_live_sqlite": summarize(database_sessions, False),
    }, indent=2, allow_nan=False))
    connection.close()


if __name__ == "__main__":
    main()