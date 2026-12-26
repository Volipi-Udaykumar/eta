"""Create a clearly labeled mixed live/synthetic SQLite snapshot for demo inspection.

This separate schema is deliberately not an ETA Store and must not be used as live
evidence or automatically ingested for predictions. No traffic is generated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path
from urllib.parse import quote


def sanitize_record(value: object) -> object:
    """Remove structured enrichment without mutating observed, nonretired data.

    This is not anonymization: retained telemetry and free-form values may contain
    sensitive information. Mock identity containers retain only provenance markers.
    """
    if isinstance(value, list):
        return [sanitize_record(item) for item in value]
    if not isinstance(value, dict):
        return value

    result = {}
    for key, item in value.items():
        # Source JSON keys are strings; normalize common legacy spellings as well.
        normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
        parts = set(re.split(r"[^a-z0-9]+", normalized.lower()))
        name = normalized.lower()
        if name == "identity_context":
            if isinstance(item, dict):
                result[key] = sanitize_record(item)
        elif name in {"simulated_enrichment", "simulated_identity_context", "simulated_instance_context"}:
            if isinstance(item, dict):
                result[key] = {
                    marker: item[marker] for marker in ("provenance", "data_source", "is_simulated", "source_kind", "record_status")
                    if marker in item and isinstance(item[marker], (str, bool))
                }
        elif (parts & {"geo", "geoip", "geolocation", "country", "asn", "instance", "identity"}
              or name in {"src_ip_scope", "dst_ip_scope", "is_bogon_or_private"}):
            continue
        else:
            result[key] = sanitize_record(item)
    return result


def _present(value: object) -> bool:
    return value is not None and value != "" and value != [] and value != {}


def mix_record(record: dict, evidence_id: str) -> tuple[dict, dict]:
    """Add placeholders without replacing retained observations or exposing enrichment."""
    record = sanitize_record(record)
    mixed = dict(record)
    generated: dict[str, dict[str, str]] = {}

    def add(field: str, value: object, note: str) -> None:
        if not _present(record.get(field)):
            mixed[field] = value
            generated[field] = {
                "status": "synthetic", "source": "deterministic_demo_fixture", "note": note,
            }

    version = record.get("tls_version")
    version = version.strip().upper() if isinstance(version, str) else ""
    # JA3S, cipher, certificate, or a TLS/SSL version already implies observed
    # encryption in MetadataRecord. A port, protocol label, or JA3 alone does not.
    observed_tls = (
        version.startswith(("TLS", "SSL"))
        or any(_present(record.get(key)) for key in (
            "ja3s_hash", "cipher_suite", "tls_certificate_subject", "tls_certificate_issuer"
        ))
    )
    if observed_tls:
        for field in ("ja3_hash", "ja3s_hash"):
            add(field, hashlib.sha256(
                f"eta-mixed-demo:{evidence_id}:{field}".encode("utf-8")
            ).hexdigest()[:32], "Not an observed TLS fingerprint or derived from a handshake.")
        # A missing version cannot be inferred from a fingerprint or certificate.
        # Avoid choosing a cipher incompatible with an observed older TLS version.
        if version in {"TLS 1.3", "TLSV1.3", "TLS_1_3"}:
            add("cipher_suite", "TLS_AES_128_GCM_SHA256", "Example cipher; not observed.")
        add("tls_server_name", "synthetic-demo.invalid", "Example name; not observed.")
        if not _present(record.get("tls_certificate_subject")) and not _present(record.get("tls_certificate_issuer")):
            add("tls_certificate_subject", "CN=synthetic-demo.invalid", "Example certificate; not observed.")
            add("tls_certificate_issuer", "CN=synthetic-demo.invalid", "Example certificate; not observed.")

    protocol = str(record.get("protocol") or "").strip().upper()
    if protocol in {"6", "TCP", "TLS", "TLS 1.2", "TLS 1.3", "TLS_1_2", "TLS_1_3", "HTTPS"}:
        add("tcp_flags", "24", "Example TCP flags; not observed.")
        # Keep seconds and milliseconds consistent and never replace an observed half.
        if not _present(record.get("tcp_rtt")) and not _present(record.get("tcp_rtt_ms")):
            add("tcp_rtt", "0.012", "Example RTT seconds; not measured.")
            add("tcp_rtt_ms", 12.0, "Example RTT milliseconds; not measured.")

    timing_fields = ("timing_std_dev", "interval_mean", "interval_samples")
    if not any(_present(record.get(field)) for field in timing_fields) and not record.get("duration_unavailable"):
        try:
            start = datetime.fromisoformat(str(record["started_at"]).replace("Z", "+00:00"))
            end = datetime.fromisoformat(str(record["ended_at"]).replace("Z", "+00:00"))
            duration = (end - start).total_seconds()
        except (KeyError, TypeError, ValueError, OverflowError):
            duration = 0
        if duration >= 1:
            interval = min(60.0, duration / 3)
            add("interval_samples", 2, "Example timing; not measured. Too few intervals for beaconing.")
            add("interval_mean", interval, "Example timing; not measured.")
            add("timing_std_dev", interval / 10, "Example timing; not measured.")

    application = str(record.get("application") or "").strip().casefold()
    if application == "dns" or record.get("application_id") == "32":
        add("dns_query_name", "synthetic-demo.invalid", "Example DNS query; not observed.")
    if application == "http":
        add("http_host", "synthetic-demo.invalid", "Example HTTP host; not observed.")
        add("http_uri", "/synthetic-demo", "Example HTTP path; not observed.")
    return mixed, generated


def create_snapshot(source: Path, output: Path, limit: int) -> dict:
    if limit < 1:
        raise ValueError("limit must be positive")
    source = source.expanduser().resolve(strict=True)
    output = output.expanduser().absolute()
    if source == output.resolve():
        raise ValueError("output must be separate from the source database")
    # Exclusive creation protects existing databases, including symlink targets.
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    counts: Counter[str] = Counter()
    try:
        uri = "file:" + quote(str(source), safe="/") + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as src, \
            closing(sqlite3.connect(output)) as dst, dst:
            src.execute("PRAGMA query_only=ON")
            dst.executescript("""
                CREATE TABLE demo_snapshot_info (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE mixed_demo_records (
                    original_evidence_id TEXT PRIMARY KEY,
                    original_source_kind TEXT NOT NULL CHECK(original_source_kind='live'),
                    original_exporter_id TEXT NOT NULL,
                    original_ended_at TEXT NOT NULL,
                    record_status TEXT NOT NULL CHECK(record_status='mixed_demo_not_live_evidence'),
                    original_record_json TEXT NOT NULL,
                    mixed_record_json TEXT NOT NULL,
                    synthetic_fields_json TEXT NOT NULL
                );
            """)
            dst.executemany("INSERT INTO demo_snapshot_info VALUES (?, ?)", [
                ("purpose", "MIXED DEMO ONLY: synthetic fields are not observed and cannot establish incidents."),
                ("prediction_use", "inspection_only_not_connected_to_live_or_demo_prediction"),
                ("privacy_warning", "Not anonymized: retained source telemetry may contain sensitive data."),
                ("limit", str(limit)),
            ])
            rows = src.execute("""
                SELECT evidence_id, source_kind, exporter_id, ended_at, record_json
                FROM metadata WHERE source_kind='live'
                ORDER BY ended_at DESC, evidence_id DESC LIMIT ?
            """, (limit,))
            for evidence_id, kind, exporter, ended_at, raw in rows:
                original = json.loads(raw)
                if not isinstance(original, dict):
                    raise ValueError("source record JSON must be an object")
                original = sanitize_record(original)
                mixed, generated = mix_record(original, evidence_id)
                dst.execute("INSERT INTO mixed_demo_records VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                    evidence_id, kind, exporter, ended_at, "mixed_demo_not_live_evidence",
                    json.dumps(original, separators=(",", ":"), ensure_ascii=False, allow_nan=False),
                    json.dumps(mixed, separators=(",", ":"), ensure_ascii=False, allow_nan=False),
                    json.dumps(generated, separators=(",", ":"), ensure_ascii=False),
                ))
                counts["records"] += 1
                if generated:
                    counts["records_with_synthetic_fields"] += 1
                    counts.update(generated.keys())
            dst.executemany("INSERT INTO demo_snapshot_info VALUES (?, ?)", [
                ("records", str(counts["records"])),
                ("records_with_synthetic_fields", str(counts["records_with_synthetic_fields"])),
            ])
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return dict(counts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("data/eta.sqlite3"))
    parser.add_argument("--output", type=Path, required=True, help="New separate SQLite file; never overwritten")
    parser.add_argument("--limit", type=int, default=1000, help="Maximum number of most recent live rows")
    args = parser.parse_args()
    try:
        counts = create_snapshot(args.source, args.output, args.limit)
    except (OSError, sqlite3.Error, ValueError) as exc:
        parser.exit(1, f"Snapshot creation failed: {exc}\n")
    print(json.dumps({
        "output": str(args.output.resolve()),
        "warning": "MIXED DEMO ONLY; generated values are not observed or evidence of compromise",
        "counts": counts,
        "prediction_integration": "not connected",
    }, indent=2))


if __name__ == "__main__":
    main()