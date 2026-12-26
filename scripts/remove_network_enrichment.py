#!/usr/bin/env python3
"""Inspect or remove named network enrichment from selected SQLite JSON columns.

Usage: python scripts/remove_network_enrichment.py /path/to/existing.sqlite [--apply]

This is a logical, key-based migration, not secure erasure or anonymization. It
does not sanitize other tables, files, free text, backups, SQLite WAL or free pages.
Only run it on a local database after reviewing the inspection counts. SQLite
locking prevents concurrent writers during apply, but producers can re-add data
afterwards. No backup is created. See the CLI help for the matching rules.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote


# Identifiers are constants, never interpolated from the command line.
TABLES = {
    "metadata": ("evidence_id", ("record_json",)),
    "investigations": ("id", ("report_json",)),
    "mixed_demo_records": (
        "original_evidence_id",
        ("original_record_json", "mixed_record_json", "synthetic_fields_json"),
    ),
}
GEO_PREFIX = re.compile(
    r"^(?:(?:src|dst|source|destination|src_ip|dst_ip|source_ip|destination_ip|new)_)*"
    r"(?:country|asn|asns)(?:_|$)"
)
IDENTITY_FIELDS = {
    "id", "name", "instance", "instance_id", "instance_name", "container_id",
    "container_name", "hostname", "host_hostname", "mapping_id", "status",
    "observed_at", "observed_at_precision", "valid_from", "valid_to",
    "validity_precision", "container_started_at", "source", "mapping", "value",
}
GEO_FIELDS = {
    "scope", "provider", "lookup_at", "database_build_date", "database_freshness",
    "is_bogon_or_private", "city", "region", "latitude", "longitude", "postal_code",
}


def normalized(key: str) -> str:
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_")


def clean(value: object, context: str = "") -> tuple[object, int]:
    """Return a cleaned copy and the number of removed keys, not nested values.

    Identity/geo containers are retained where possible to preserve tuple and
    provenance fields; generic names and IDs are only removed inside an endpoint
    identity container (or endpoint inside identity_context).
    """
    if isinstance(value, list):
        items = [clean(item, context) for item in value]
        return [item for item, _ in items], sum(count for _, count in items)
    if not isinstance(value, dict):
        return value, 0
    result = {}
    removed = 0
    for key, item in value.items():
        name = normalized(key)
        parts = name.split("_")
        endpoint_identity = context == "endpoint_identity"
        endpoint_geo = context == "endpoint_geo"
        drop = (
            bool(GEO_PREFIX.match(name))
            or bool(set(parts) & {"geo", "geoip", "geolocation"})
            or name in {"src_ip_scope", "dst_ip_scope", "is_bogon_or_private", "identity_mapping"}
            or name in {"instance", "src_instance", "dst_instance", "source_instance", "destination_instance"}
            or name.startswith(("src_instance_", "dst_instance_", "source_instance_", "destination_instance_", "instance_",
                                "source_identity_", "destination_identity_", "src_identity_", "dst_identity_",
                                "identity_id", "identity_name", "identity_status"))
            or (endpoint_identity and name in IDENTITY_FIELDS)
            or (endpoint_geo and name in GEO_FIELDS)
        )
        # These named containers can include provenance and tuple values.
        if name in {"source_geo", "destination_geo", "src_geo", "dst_geo"}:
            drop = not isinstance(item, dict)
            child_context = "endpoint_geo"
        elif name in {"source_identity", "destination_identity", "src_identity", "dst_identity"}:
            drop = not isinstance(item, dict)
            child_context = "endpoint_identity"
        elif name == "identity_context":
            drop = not isinstance(item, dict)
            child_context = "identity_context"
        elif context == "identity_context" and name in {"source", "destination", "src", "dst"}:
            child_context = "endpoint_identity"
        elif endpoint_identity and name == "identity":
            drop = not isinstance(item, dict)
            child_context = "endpoint_identity"
        else:
            child_context = ""
        if drop:
            removed += 1
        else:
            result[key], count = clean(item, child_context)
            removed += count
    return result, removed


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise ValueError("non-standard JSON number")


def parse(raw: object) -> object:
    if not isinstance(raw, str):
        raise ValueError("JSON column is not text")
    return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=Decimal)


def encode(value: object) -> str:
    """Encode parsed JSON without rounding its decimal numbers."""
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(key) + ":" + encode(item) for key, item in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(encode(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def _tables(db: sqlite3.Connection, apply: bool) -> dict:
    available = {row[0]: row[1] for row in db.execute(
        "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view')"
    )}
    selected = {}
    for table, (key, columns) in TABLES.items():
        if table not in available:
            continue
        if available[table] != "table":
            raise ValueError(f"{table} is not a table")
        required = {key, *columns}
        if table == "metadata":
            required.add("serialized_bytes")
        present = {row[1] for row in db.execute(f'PRAGMA table_info("{table}")')}
        if not required <= present:
            raise ValueError(f"{table} missing required columns: {', '.join(sorted(required - present))}")
        if apply and db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name=? LIMIT 1", (table,)
        ).fetchone():
            raise ValueError(f"{table} has triggers; refusing to apply")
        selected[table] = (key, columns)
    if not selected:
        raise ValueError("no supported tables found")
    return selected


def migrate(path: Path, *, apply: bool = False) -> dict:
    """Inspect or atomically clean an existing database; raise on any failure."""
    path = path.expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError("database must be an existing regular file")
    uri = "file:" + quote(str(path), safe="/") + ("?mode=rw" if apply else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10)) as db:
        if not apply:
            db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
        try:
            tables = _tables(db, apply)
            counts = {table: {column: {"scanned": 0, "changed": 0, "removed_keys": 0}
                              for column in columns}
                      for table, (_, columns) in tables.items()}
            for table, (key, columns) in tables.items():
                names = ", ".join(f'"{column}"' for column in columns)
                rows = db.execute(f'SELECT "{key}", {names} FROM "{table}"')
                for row in rows:
                    identifier = row[0]
                    if identifier is None:
                        raise ValueError(f"{table}: null row identifier")
                    updates = {}
                    for column, raw in zip(columns, row[1:]):
                        try:
                            cleaned, removed = clean(parse(raw))
                        except (ValueError, TypeError, RecursionError) as exc:
                            raise ValueError(f"{table}.{column}: invalid or unsupported JSON: {exc}") from exc
                        stats = counts[table][column]
                        stats["scanned"] += 1
                        if removed:
                            stats["changed"] += 1
                            stats["removed_keys"] += removed
                            updates[column] = encode(cleaned)
                    if apply and updates:
                        if table == "metadata":
                            updates["serialized_bytes"] = len(updates["record_json"].encode("utf-8"))
                        assignments = ", ".join(f'"{column}"=?' for column in updates)
                        cursor = db.execute(f'UPDATE "{table}" SET {assignments} WHERE "{key}"=?',
                                            (*updates.values(), identifier))
                        if cursor.rowcount != 1:
                            raise ValueError(f"{table}: row identifier is not unique")
                        if table == "metadata":
                            size = db.execute('SELECT serialized_bytes FROM metadata WHERE evidence_id=?',
                                              (identifier,)).fetchone()[0]
                            if size != updates["serialized_bytes"]:
                                raise ValueError("metadata: serialized_bytes validation failed")
            if apply:
                # Re-read all target cells inside the same write transaction before commit.
                for table, (_, columns) in tables.items():
                    names = ", ".join(f'"{column}"' for column in columns)
                    for row in db.execute(f'SELECT {names} FROM "{table}"'):
                        for column, raw in zip(columns, row):
                            if clean(parse(raw))[1]:
                                raise ValueError(f"{table}.{column}: post-update validation failed")
            db.execute("COMMIT")
            return {"mode": "apply" if apply else "inspect", "validated": apply, "tables": counts}
        except BaseException:
            db.execute("ROLLBACK")
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("Matches structured country/ASN/GeoIP and endpoint instance keys recursively, including "
                "endpoint identity and geo containers. Counts are cells scanned/changed and removed keys "
                "(a removed subtree counts as one key). Unknown keys, free text, other tables and files "
                "are not sanitized; no physical secure erase is performed."))
    parser.add_argument("database", type=Path, help="existing local SQLite database")
    parser.add_argument("--apply", action="store_true", help="commit the migration (default: inspect read-only)")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(migrate(args.database, apply=args.apply), indent=2))
    except (OSError, sqlite3.Error, ValueError, RecursionError) as exc:
        print(f"Migration failed; no changes committed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())