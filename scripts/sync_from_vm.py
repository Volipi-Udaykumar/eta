#!/usr/bin/env python3
"""Synchronize verified VM processor snapshots into local SQLite stores."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from contextlib import closing, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eta_processor_runtime import ProcessorLock  # noqa: E402


TABLE_COLUMNS = {
    "metadata": ("evidence_id", "exporter_id", "source_kind", "src_ip", "ended_at",
                 "received_at", "record_json", "serialized_bytes"),
    "metadata_sessions": ("evidence_id", "session_key", "generation"),
    "trusted_amx_records": ("evidence_id",),
    "processor_health": ("id", "checked_at", "last_success_at", "successful", "interval_seconds", "source"),
    "processor_owner_health": ("id", "instance_id", "pid", "checked_at", "failure_code"),
}


def open_existing(path: str | Path, *, readonly: bool) -> sqlite3.Connection:
    resolved = Path(path).expanduser().resolve(strict=True)
    mode = "ro" if readonly else "rw"
    connection = sqlite3.connect(resolved.as_uri() + "?mode=" + mode, uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def _columns(connection: sqlite3.Connection, table: str) -> tuple[str, ...]:
    return tuple(row["name"] for row in connection.execute("PRAGMA table_info(" + table + ")"))


def _entity_rows(connection: sqlite3.Connection):
    metadata_names = ",".join("m." + column for column in TABLE_COLUMNS["metadata"])
    query = ("SELECT " + metadata_names + ",s.session_key,s.generation,"
             "CASE WHEN t.evidence_id IS NULL THEN 0 ELSE 1 END AS trusted "
             "FROM metadata m LEFT JOIN metadata_sessions s ON s.evidence_id=m.evidence_id "
             "LEFT JOIN trusted_amx_records t ON t.evidence_id=m.evidence_id ORDER BY m.evidence_id")
    for row in connection.execute(query):
        metadata = {name: row[name] for name in TABLE_COLUMNS["metadata"]}
        session = None if row["session_key"] is None else {
            "evidence_id": row["evidence_id"], "session_key": row["session_key"], "generation": row["generation"]}
        yield {"metadata": metadata, "session": session, "trusted": bool(row["trusted"])}


def entity_digest(entity: dict) -> str:
    serialized = json.dumps(entity, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def build_manifest(database: str | Path) -> dict[str, str]:
    with closing(open_existing(database, readonly=True)) as connection:
        return {entity["metadata"]["evidence_id"]: entity_digest(entity) for entity in _entity_rows(connection)}


def plan_delta(snapshot: str | Path, manifest: dict[str, str], *, since: datetime | None = None) -> dict:
    """Select changed rows and the one-hour overlap from a consistent VM backup."""
    if since is not None and (since.tzinfo is None or since.utcoffset() is None):
        raise ValueError("The sync watermark must be timezone-aware")
    cutoff = since.astimezone(timezone.utc) - timedelta(hours=1) if since else None
    entities = []
    vm_manifest = {}
    remote_count = missing = different = 0
    newest = newest_ended = None
    with closing(open_existing(snapshot, readonly=True)) as source:
        for table, columns in TABLE_COLUMNS.items():
            actual_columns = _columns(source, table)
            if table == "processor_owner_health" and not actual_columns:
                continue
            if actual_columns != columns:
                raise ValueError("Incompatible VM schema for " + table)
        for entity in _entity_rows(source):
            remote_count += 1
            row = entity["metadata"]
            received = datetime.fromisoformat(row["received_at"].replace("Z", "+00:00"))
            if received.tzinfo is None or received.utcoffset() is None:
                raise ValueError("VM receipt timestamps must be timezone-aware")
            ended = datetime.fromisoformat(row["ended_at"].replace("Z", "+00:00"))
            if ended.tzinfo is None or ended.utcoffset() is None:
                raise ValueError("VM end timestamps must be timezone-aware")
            newest = max(newest, received) if newest else received
            newest_ended = max(newest_ended, ended) if newest_ended else ended
            prior = manifest.get(row["evidence_id"])
            digest = entity_digest(entity)
            vm_manifest[row["evidence_id"]] = digest
            if prior is None:
                missing += 1
            elif prior != digest:
                different += 1
            if prior != digest or cutoff is None or received >= cutoff:
                entities.append(entity)
        health = {}
        for table in ("processor_health", "processor_owner_health"):
            columns = _columns(source, table)
            if columns and columns != TABLE_COLUMNS[table]:
                raise ValueError("Incompatible schema for " + table)
            health[table] = ([dict(row) for row in source.execute("SELECT * FROM " + table)] if columns else [])
    return {"entities": entities, "health": health, "vm_rows": remote_count,
            "missing_before": missing, "different_before": different,
            "newest_received_at": newest.isoformat() if newest else None,
            "newest_ended_at": newest_ended.isoformat() if newest_ended else None, "vm_manifest": vm_manifest}


def backup_snapshot(source: str | Path, destination: str | Path) -> None:
    """Create a consistent SQLite copy without reading the live file directly."""
    source_path = Path(source).expanduser().resolve(strict=True)
    destination_path = Path(destination).expanduser().resolve()
    descriptor = os.open(destination_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    with closing(open_existing(source_path, readonly=True)) as origin, closing(sqlite3.connect(destination_path)) as target:
        origin.backup(target)
        if target.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("SQLite backup failed integrity check")


def update_pure_live(snapshot: str | Path, destination: str | Path) -> None:
    """Copy a validated projection snapshot into the existing destination file."""
    source_path = Path(snapshot).expanduser().resolve(strict=True)
    target_path = Path(destination).expanduser().resolve(strict=True)
    if source_path.samefile(target_path):
        raise ValueError("Projection snapshot and destination must be separate")
    with closing(open_existing(source_path, readonly=True)) as source:
        tables = {row[0] for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables != {"live_flows", "live_baselines", "projection_health"}:
            raise ValueError("Unexpected projection snapshot schema")
        if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Projection snapshot failed integrity check")
        with closing(open_existing(target_path, readonly=False)) as target:
            existing = {row[0] for row in target.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            if existing != tables:
                raise ValueError("Unexpected destination projection schema")
            for table in sorted(tables):
                source_schema = [tuple(row)[1:] for row in source.execute("PRAGMA table_info(" + table + ")")]
                target_schema = [tuple(row)[1:] for row in target.execute("PRAGMA table_info(" + table + ")")]
                if source_schema != target_schema:
                    raise ValueError("Incompatible projection schema for " + table)
            source.backup(target)


def compare_manifest(expected: dict[str, str], actual: dict[str, str]) -> tuple[int, int]:
    missing = sum(key not in actual for key in expected)
    different = sum(key in actual and actual[key] != value for key, value in expected.items())
    return missing, different


def build_bundle(main_db: str | Path, pure_db: str | Path, manifest: dict[str, str],
                 output: str | Path, *, since: datetime | None = None) -> dict:
    """Build a private transfer bundle from separate consistent VM backups."""
    output_path = Path(output).expanduser().resolve()
    if output_path.exists():
        raise FileExistsError("Transfer bundle destination already exists")
    if Path(main_db).resolve(strict=True).samefile(Path(pure_db).resolve(strict=True)):
        raise ValueError("Main and projection databases must be separate")
    with tempfile.TemporaryDirectory(prefix="eta-sync-export-") as temporary:
        directory = Path(temporary)
        main_snapshot = directory / "main.sqlite3"
        pure_snapshot = directory / "pure.sqlite3"
        backup_snapshot(main_db, main_snapshot)
        backup_snapshot(pure_db, pure_snapshot)
        delta = plan_delta(main_snapshot, manifest, since=since)
        delta_file = directory / "delta.json"
        delta_file.write_text(json.dumps(delta, separators=(",", ":"), ensure_ascii=False, allow_nan=False),
                              encoding="utf-8")
        descriptor = os.open(output_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as stream, tarfile.open(fileobj=stream, mode="w:gz") as archive:
            archive.add(delta_file, arcname="delta.json", recursive=False)
            archive.add(pure_snapshot, arcname="pure.sqlite3", recursive=False)
    return {"vm_rows": delta["vm_rows"], "transferred_rows": len(delta["entities"]),
            "missing_before": delta["missing_before"], "different_before": delta["different_before"]}


def read_bundle(bundle: str | Path, directory: str | Path) -> tuple[dict, Path]:
    """Read only the two expected regular files without archive path extraction."""
    destination = Path(directory).resolve(strict=True)
    expected = {"delta.json", "pure.sqlite3"}
    with tarfile.open(Path(bundle).resolve(strict=True), "r:gz") as archive:
        members = archive.getmembers()
        if len(members) != 2 or {member.name for member in members} != expected:
            raise ValueError("Unexpected transfer bundle members")
        for member in members:
            if not member.isfile():
                raise ValueError("Transfer bundle contains a non-file member")
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("Transfer bundle member is unavailable")
            descriptor = os.open(destination / member.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with closing(source), os.fdopen(descriptor, "wb") as target:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    target.write(chunk)
    delta = json.loads((destination / "delta.json").read_text(encoding="utf-8"))
    if not isinstance(delta, dict):
        raise ValueError("Invalid transfer delta")
    return delta, destination / "pure.sqlite3"


def _last_sync(database: str | Path) -> datetime | None:
    with closing(open_existing(database, readonly=True)) as connection:
        exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vm_sync_state'").fetchone()
        row = connection.execute("SELECT last_success_at FROM vm_sync_state WHERE id=1").fetchone() if exists else None
    if row is None:
        return None
    value = datetime.fromisoformat(row[0].replace("Z", "+00:00"))
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Invalid laptop sync timestamp")
    return value


def validate_delta(delta: dict, manifest: dict[str, str]) -> None:
    expected = delta["vm_manifest"]
    if not isinstance(expected, dict) or type(delta["vm_rows"]) is not int or len(expected) != delta["vm_rows"]:
        raise ValueError("Incomplete VM comparison manifest")
    prospective = dict(manifest)
    seen = set()
    for entity in delta["entities"]:
        if set(entity) != {"metadata", "session", "trusted"} or type(entity["trusted"]) is not bool:
            raise ValueError("Invalid VM evidence")
        metadata = entity["metadata"]
        if set(metadata) != set(TABLE_COLUMNS["metadata"]):
            raise ValueError("Invalid VM metadata row")
        evidence_id = metadata["evidence_id"]
        if not isinstance(evidence_id, str) or not evidence_id or evidence_id in seen:
            raise ValueError("Invalid or duplicated VM evidence")
        session = entity["session"]
        if session is not None and (set(session) != set(TABLE_COLUMNS["metadata_sessions"])
                                    or session["evidence_id"] != evidence_id):
            raise ValueError("VM session identity does not match its parent")
        digest = entity_digest(entity)
        if expected.get(evidence_id) != digest:
            raise ValueError("VM evidence does not match its comparison manifest")
        seen.add(evidence_id)
        prospective[evidence_id] = digest
    if compare_manifest(expected, prospective) != (0, 0):
        raise ValueError("VM delta is incomplete")
    for table in ("processor_health", "processor_owner_health"):
        rows = delta["health"][table]
        if not isinstance(rows, list) or len(rows) > 1 or any(set(row) != set(TABLE_COLUMNS[table]) for row in rows):
            raise ValueError("Invalid VM health rows")


def sync_cycle(main_db: str | Path, pure_db: str | Path, fetch, *, owner: ProcessorLock | None = None,
               before_main_commit=None) -> dict:
    """Apply a fetched projection backup and an independently atomic main merge."""
    main_path = Path(main_db).expanduser().resolve(strict=True)
    pure_path = Path(pure_db).expanduser().resolve(strict=True)
    if main_path.samefile(pure_path):
        raise ValueError("Main and projection destinations must be separate")
    lock_context = nullcontext(owner) if owner is not None else ProcessorLock(main_path)
    with lock_context as held:
        held.verify(main_path)
        manifest = build_manifest(main_path)
        since = _last_sync(main_path)
        with tempfile.TemporaryDirectory(prefix="eta-sync-import-") as temporary:
            directory = Path(temporary)
            bundle = directory / "transfer.tar.gz"
            unpacked = directory / "unpacked"
            unpacked.mkdir(mode=0o700)
            fetch(manifest, since, bundle)
            delta, projection = read_bundle(bundle, unpacked)
            validate_delta(delta, manifest)
            update_pure_live(projection, pure_path)
            stats = apply_delta(main_path, delta, owner=held, before_commit=before_main_commit)
    newest = stats["newest_ended_at"]
    lag = (datetime.now(timezone.utc) - datetime.fromisoformat(newest)).total_seconds() if newest else None
    stats["lag_seconds"] = lag if lag is None or lag >= 0 else None
    stats["projection_commit"] = "independent"
    return stats


def _remote_path(value: str) -> str:
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", value) or ".." in Path(value).parts:
        raise ValueError("Remote paths must be simple absolute paths")
    return value


def _ssh_login(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*", value):
        raise ValueError("SSH host must be an explicit user@host")
    return value


def ssh_command(host: str, identity: str | Path, known_hosts: str | Path, remote_script: str,
                remote_main: str, remote_pure: str, *, jump: str | None = None,
                jump_identity: str | Path | None = None) -> list[str]:
    identity_path = str(Path(identity).expanduser().resolve(strict=True))
    hosts_path = str(Path(known_hosts).expanduser().resolve(strict=True))
    options = ["-i", identity_path, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + hosts_path,
               "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10"]
    if jump:
        jump_key = str(Path(jump_identity or identity).expanduser().resolve(strict=True))
        jump_command = ["ssh", "-i", jump_key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + hosts_path,
                        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                        "-W", "%h:%p", _ssh_login(jump)]
        options.extend(["-o", "ProxyCommand=" + shlex.join(jump_command)])
    return ["ssh", *options, _ssh_login(host), "python3", _remote_path(remote_script),
            "--export", "--main-db", _remote_path(remote_main), "--pure-db", _remote_path(remote_pure)]


def ssh_fetch(command: list[str], manifest: dict[str, str], since: datetime | None, output: Path) -> None:
    request = json.dumps({"manifest": manifest, "since": since.isoformat() if since else None},
                         separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    descriptor = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            subprocess.run(command, input=request, stdout=stream, stderr=subprocess.PIPE,
                           timeout=300, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("VM snapshot transfer failed; check SSH and host keys") from exc


def _export(args) -> int:
    request = json.load(sys.stdin)
    manifest = request.get("manifest")
    if not isinstance(manifest, dict) or not all(isinstance(key, str) and isinstance(value, str)
                                                for key, value in manifest.items()):
        raise ValueError("Invalid laptop comparison manifest")
    since = datetime.fromisoformat(request["since"]) if request.get("since") else None
    with tempfile.TemporaryDirectory(prefix="eta-sync-wire-") as temporary:
        bundle = Path(temporary) / "transfer.tar.gz"
        build_bundle(args.main_db, args.pure_db, manifest, bundle, since=since)
        with bundle.open("rb") as stream:
            shutil.copyfileobj(stream, sys.stdout.buffer, length=1024 * 1024)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--export", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--loop", action="store_true")
    parser.add_argument("--main-db", required=True, help="VM database in export mode; laptop database otherwise")
    parser.add_argument("--pure-db", required=True, help="VM projection in export mode; laptop projection otherwise")
    parser.add_argument("--host", help="VM SSH login, user@host")
    parser.add_argument("--identity", help="SSH private key for the VM")
    parser.add_argument("--known-hosts", help="Verified VM and jump host keys")
    parser.add_argument("--jump", help="Optional SSH jump login, user@host")
    parser.add_argument("--jump-identity", help="Optional separate jump-host identity")
    parser.add_argument("--remote-script", default="/opt/eta/scripts/sync_from_vm.py")
    parser.add_argument("--remote-main", default="/var/lib/eta/eta.sqlite3")
    parser.add_argument("--remote-pure", default="/var/lib/eta/pure-live.sqlite3")
    args = parser.parse_args(argv)
    if args.export:
        return _export(args)
    if not args.host or not args.identity or not args.known_hosts:
        parser.error("--host, --identity and --known-hosts are required for sync")
    command = ssh_command(args.host, args.identity, args.known_hosts, args.remote_script,
                          args.remote_main, args.remote_pure, jump=args.jump, jump_identity=args.jump_identity)
    main_path = Path(args.main_db).expanduser().resolve(strict=True)
    stop = threading.Event()
    with ProcessorLock(main_path) as owner:
        next_sync = time.monotonic()
        while True:
            try:
                result = sync_cycle(main_path, args.pure_db,
                                    lambda manifest, since, output: ssh_fetch(command, manifest, since, output),
                                    owner=owner)
                print(json.dumps(result, sort_keys=True), flush=True)
            except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, RuntimeError, tarfile.TarError):
                print("VM sync failed; check last successful sync status. The projection may have updated independently.",
                      file=sys.stderr, flush=True)
                if args.once:
                    return 1
            if args.once:
                return 0
            next_sync += 60
            delay = next_sync - time.monotonic()
            if delay <= 0:
                print("VM sync exceeded its 60-second interval", file=sys.stderr, flush=True)
                next_sync = time.monotonic() + 60
                delay = 60
            stop.wait(delay)


def _upsert(connection: sqlite3.Connection, table: str, values: dict) -> None:
    columns = TABLE_COLUMNS[table]
    if set(values) != set(columns):
        raise ValueError("Invalid row for " + table)
    names = ",".join(columns)
    placeholders = ",".join("?" for _ in columns)
    updates = ",".join(name + "=excluded." + name for name in columns[1:])
    conflict = "DO UPDATE SET " + updates if updates else "DO NOTHING"
    connection.execute("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT({}) {}".format(
        table, names, placeholders, columns[0], conflict), tuple(values[name] for name in columns))


def apply_delta(destination: str | Path, delta: dict, *, owner: ProcessorLock | None = None,
                before_commit=None) -> dict:
    """Apply a complete VM delta and sync status in one laptop transaction."""
    destination_path = Path(destination).expanduser().resolve(strict=True)
    lock_context = nullcontext(owner) if owner is not None else ProcessorLock(destination_path)
    with lock_context as held, closing(open_existing(destination_path, readonly=False)) as target:
        held.verify(destination_path)
        target.execute("PRAGMA foreign_keys=ON")
        target.execute("BEGIN IMMEDIATE")
        try:
            for table, columns in TABLE_COLUMNS.items():
                if table == "processor_owner_health" and not _columns(target, table):
                    target.execute("CREATE TABLE processor_owner_health ("
                                   "id INTEGER PRIMARY KEY CHECK(id=1), instance_id TEXT NOT NULL, "
                                   "pid INTEGER NOT NULL, checked_at TEXT NOT NULL, failure_code TEXT)")
                if _columns(target, table) != columns:
                    raise ValueError("Incompatible schema for " + table)
            seen = set()
            for entity in delta["entities"]:
                metadata = entity["metadata"]
                evidence_id = metadata["evidence_id"]
                if evidence_id in seen or type(entity["trusted"]) is not bool:
                    raise ValueError("Invalid or duplicated VM evidence")
                seen.add(evidence_id)
                session = entity["session"]
                if session is not None and session.get("evidence_id") != evidence_id:
                    raise ValueError("VM session identity does not match its parent")
                _upsert(target, "metadata", metadata)
                if session is None:
                    target.execute("DELETE FROM metadata_sessions WHERE evidence_id=?", (evidence_id,))
                else:
                    _upsert(target, "metadata_sessions", session)
                if entity["trusted"]:
                    _upsert(target, "trusted_amx_records", {"evidence_id": evidence_id})
                else:
                    target.execute("DELETE FROM trusted_amx_records WHERE evidence_id=?", (evidence_id,))
            for table in ("processor_health", "processor_owner_health"):
                rows = delta["health"][table]
                if len(rows) > 1:
                    raise ValueError("Multiple VM health rows")
                if rows:
                    _upsert(target, table, rows[0])
                else:
                    target.execute("DELETE FROM " + table)
            expected_manifest = delta["vm_manifest"]
            if len(expected_manifest) != delta["vm_rows"]:
                raise ValueError("Incomplete VM comparison manifest")
            actual_manifest = {entity["metadata"]["evidence_id"]: entity_digest(entity)
                               for entity in _entity_rows(target)}
            missing, different = compare_manifest(expected_manifest, actual_manifest)
            laptop_only = len(actual_manifest.keys() - expected_manifest.keys())
            if missing or different:
                raise ValueError("VM delta did not reconcile with its snapshot manifest")
            target.execute("CREATE TABLE IF NOT EXISTS vm_sync_state ("
                           "id INTEGER PRIMARY KEY CHECK(id=1), last_success_at TEXT NOT NULL, "
                           "last_full_comparison_at TEXT NOT NULL, newest_received_at TEXT, "
                           "newest_ended_at TEXT, "
                           "vm_rows INTEGER NOT NULL, missing_before INTEGER NOT NULL, different_before INTEGER NOT NULL)")
            now = datetime.now(timezone.utc).isoformat()
            target.execute("INSERT INTO vm_sync_state VALUES (1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                           "last_success_at=excluded.last_success_at, "
                           "last_full_comparison_at=excluded.last_full_comparison_at, "
                           "newest_received_at=excluded.newest_received_at, newest_ended_at=excluded.newest_ended_at, "
                           "vm_rows=excluded.vm_rows, "
                           "missing_before=excluded.missing_before, different_before=excluded.different_before",
                           (now, now, delta["newest_received_at"], delta["newest_ended_at"], delta["vm_rows"],
                            delta["missing_before"], delta["different_before"]))
            if target.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("Foreign-key validation failed")
            laptop_rows = target.execute("SELECT COUNT(*) FROM metadata").fetchone()[0]
            if before_commit is not None:
                before_commit()
            target.commit()
        except BaseException:
            target.rollback()
            raise
    return {"last_synced_at": now, "vm_rows": delta["vm_rows"], "laptop_rows": laptop_rows,
            "missing": missing, "different": different, "laptop_only": laptop_only,
            "missing_before": delta["missing_before"], "different_before": delta["different_before"],
            "newest_received_at": delta["newest_received_at"], "newest_ended_at": delta["newest_ended_at"]}


def merge_main(snapshot: str | Path, destination: str | Path, *, before_commit=None) -> dict[str, int]:
    """Merge a main-store backup atomically without replacing linked parent rows."""
    snapshot_path = Path(snapshot).expanduser().resolve(strict=True)
    destination_path = Path(destination).expanduser().resolve(strict=True)
    if snapshot_path.samefile(destination_path):
        raise ValueError("The VM snapshot and laptop database must be different files")
    delta = plan_delta(snapshot_path, {})
    apply_delta(destination_path, delta, before_commit=before_commit)
    entities = delta["entities"]
    return {"metadata": len(entities),
            "metadata_sessions": sum(entity["session"] is not None for entity in entities),
            "trusted_amx_records": sum(entity["trusted"] for entity in entities),
            "processor_health": len(delta["health"]["processor_health"]),
            "processor_owner_health": len(delta["health"]["processor_owner_health"])}


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, sqlite3.Error, RuntimeError, tarfile.TarError) as exc:
        print("VM sync unavailable: " + str(exc), file=sys.stderr)
        raise SystemExit(1)