"""Opt-in session coordination; AMX currently provides no replay-resistant proof."""

from __future__ import annotations

import os
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from eta_processor_runtime import PROJECT_ROOT, database_path, same_database

SOURCE = "10.0.1.87"
DESTINATION = "10.0.1.254"
PORT = 18080
LEGACY_SCOPE = ("10.0.1.87", "10.115.202.205", 443)
UNVERIFIED = "collector_missing_replay_resistant_provenance"
APPLICATION_ID = 0x45544153
MAX_SESSION_RECORDS = 10000
MAX_POLL_CANDIDATES = 1000
WARNING = ("Best-effort isolation only: collector replay protection, clock accuracy and "
           "absence of NAT are unverified; historical or replayed traffic may appear. "
           "At most 1000 candidates per poll and 10000 records per session are retained; excess may be missed.")


def canonical_session_id(value: str) -> str:
    parsed = UUID(value)
    if str(parsed) != value:
        raise ValueError("Session ID must be a canonical UUID")
    return value


def session_path() -> Path:
    value = os.environ.get("ETA_LIVE_SESSION_DB", "").strip()
    if not value:
        raise ValueError("ETA_LIVE_SESSION_DB is not configured")
    path = Path(value).expanduser().resolve()
    protected = [database_path()]
    for name, default in (("ETA_PURE_LIVE_DB", PROJECT_ROOT / "data/pure-live.sqlite3"),
                          ("ETA_ENRICHMENT_DB_PATH", PROJECT_ROOT / "data/telemetry-enrichment.sqlite3"),
                          ("ETA_CAPTURE_DB_PATH", PROJECT_ROOT / "data/captures.sqlite3")):
        value = os.environ.get(name, "").strip()
        protected.append(Path(value).expanduser().resolve() if value else default.resolve())
    if any(same_database(path, item) for item in protected):
        raise ValueError("Session database must be separate from existing stores")
    return path


def _connect(path: Path, *, writable: bool = False) -> sqlite3.Connection:
    db = sqlite3.connect(path.as_uri() + ("?mode=rw" if writable else "?mode=ro"), uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    try:
        if db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID:
            raise ValueError("Not an ETA live-session database")
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables not in ({"sessions"}, {"sessions", "observations"}):
            raise ValueError("Invalid live-session database schema")
    except Exception:
        db.close()
        raise
    return db


def _initialize(path: Path) -> None:
    # Never initialize or migrate an existing file, including another SQLite database.
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return
    os.close(fd)
    with closing(sqlite3.connect(path, timeout=2)) as db, db:
        db.execute(f"PRAGMA application_id={APPLICATION_ID}")
        db.execute("""CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, stopped_at TEXT
        )""")
        db.execute("CREATE UNIQUE INDEX one_active_session ON sessions ((1)) WHERE stopped_at IS NULL")


def _ensure_observations(db: sqlite3.Connection) -> None:
    # Upgrade only our validated session DB, never other stores or old rows.
    db.execute("""CREATE TABLE IF NOT EXISTS observations (
        record_id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(session_id),
        observed_at TEXT NOT NULL, spool_seen REAL NOT NULL, record_json TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS session_observations ON observations(session_id, observed_at, record_id)")


def _session_scope(row: sqlite3.Row) -> tuple[str, str, int]:
    if "scope_source" not in row.keys():
        return LEGACY_SCOPE
    return row["scope_source"], row["scope_destination"], row["scope_port"]


def _ensure_session_scope(db: sqlite3.Connection) -> None:
    columns = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}
    scope_columns = {"scope_source", "scope_destination", "scope_port"}
    if columns & scope_columns and not scope_columns <= columns:
        raise ValueError("Invalid live-session scope schema")
    if not scope_columns <= columns:
        db.execute("ALTER TABLE sessions ADD COLUMN scope_source TEXT NOT NULL DEFAULT '10.0.1.87'")
        db.execute("ALTER TABLE sessions ADD COLUMN scope_destination TEXT NOT NULL DEFAULT '10.115.202.205'")
        db.execute("ALTER TABLE sessions ADD COLUMN scope_port INTEGER NOT NULL DEFAULT 443")


def start(session_id: str) -> dict:
    canonical_session_id(session_id)
    path = session_path()
    _initialize(path)
    with closing(_connect(path, writable=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_session_scope(db)
        db.execute("INSERT INTO sessions (session_id, started_at, stopped_at, scope_source, scope_destination, scope_port) "
                   "VALUES (?, ?, NULL, ?, ?, ?)",
                   (session_id, datetime.now(timezone.utc).isoformat(), SOURCE, DESTINATION, PORT))
    return get(session_id)


def stop(session_id: str) -> dict | None:
    canonical_session_id(session_id)
    path = session_path()
    if not path.is_file():
        return None
    with closing(_connect(path, writable=True)) as db, db:
        db.execute("UPDATE sessions SET stopped_at=? WHERE session_id=? AND stopped_at IS NULL",
                   (datetime.now(timezone.utc).isoformat(), session_id))
    return get(session_id)


def _describe(row: sqlite3.Row, count: int = 0) -> dict:
    source, destination, port = _session_scope(row)
    return {"session_id": row["session_id"], "live_session_id": row["session_id"],
            "state": "stopped" if row["stopped_at"] else "active",
            "started_at": row["started_at"], "stopped_at": row["stopped_at"],
            "data_scope": "live", "record_count": count,
            "scope": {"source_cidr": source + "/32", "destination_ip": destination,
                      "destination_port": port, "nat": None},
            "scope_note": "Collector-observed tuple; original endpoints and NAT are not determined.",
            "processor_attachment": "not_confirmed",
            "verification": "unverified", "reason": UNVERIFIED, "warning": WARNING, "flows": []}


def get(session_id: str) -> dict | None:
    canonical_session_id(session_id)
    path = session_path()
    if not path.is_file():
        return None
    with closing(_connect(path)) as db:
        row = db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        has_observations = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='observations'").fetchone()
        count = db.execute("SELECT count(*) FROM observations WHERE session_id=?", (session_id,)).fetchone()[0] if has_observations else 0
    return _describe(row, count) if row else None


def active_session() -> dict | None:
    path = session_path()
    if not path.is_file():
        return None
    with closing(_connect(path)) as db:
        row = db.execute("SELECT session_id, started_at FROM sessions WHERE stopped_at IS NULL").fetchone()
        return dict(row) if row else None


def observe_unverified(records, *, main_path, projection_path=None, snapshot_at=None, expected_session_id=None) -> int:
    """Persist bounded best-effort candidates, never claiming replay protection.

    Items are (normalized record, collector spool receipt timestamp). Historical
    stores are read only before the processor performs its normal ingestion.
    """
    path = session_path()
    if not path.is_file():
        return 0
    for other in (main_path, projection_path):
        if other and same_database(path, other):
            raise ValueError("Session database must be separate from historical stores")
    observed = datetime.now(timezone.utc)
    with closing(_connect(path, writable=True)) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM sessions WHERE stopped_at IS NULL").fetchone()
        if row is None or (expected_session_id is not None and row["session_id"] != expected_session_id):
            db.rollback()
            return 0
        start = datetime.fromisoformat(row["started_at"])
        source, destination, port = _session_scope(row)
        candidates = {}
        for record, seen in records:
            if (isinstance(seen, (int, float)) and not isinstance(seen, bool) and math.isfinite(seen)
                    and seen > start.timestamp() and (snapshot_at is None or seen <= snapshot_at)
                    and observed > start and record.started_at > start
                    and record.src_ip == source and record.dst_ip == destination and record.dst_port == port
                    and record.encrypted and record.simulated_enrichment is None):
                candidates.setdefault(record.record_id, (record, seen))
                if len(candidates) >= MAX_POLL_CANDIDATES:
                    break
        if not candidates:
            db.rollback()
            return 0
        _ensure_observations(db)
        ids = list(candidates)
        # Chunk to stay below SQLite's variable limit.
        for offset in range(0, len(ids), 200):
            chunk = ids[offset:offset + 200]
            marks = ",".join("?" for _ in chunk)
            for existing in db.execute(f"SELECT record_id FROM observations WHERE record_id IN ({marks})", chunk):
                candidates.pop(existing[0], None)
            for historical, table, column in ((main_path, "metadata", "json_extract(record_json, '$.record_id')"),
                                               (projection_path, "live_flows", "record_id")):
                if not historical or not Path(historical).is_file():
                    continue
                with closing(sqlite3.connect(Path(historical).resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as old:
                    for existing in old.execute(f"SELECT {column} FROM {table} WHERE {column} IN ({marks})", chunk):
                        candidates.pop(existing[0], None)
        count = db.execute("SELECT count(*) FROM observations WHERE session_id=?", (row["session_id"],)).fetchone()[0]
        accepted = 0
        for record, seen in list(candidates.values())[:max(0, MAX_SESSION_RECORDS - count)]:
            db.execute("INSERT INTO observations VALUES (?, ?, ?, ?, ?)",
                       (record.record_id, row["session_id"], observed.isoformat(), seen, record.model_dump_json()))
            accepted += 1
        db.commit()
        return accepted


def page(session_id: str, *, limit: int, offset: int, destination_port=None, since=None) -> dict | None:
    """Return an atomic page only while the named session remains active."""
    canonical_session_id(session_id)
    path = session_path()
    if not path.is_file():
        return None
    with closing(_connect(path)) as db:
        db.execute("BEGIN")
        row = db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        if row is None:
            return None
        if row["stopped_at"]:
            raise RuntimeError("Live session is disconnected")
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='observations'").fetchone()
        count = db.execute("SELECT count(*) FROM observations WHERE session_id=?", (session_id,)).fetchone()[0] if exists else 0
        params = [session_id]
        where = "session_id=?"
        if destination_port is not None:
            where += " AND json_extract(record_json, '$.dst_port')=?"
            params.append(destination_port)
        if since is not None:
            where += " AND julianday(json_extract(record_json, '$.ended_at'))>=julianday(?)"
            params.append(since.isoformat())
        rows = db.execute(f"SELECT record_json, observed_at FROM observations WHERE {where} "
                          "ORDER BY observed_at DESC, record_id DESC LIMIT ? OFFSET ?",
                          (*params, limit + 1, offset)).fetchall() if exists else []
        from eta_engine import MetadataRecord
        records = []
        for item in rows[:limit]:
            record = json.loads(item["record_json"])
            normalized = MetadataRecord.model_validate(record)
            duration = normalized.duration
            records.append({**record, "received_at": item["observed_at"], "live_session_id": session_id,
                            "duration_seconds": duration,
                            "tx_rate": normalized.tx_rate if duration is not None and duration > 0 else None,
                            "peer_count": None})
        return {**_describe(row, count), "flows": records, "limit": limit, "offset": offset,
                "truncated": len(rows) > limit}