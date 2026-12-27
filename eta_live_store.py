"""Legacy allowlisted AMX projection; replay-resistant provenance is not established."""

from __future__ import annotations

import json
import os
import sqlite3
import statistics
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections.abc import Generator, Iterable

from eta_engine import MAX_WINDOW_RECORDS, MIN_BASELINE_RECORDS, MetadataRecord

LOOKBACK = timedelta(days=30)
PEER_WINDOW = timedelta(seconds=10)
MAX_ROW_BYTES = 32 * 1024 * 1024


class PureLiveStore:
    """A narrow historical projection of normalized records, not proof of live origin."""

    def __init__(self, path: str | Path):
        if os.environ.get("ETA_REMOTE_SYNC_MODE", "0") == "1":
            raise PermissionError("Remote sync mode reserves projection writes for VM synchronization")
        resolved = Path(path).expanduser().resolve()
        self.path = str(resolved)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        if resolved.exists() and resolved.stat().st_size:
            check = sqlite3.connect(resolved.as_uri() + "?mode=ro", uri=True, timeout=2)
            try:
                existing = {row[0] for row in check.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            finally:
                check.close()
            if existing - {"live_flows", "live_baselines", "projection_health"}:
                raise ValueError("Refusing to reuse a database containing non-projection tables")
        removed_legacy_columns = False
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA secure_delete=ON")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS live_flows (
                    record_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    ended_at TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    duration_seconds REAL,
                    tx_rate REAL,
                    timing_std_dev REAL,
                    interval_mean REAL,
                    interval_samples INTEGER,
                    peer_count INTEGER,
                    encryption_eligible INTEGER NOT NULL CHECK(encryption_eligible IN (0,1)),
                    tls_version TEXT
                );
                CREATE INDEX IF NOT EXISTS live_flows_host_time ON live_flows(src_ip, ended_at);
                CREATE TABLE IF NOT EXISTS live_baselines (
                    record_id TEXT PRIMARY KEY REFERENCES live_flows(record_id) ON DELETE CASCADE,
                    as_of TEXT NOT NULL,
                    lookback_start TEXT NOT NULL,
                    prior_record_count INTEGER NOT NULL,
                    prior_destinations_json TEXT,
                    prior_protocols_json TEXT,
                    tx_rate_mean REAL,
                    tx_rate_std_dev REAL,
                    peer_count INTEGER,
                    status TEXT NOT NULL,
                    reason TEXT
                );
                CREATE TABLE IF NOT EXISTS projection_health (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    checked_at TEXT NOT NULL,
                    accepted INTEGER NOT NULL,
                    skipped_unverified INTEGER NOT NULL,
                    failure TEXT
                );
            """)
            legacy_columns = {
                "live_flows": {"ja3_hash", "ja3s_hash", "tcp_rtt_ms"},
                "live_baselines": {"prior_fingerprints_json"},
            }
            for table, removed in legacy_columns.items():
                existing_columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                for column in sorted(existing_columns & removed):
                    db.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
                    removed_legacy_columns = True
        if removed_legacy_columns:
            # Rewrite legacy rows and truncate WAL frames so removed telemetry is not retained.
            with sqlite3.connect(self.path, timeout=10) as db:
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                db.execute("VACUUM")
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _json(values: set[str]) -> str | None:
        return json.dumps(sorted(values), separators=(",", ":")) if values else None

    def _history(self, db: sqlite3.Connection, flow: MetadataRecord) -> tuple[list[sqlite3.Row], str | None]:
        start = (flow.started_at - LOOKBACK).isoformat()
        rows = db.execute(
            "SELECT record_id, started_at, ended_at, dst_ip, protocol, tx_rate "
            "FROM live_flows WHERE src_ip=? AND ended_at>=? AND ended_at<? "
            "ORDER BY ended_at, record_id LIMIT ?",
            (flow.src_ip, start, flow.started_at.isoformat(), MAX_WINDOW_RECORDS + 1),
        ).fetchall()
        if len(rows) > MAX_WINDOW_RECORDS:
            return [], f"prior live history exceeds {MAX_WINDOW_RECORDS} rows; no baseline computed"
        if sum(len(str(value).encode("utf-8")) for row in rows for value in row) > MAX_ROW_BYTES:
            return [], "prior live history exceeds byte budget; no baseline computed"
        return rows, None

    @staticmethod
    def _peer_peak(rows: list[sqlite3.Row]) -> int | None:
        if not rows:
            return None
        ordered = sorted((datetime.fromisoformat(row["started_at"]), row["dst_ip"]) for row in rows)
        active: deque[tuple[datetime, str]] = deque()
        destinations: dict[str, int] = {}
        peak = 0
        for timestamp, destination in ordered:
            while active and active[0][0] <= timestamp - PEER_WINDOW:
                _, old_destination = active.popleft()
                destinations[old_destination] -= 1
                if not destinations[old_destination]:
                    del destinations[old_destination]
            active.append((timestamp, destination))
            destinations[destination] = destinations.get(destination, 0) + 1
            peak = max(peak, len(destinations))
        return peak

    def _write_baseline(self, db: sqlite3.Connection, flow: MetadataRecord) -> None:
        start = flow.started_at - LOOKBACK
        rows, failure = self._history(db, flow)
        rates = [float(row["tx_rate"]) for row in rows if row["tx_rate"] is not None]
        complete = len(rows) >= MIN_BASELINE_RECORDS and failure is None
        destinations = {row["dst_ip"] for row in rows if row["dst_ip"]}
        protocols = {row["protocol"] for row in rows if row["protocol"]}
        tx_mean = statistics.mean(rates) if complete and len(rates) >= MIN_BASELINE_RECORDS else None
        tx_std = statistics.pstdev(rates) if complete and len(rates) >= MIN_BASELINE_RECORDS else None
        peer_count = self._peer_peak(rows) if complete else None
        if failure:
            status, reason = "NOT_EVALUATED", failure
        elif not complete:
            status, reason = "INSUFFICIENT_HISTORY", f"fewer than {MIN_BASELINE_RECORDS} prior live flows"
        else:
            status, reason = "READY", None
        db.execute(
            "INSERT OR REPLACE INTO live_baselines VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (flow.record_id, flow.started_at.isoformat(), start.isoformat(), len(rows),
             self._json(destinations) if complete else None,
             self._json(protocols) if complete else None,
             tx_mean, tx_std, peer_count, status, reason),
        )

    def ingest(self, records: Iterable[MetadataRecord]) -> dict[str, int]:
        accepted = skipped = 0
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self.connect() as db:
                for flow in records:
                    if not isinstance(flow, MetadataRecord):
                        raise TypeError("Only normalized MetadataRecord values are accepted")
                    if flow.simulated_enrichment is not None:
                        raise ValueError("Simulated enrichment is forbidden in the pure-live database")
                    if not flow.encrypted:
                        skipped += 1
                        continue
                    duration = flow.duration
                    tx_rate = flow.tx_rate if duration is not None and duration > 0 else None
                    prior, history_error = self._history(db, flow)
                    peer_count = None
                    if history_error is None:
                        recent = [row for row in prior
                                  if datetime.fromisoformat(row["started_at"]) >= flow.started_at - PEER_WINDOW]
                        peer_count = len({row["dst_ip"] for row in recent} | {flow.dst_ip})
                    db.execute("""INSERT OR IGNORE INTO live_flows VALUES
                        (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (flow.record_id, flow.started_at.isoformat(), flow.ended_at.isoformat(),
                         flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.protocol,
                         flow.tx_bytes, flow.rx_bytes, duration, tx_rate, flow.timing_std_dev,
                         flow.interval_mean, flow.interval_samples, peer_count, 1,
                         flow.tls_version))
                    if db.execute("SELECT changes()").fetchone()[0]:
                        self._write_baseline(db, flow)
                        accepted += 1
                db.execute("""INSERT INTO projection_health VALUES (1,?,?,?,NULL)
                    ON CONFLICT(id) DO UPDATE SET checked_at=excluded.checked_at,
                    accepted=projection_health.accepted+excluded.accepted,
                    skipped_unverified=projection_health.skipped_unverified+excluded.skipped_unverified,
                    failure=NULL""", (now, accepted, skipped))
        except Exception as exc:
            try:
                with self.connect() as db:
                    db.execute("""INSERT INTO projection_health VALUES (1,?,0,0,?)
                        ON CONFLICT(id) DO UPDATE SET checked_at=excluded.checked_at,
                        failure=excluded.failure""", (now, f"{type(exc).__name__}: {exc}"[:500]))
            except sqlite3.Error:
                pass
            raise
        return {"accepted": accepted, "skipped_unverified": skipped}


def project_records(path: str | Path, records: Iterable[MetadataRecord]) -> dict[str, int]:
    """Project normalized records without asserting freshness or replay resistance."""
    store = PureLiveStore(path)
    return store.ingest(records)
