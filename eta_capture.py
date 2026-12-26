"""Private, expiring server capture records; not cryptographic chain-of-custody."""

import json
import os
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from eta_engine import utc_now


class CaptureStore:
    def __init__(self, path: str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        self.path = str(target)
        db = self.connect()
        try:
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS captures (
                        id TEXT PRIMARY KEY, principal TEXT NOT NULL, expires_at TEXT NOT NULL,
                        record_json TEXT NOT NULL
                    )
                """)
        finally:
            db.close()

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA secure_delete=ON")
        return db

    def save(self, principal: str, record: dict[str, Any]) -> str:
        now = utc_now()
        capture_id = str(uuid4())
        body = {
            **record, "capture_id": capture_id, "created_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=15)).isoformat(),
        }
        if len(body["plaintext_payload"].encode("utf-8")) > 16384:
            raise ValueError("Captured plaintext exceeds the 16 KB storage limit.")
        db = self.connect()
        try:
            with db:
                db.execute("DELETE FROM captures WHERE expires_at <= ?", (now.isoformat(),))
                if db.execute("SELECT COUNT(*) FROM captures").fetchone()[0] >= 512:
                    raise ValueError("Capture store capacity reached; retry after captures expire.")
                db.execute("INSERT INTO captures VALUES (?, ?, ?, ?)", (
                    capture_id, principal, body["expires_at"], json.dumps(body, allow_nan=False),
                ))
        finally:
            db.close()
        return capture_id

    def get(self, capture_id: str, principal: str) -> dict[str, Any] | None:
        db = self.connect()
        try:
            with db:
                db.execute("DELETE FROM captures WHERE expires_at <= ?", (utc_now().isoformat(),))
                row = db.execute(
                    "SELECT record_json FROM captures WHERE id=? AND principal=?", (capture_id, principal),
                ).fetchone()
            return json.loads(row[0]) if row else None
        finally:
            db.close()
