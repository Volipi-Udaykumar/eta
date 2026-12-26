"""Private disk payloads with owner-scoped metadata in the existing SQLite DB."""

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from uuid import UUID, uuid4

from eta_engine import Store, utc_now
from plaintext_collector import MAX_BYTES


class EvidenceVault:
    def __init__(self, store: Store, directory: str = "data/evidence-vault") -> None:
        self.store = store
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.directory.is_symlink():
            raise ValueError("Vault directory must not be a symbolic link.")
        os.chmod(self.directory, 0o700)
        with store.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS captures (
                    capture_id TEXT PRIMARY KEY, flow_id TEXT NOT NULL,
                    principal TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
                    started_at TEXT NOT NULL, completed_at TEXT NOT NULL,
                    context_json TEXT NOT NULL
                )
            """)

    def save(self, flow_id: str, principal: str, payload: bytes, context: dict,
             started_at: str) -> str:
        if len(payload) > MAX_BYTES:
            raise ValueError("Payload exceeds vault size limit.")
        identifier = str(uuid4())
        path = self.directory / identifier
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            with self.store.connect() as db:
                db.execute("INSERT INTO captures VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                    identifier, flow_id, principal, hashlib.sha256(payload).hexdigest(),
                    len(payload), started_at, utc_now().isoformat(),
                    json.dumps(context, allow_nan=False),
                ))
        except (OSError, ValueError, TypeError, sqlite3.Error):
            path.unlink(missing_ok=True)
            raise
        return identifier

    def metadata(self, capture_id: str, principal: str) -> dict | None:
        identifier = str(UUID(capture_id))
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM captures WHERE capture_id=? AND principal=?",
                             (identifier, principal)).fetchone()
        return dict(row) if row else None

    def _read(self, capture_id: str) -> bytes:
        path = self.directory / str(UUID(capture_id))
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            payload = stream.read(MAX_BYTES + 1)
        if len(payload) > MAX_BYTES:
            raise ValueError("Vault payload exceeds size limit.")
        return payload

    def verify(self, capture_id: str, principal: str) -> dict | None:
        metadata = self.metadata(capture_id, principal)
        if metadata is None:
            return None
        try:
            payload = self._read(capture_id)
        except FileNotFoundError:
            return {"capture_id": capture_id, "verified": False, "reason": "payload missing"}
        verified = (len(payload) == metadata["size"]
                    and hashlib.sha256(payload).hexdigest() == metadata["sha256"])
        return {"capture_id": capture_id, "verified": verified, "sha256": metadata["sha256"],
                "size": metadata["size"], "started_at": metadata["started_at"],
                "completed_at": metadata["completed_at"]}

    def load(self, capture_id: str, principal: str) -> tuple[dict, bytes] | None:
        metadata = self.metadata(capture_id, principal)
        if metadata is None:
            return None
        payload = self._read(capture_id)
        if len(payload) != metadata["size"] or hashlib.sha256(payload).hexdigest() != metadata["sha256"]:
            raise ValueError("Vault hash verification failed.")
        return metadata, payload
