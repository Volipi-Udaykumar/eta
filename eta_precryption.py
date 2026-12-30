"""Lab-only collection bookkeeping. No real FM adapter is supplied."""
import copy
import ipaddress
import os
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Protocol
from urllib.parse import urlsplit


LIMIT = 300
RETRY = 30  # seconds between attempts to stop a collection whose stop could not be verified
BUSY = ("requested", "starting", "active", "stopping", "stop_failed")
UNAVAILABLE = "Real FM control is disabled: a verified API and independent expiry are not available."
WARNING = "Lab only. Data from other connections on this VM may also be captured."


class FMAdapter(Protocol):
    independent_expiry: bool

    def get_session(self, session_id: str) -> dict: ...
    def put_session(self, session_id: str, value: dict) -> None: ...
    def create_policy(self, rule: dict, expires: str) -> str: ...
    def get_policy(self, policy_id: str) -> dict: ...
    def deploy(self, session_id: str) -> None: ...


class TimerHandle(Protocol):
    daemon: bool

    def start(self) -> None: ...
    def cancel(self) -> None: ...


def now():
    return datetime.now(timezone.utc)


def masked(value):
    if isinstance(value, dict):
        return any(masked(v) for v in value.values())
    if isinstance(value, list):
        return any(masked(v) for v in value)
    return isinstance(value, str) and (bool(re.search(r"\*{3,}|•{3,}", value)) or
                                       value.strip().casefold() in ("redacted", "[redacted]", "<redacted>",
                                                                    "masked", "[masked]", "<masked>"))


class Precryption:
    """The adapter argument is for the isolated fake FM in tests only."""

    def __init__(self, database, alerts, adapter: FMAdapter | None = None,
                 clock: Callable[[], datetime] = now,
                 timer: Callable[[float, Callable[[], None]], TimerHandle] = threading.Timer):
        self.database, self.alerts, self.adapter = str(database), alerts, adapter
        self.clock, self.timer = clock, timer
        self.lock = threading.RLock()
        self.alarm: TimerHandle | None = None
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS precryption (
                    id INTEGER PRIMARY KEY, state TEXT NOT NULL, session_id TEXT NOT NULL,
                    alert_ip TEXT NOT NULL, alert_id TEXT NOT NULL, alert_best TEXT NOT NULL,
                    dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, actor TEXT NOT NULL,
                    reason TEXT NOT NULL, requested_at TEXT NOT NULL, started_at TEXT,
                    expires_at TEXT, ended_at TEXT, policy_id TEXT, error TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS precryption_one_open ON precryption ((1))
                    WHERE state IN ('requested','starting','active','stopping','stop_failed');
            """)

    def db(self):
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def config(self, stopping=False):
        if not stopping and os.environ.get("ETA_PRECRYPTION") != "lab":
            raise RuntimeError("Precryption is off: set ETA_PRECRYPTION=lab.")
        values = {key: os.environ.get(key, "").strip() for key in
                  ("FM_URL", "FM_TOKEN", "FM_CA_FILE", "FM_SESSION_ID", "FM_SOURCE_IP")}
        for key, value in values.items():
            if not value:
                raise RuntimeError(f"Precryption is not configured: {key} is missing.")
        if values["FM_SESSION_ID"].casefold() in ("ma", "mas-amx"):
            raise RuntimeError("This monitoring session is forbidden.")
        try:
            url = urlsplit(values["FM_URL"])
            if (url.scheme != "https" or not url.hostname or url.username or url.password or
                    url.query or url.fragment):
                raise ValueError
            values["FM_SOURCE_IP"] = str(ipaddress.ip_address(values["FM_SOURCE_IP"]))
            if not Path(values["FM_CA_FILE"]).is_file():
                raise ValueError
        except ValueError:
            raise RuntimeError("Precryption configuration has an invalid HTTPS URL, source IP or CA file.") from None
        if self.adapter is None:
            raise RuntimeError(UNAVAILABLE)
        if not self.adapter.independent_expiry:
            raise RuntimeError("Precryption is unavailable: independent expiry is not verified.")
        return values

    def available(self):
        if self.adapter is None:
            return UNAVAILABLE  # a setting cannot change this, so do not suggest one
        try:
            self.config()
        except RuntimeError as exc:
            return str(exc)
        if self.current():
            return "Another collection requires attention before starting."
        return None

    def current(self):
        with self.db() as db:
            row = db.execute("SELECT * FROM precryption WHERE state IN "
                             "('requested','starting','active','stopping','stop_failed') "
                             "ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def for_host(self, ip):
        with self.db() as db:
            rows = db.execute("SELECT id, state, alert_ip, dst_ip, dst_port, actor, reason, requested_at, "
                              "started_at, expires_at, ended_at, error FROM precryption "
                              "WHERE alert_ip=? ORDER BY id DESC", (ip,)).fetchall()
        return [dict(row) for row in rows]

    def update(self, ident, state, **values):
        columns = {"started_at", "expires_at", "ended_at", "policy_id", "error"}
        if not values.keys() <= columns:
            raise ValueError("Invalid collection update.")
        fields = ["state=?"] + [f"{key}=?" for key in values]
        with self.db() as db:
            db.execute(f"UPDATE precryption SET {', '.join(fields)} WHERE id=?",
                       (state, *values.values(), ident))

    def rule_for(self, alert, config):
        flow = alert.get("flow") or {}
        if alert.get("hygiene") or alert.get("status") not in ("open", "investigating"):
            raise RuntimeError("Only unresolved suspected alerts are allowed.")
        try:
            src = str(ipaddress.ip_address(alert["ip"]))
            dst = str(ipaddress.ip_address(flow["dst"]))
            port = flow["port"]
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise RuntimeError("The alert has an incomplete flow.") from None
        if src != config["FM_SOURCE_IP"] or flow.get("transport") != "TCP" or flow.get("tcp_verified") is not True:
            raise RuntimeError("The alert is not an allowed TCP source flow.")
        return {"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": "TCP"}

    def alert_reason(self, alert):
        try:
            self.rule_for(alert, self.config())
        except RuntimeError as exc:
            return str(exc)
        return None

    def select_alert(self, body, config):
        matches = [a for a in self.alerts() if a["ip"] == body.get("ip") and a["id"] == body.get("id")
                   and a["best"] == body.get("best")]
        if len(matches) != 1:
            raise RuntimeError("The alert changed. Reload the page.")
        alert = matches[0]
        expected = self.rule_for(alert, config)
        if body.get("confirmed") is not True or body.get("flow") != expected:
            raise RuntimeError("Confirm the current flow before starting.")
        return alert, expected

    def session(self, config):
        adapter = self.adapter
        if adapter is None:
            raise RuntimeError(UNAVAILABLE)
        session = adapter.get_session(config["FM_SESSION_ID"])
        if not isinstance(session, dict) or session.get("id") != config["FM_SESSION_ID"]:
            raise RuntimeError("The monitoring session could not be verified.")
        if str(session.get("name", "")).strip().casefold() in ("ma", "mas-amx"):
            raise RuntimeError("This monitoring session is forbidden.")
        if not isinstance(session.get("name"), str) or not session["name"].strip():
            raise RuntimeError("The monitoring session name is missing.")
        if masked(session):
            raise RuntimeError("The monitoring session has masked settings.")
        if not isinstance(session.get("precryption"), dict):
            raise RuntimeError("The monitoring session settings are incomplete.")
        return session

    def start(self, body):
        with self.lock:
            config = self.config()
            adapter = self.adapter
            if adapter is None:
                raise RuntimeError(UNAVAILABLE)
            alert, rule = self.select_alert(body, config)
            actor, reason = str(body.get("actor", "")).strip(), str(body.get("reason", "")).strip()
            if not actor or not reason or len(actor) > 200 or len(reason) > 1000:
                raise RuntimeError("Enter your name and a reason.")
            if any(config["FM_TOKEN"] in v for v in
                   (actor, reason, config["FM_SESSION_ID"], alert["ip"], alert["id"], alert["best"], rule["dst_ip"])):
                raise RuntimeError("Name or reason contains a credential.")
            stamp = self.clock()
            expires = stamp + timedelta(seconds=LIMIT)
            try:
                with self.db() as db:
                    db.execute("BEGIN IMMEDIATE")
                    ident = db.execute(
                        "INSERT INTO precryption (state,session_id,alert_ip,alert_id,alert_best,dst_ip,"
                        "dst_port,actor,reason,requested_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        ("requested", config["FM_SESSION_ID"], alert["ip"], alert["id"], alert["best"],
                         rule["dst_ip"], rule["dst_port"], actor, reason, stamp.isoformat(),
                         expires.isoformat())).lastrowid
            except sqlite3.IntegrityError:
                raise RuntimeError("Another collection requires attention before starting.") from None
            changed = False
            try:
                self.update(ident, "starting")
                session = self.session(config)
                if session["precryption"].get("enabled") is not False:
                    raise RuntimeError("Precryption is already enabled or its state is unknown.")
                policy_id = adapter.create_policy(rule, expires.isoformat())
                if not isinstance(policy_id, str) or not policy_id:
                    raise RuntimeError("The policy could not be verified.")
                if config["FM_TOKEN"] in policy_id:
                    raise RuntimeError("The policy identifier is invalid.")
                self.update(ident, "starting", policy_id=policy_id)
                wanted = copy.deepcopy(session)
                wanted["precryption"] = {**wanted["precryption"], "enabled": True, "policy_id": policy_id}
                changed = True
                adapter.put_session(config["FM_SESSION_ID"], wanted)
                adapter.deploy(config["FM_SESSION_ID"])
                if self.session(config) != wanted or adapter.get_policy(policy_id) != rule:
                    raise RuntimeError("The session or policy read-back did not match.")
                if self.clock() >= expires:
                    raise RuntimeError("The collection deadline has passed.")
                self.update(ident, "active", started_at=self.clock().isoformat())
                self.schedule(expires)
                return self.current()
            except Exception as exc:
                safe_errors = {"This monitoring session is forbidden.",
                               "The monitoring session has masked settings.",
                               "The monitoring session settings are incomplete.",
                               "The monitoring session could not be verified.",
                               "The monitoring session name is missing.",
                               "Precryption is already enabled or its state is unknown.",
                               "The session or policy read-back did not match.",
                               "The collection deadline has passed."}
                reason = str(exc) if type(exc) is RuntimeError and str(exc) in safe_errors else \
                    "Collection could not be started."
                if changed:
                    try:
                        self._stop(ident, config, "failed")
                    except Exception:
                        self.update(ident, "stop_failed", error="Urgent: stop could not be verified.")
                        self.schedule(self.clock() + timedelta(seconds=RETRY))
                        raise RuntimeError("Urgent: stop could not be verified.") from None
                else:
                    self.update(ident, "failed", ended_at=self.clock().isoformat(),
                                error=reason)
                raise RuntimeError(reason) from None

    def _stop(self, ident, config, final):
        adapter = self.adapter
        if adapter is None:
            raise RuntimeError(UNAVAILABLE)
        self.update(ident, "stopping")
        session = self.session(config)
        wanted = copy.deepcopy(session)
        wanted["precryption"]["enabled"] = False
        adapter.put_session(config["FM_SESSION_ID"], wanted)
        adapter.deploy(config["FM_SESSION_ID"])
        if self.session(config) != wanted:
            raise RuntimeError("Stop read-back did not match.")
        self.update(ident, final, ended_at=self.clock().isoformat(), error=None)
        if self.alarm:
            self.alarm.cancel()
            self.alarm = None

    def stop(self, final=None):
        with self.lock:
            row = self.current()
            if not row:
                raise RuntimeError("There is no collection to stop.")
            if final is None:
                final = "completed" if row["state"] == "active" else "cancelled"
            try:
                config = self.config(stopping=True)
                if row["session_id"] != config["FM_SESSION_ID"]:
                    raise RuntimeError("The configured session has changed.")
                self._stop(row["id"], config, final)
            except Exception:
                self.update(row["id"], "stop_failed", error="Urgent: stop could not be verified.")
                raise RuntimeError("Urgent: stop could not be verified.") from None

    def schedule(self, expires):
        if self.alarm:
            self.alarm.cancel()
        self.alarm = self.timer(max(0, (expires - self.clock()).total_seconds()), self.expire)
        self.alarm.daemon = True
        self.alarm.start()

    def expire(self):
        with self.lock:
            row = self.current()
            if row and row["state"] == "active" and self.clock() < datetime.fromisoformat(row["expires_at"]):
                self.schedule(datetime.fromisoformat(row["expires_at"]))
            elif row and row["state"] in ("active", "stop_failed"):
                self.stop_or_retry("expired")

    def stop_or_retry(self, final):
        """Stop now. If that cannot be verified, stop_failed is shown as urgent and the stop is tried again."""
        try:
            self.stop(final)
        except RuntimeError:
            if self.adapter is not None:
                self.schedule(self.clock() + timedelta(seconds=RETRY))

    def recover(self):
        row = self.current()
        if not row:
            return
        if row["state"] != "active" or self.clock() >= datetime.fromisoformat(row["expires_at"]):
            self.stop_or_retry("expired" if row["state"] in ("active", "stop_failed") else "failed")
        else:
            self.schedule(datetime.fromisoformat(row["expires_at"]))
