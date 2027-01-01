"""One-click Precryption: records who asked, starts one 5-minute collection, and proves it stopped."""
import base64, ipaddress, json, os, re, sqlite3, threading
from datetime import datetime, timedelta, timezone

from eta_evidence import compare

LIMIT = 300
RETRY = 30  # seconds between attempts to stop a collection whose stop could not be verified
CHECK = 15  # seconds between looks, when the VM may stop by itself
ENOUGH = (0, 3, 10)  # request-and-answer pairs to stop after; 0 uses the full time
OPEN = "('requested','starting','active','stopping','stop_failed')"
OFF = "Precryption is off. Start ETA-Hunter with ETA_PRECRYPTION=lab to use it."
WARNING = ("Lab only, with made-up data. The VM turns it off by itself after 5 minutes. Data from other running "
           "connections on the VM can leave it unencrypted; ETA-Hunter drops that data and does not save it.")
SECRET = re.compile(
    r"(?im)(^(?:proxy-)?authorization:|^(?:set-)?cookie:|^x-api-key:)[^\r\n]*"
    r"|(\"?\b[\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|session[_-]?id)\"?\s*[=:]\s*\"?)[^\s\"&,;}]+")


def now():
    return datetime.now(timezone.utc)


def hide(text):
    """Passwords, cookies and tokens are removed before anything is saved."""
    return SECRET.sub(lambda m: (m[1] + " [hidden]") if m[1] else m[2] + "[hidden]", text)


def readable(messages):
    """Joins the pieces of each message, in order, and turns them into text without secrets."""
    joined, last = [], {}
    for m in messages:
        data, where = base64.b64decode(m["data"]), last.get(m["port"])
        if where is not None and joined[where]["sent"] == m["sent"] and m["at"] - joined[where]["last"] < 2:
            joined[where]["data"] += data
            joined[where]["last"] = m["at"]
            continue
        last[m["port"]] = len(joined)
        joined.append({"at": m["at"], "last": m["at"], "sent": m["sent"], "port": m["port"], "data": data})
    out = []
    for m in joined:
        text = m["data"].decode("utf-8", "replace")
        odd = sum(not (c.isprintable() or c in "\r\n\t") or c == "\ufffd" for c in text)
        binary = odd > len(text) * .1
        out.append({"at": datetime.fromtimestamp(m["at"], timezone.utc).isoformat(), "sent": m["sent"], "port": m["port"],
                    "bytes": len(m["data"]), "text": f"{len(m['data'])} bytes that are not text" if binary else
                    hide("".join(c if c.isprintable() or c in "\r\n\t" else "·" for c in text))[:20000]})
    return out


class Precryption:
    """`agent` has problem(ip), start(rule, seconds, ident) and stop(ip)."""

    def __init__(self, database, alerts, agent, clock=now, timer=threading.Timer):
        self.database, self.alerts, self.agent = str(database), alerts, agent
        self.clock, self.timer = clock, timer
        self.lock, self.alarm = threading.RLock(), None
        with self.db() as db:
            db.executescript(f"""
                CREATE TABLE IF NOT EXISTS precryption (
                    id INTEGER PRIMARY KEY, state TEXT NOT NULL, session_id TEXT NOT NULL,
                    alert_ip TEXT NOT NULL, alert_id TEXT NOT NULL, alert_best TEXT NOT NULL,
                    dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, actor TEXT NOT NULL,
                    reason TEXT NOT NULL, requested_at TEXT NOT NULL, started_at TEXT,
                    expires_at TEXT, ended_at TEXT, policy_id TEXT, error TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS precryption_one_open ON precryption ((1)) WHERE state IN {OPEN};""")
            if "content" not in {r[1] for r in db.execute("PRAGMA table_info(precryption)")}:
                db.execute("ALTER TABLE precryption ADD COLUMN content TEXT")
            if "options" not in {r[1] for r in db.execute("PRAGMA table_info(precryption)")}:
                db.execute("ALTER TABLE precryption ADD COLUMN options TEXT")

    def db(self):
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def available(self):
        if os.environ.get("ETA_PRECRYPTION") != "lab":
            return OFF
        return self.agent.problem() or ("Another collection is still open." if self.current() else None)

    def current(self):
        with self.db() as db:
            row = db.execute("SELECT id, state, alert_ip, alert_id, dst_ip, dst_port, started_at, expires_at, error, options "
                             f"FROM precryption WHERE state IN {OPEN} ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def rows(self, where="1", values=()):
        with self.db() as db:
            return [dict(r) for r in db.execute(
                "SELECT id, state, alert_ip, dst_ip, dst_port, actor, reason, requested_at, started_at, expires_at, "
                "ended_at, error, coalesce(json_array_length(content, '$.messages'), 0) AS messages, "
                "json_extract(content, '$.outcome') AS outcome, json_extract(content, '$.outcome_reason') AS outcome_reason, "
                "json_extract(content, '$.counts.stopped_by') AS stopped_by FROM precryption "
                f"WHERE {where} ORDER BY id DESC LIMIT 20", values)]

    def for_host(self, ip):
        return self.rows("alert_ip=?", (ip,))

    def content(self, ident):
        with self.db() as db:
            row = db.execute("SELECT content FROM precryption WHERE id=?", (int(ident),)).fetchone()
        return json.loads(row[0]) if row and row[0] else {"messages": [], "counts": {}}

    def update(self, ident, state, **values):
        if not values.keys() <= {"started_at", "ended_at", "error", "content"}:
            raise ValueError("Invalid collection update.")
        with self.db() as db:
            db.execute(f"UPDATE precryption SET {', '.join(['state=?', *(k + '=?' for k in values)])} WHERE id=?",
                       (state, *values.values(), ident))

    def rule_for(self, alert):
        flow = alert.get("flow") or {}
        if alert.get("hygiene") or alert.get("status") not in ("open", "investigating"):
            raise RuntimeError("Only unresolved suspected alerts are allowed.")
        try:
            src, dst = str(ipaddress.IPv4Address(alert["ip"])), str(ipaddress.IPv4Address(flow["dst"]))
            port = flow["port"]
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise RuntimeError("The alert has an incomplete flow.") from None
        if flow.get("transport") != "TCP" or flow.get("tcp_verified") is not True:
            raise RuntimeError("The alert is not a verified TCP flow.")
        problem = self.agent.problem(src)
        if problem:
            raise RuntimeError(problem)
        return {"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": "TCP"}

    def alert_reason(self, alert):
        try:
            self.rule_for(alert)
        except RuntimeError as exc:
            return str(exc)
        return None

    def start(self, body):
        with self.lock:
            problem = self.available()
            if problem:
                raise RuntimeError(problem)
            matches = [a for a in self.alerts() if all(a[k] == body.get(k) for k in ("ip", "id", "best"))]
            if len(matches) != 1:
                raise RuntimeError("The alert changed. Reload the page.")
            alert, rule = matches[0], self.rule_for(matches[0])
            if body.get("confirmed") is not True or body.get("flow") != rule:
                raise RuntimeError("Confirm the current flow before starting.")
            actor, reason = str(body.get("actor", "")).strip(), str(body.get("reason", "")).strip()
            if not actor or not reason or len(actor) > 200 or len(reason) > 1000:
                raise RuntimeError("Enter your name and a reason.")
            enough, exact = body.get("enough", 0), body.get("exact", False)
            if isinstance(enough, bool) or enough not in ENOUGH or not isinstance(exact, bool):
                raise RuntimeError("Choose one of the listed limits.")
            client = alert["flow"].get("src_port") if exact else 0
            if exact and not client:
                raise RuntimeError("The source port of this connection is not known.")
            options = json.dumps({"enough": enough, "exact": exact, "client": client, "why": alert.get("why", "")})
            stamp = self.clock()
            expires = stamp + timedelta(seconds=LIMIT)
            try:
                with self.db() as db:
                    ident = db.execute(
                        "INSERT INTO precryption (state,session_id,alert_ip,alert_id,alert_best,dst_ip,dst_port,actor,"
                        "reason,requested_at,expires_at,options) VALUES ('starting','uctv',?,?,?,?,?,?,?,?,?,?)",
                        (alert["ip"], alert["id"], alert["best"], rule["dst_ip"], rule["dst_port"], hide(actor),
                         hide(reason), stamp.isoformat(), expires.isoformat(), options)).lastrowid
            except sqlite3.IntegrityError:
                raise RuntimeError("Another collection is still open.") from None
            try:
                answer = self.agent.start(rule, LIMIT, ident, enough, client)
            except Exception as exc:  # no answer: it may be on, so it is stopped before anything else
                answer = {"error": str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__, "off": False}
            if "error" not in answer:
                self.update(ident, "active", started_at=self.clock().isoformat())
                self.schedule(self.look(expires, enough or exact))
                return self.current()
            if answer.get("off") is True:
                self.update(ident, "failed", ended_at=self.clock().isoformat(), error=answer["error"])
                raise RuntimeError(answer["error"])
            self.update(ident, "stop_failed", error=answer["error"])
            self.schedule(self.clock())
            raise RuntimeError(f"{answer['error']} ETA-Hunter is now checking that it is off.")

    def stop(self, final="completed"):
        with self.lock:
            row = self.current()
            if not row:
                raise RuntimeError("There is no collection to stop.")
            self.update(row["id"], "stopping")
            try:
                answer = self.agent.stop(row["alert_ip"])
                mine = answer.get("ident") == row["id"]
                content = {"messages": readable(answer["messages"]) if mine else [],
                           "counts": answer.get("counts", {}) if mine else {}}
                content["outcome"], content["outcome_reason"] = compare(
                    row["alert_id"], json.loads(row["options"] or "{}").get("why"), content["messages"], content["counts"])
            except Exception as exc:
                self.update(row["id"], "stop_failed", error=str(exc)[:300])
                self.schedule(self.clock() + timedelta(seconds=RETRY))
                raise RuntimeError("Urgent: the stop could not be verified. ETA-Hunter tries again every 30 seconds.") from None
            self.update(row["id"], final, ended_at=self.clock().isoformat(), content=json.dumps(content),
                        **({} if final == "failed" else {"error": None}))
            if self.alarm:
                self.alarm.cancel()
                self.alarm = None

    def look(self, expires, early):
        return min(expires, self.clock() + timedelta(seconds=CHECK)) if early else expires

    def schedule(self, at):
        if self.alarm:
            self.alarm.cancel()
        self.alarm = self.timer(max(0, (at - self.clock()).total_seconds()), self.expire)
        self.alarm.daemon = True
        self.alarm.start()

    def expire(self):
        with self.lock:
            row = self.current()
            if not row:
                return
            if row["state"] == "active" and self.clock() < datetime.fromisoformat(row["expires_at"]):
                options, expires = json.loads(row["options"] or "{}"), datetime.fromisoformat(row["expires_at"])
                early = options.get("enough") or options.get("exact")
                try:
                    done = bool(early) and self.agent.finished(row["alert_ip"])
                except RuntimeError:
                    done = False  # the VM still stops it in time
                if not done:
                    return self.schedule(self.look(expires, early))
                try:
                    return self.stop("completed")
                except RuntimeError:
                    return  # shown as urgent, and tried again
            try:
                self.stop("expired" if row["started_at"] else "failed")
            except RuntimeError:
                pass  # shown as urgent, and tried again

    def recover(self):
        """After a restart, continue or stop what was open."""
        if self.current():
            self.schedule(self.clock())
