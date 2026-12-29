#!/usr/bin/env python3
"""Copy new records from the processor VM to this Mac. The VM is only read."""
import argparse, gzip, json, sqlite3, subprocess, sys, time, zlib
from datetime import datetime, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from eta_engine import Store
from eta_processor_runtime import ProcessorLock
BATCH, OVERLAP = 20000, 3000
COLUMNS = ("evidence_id", "exporter_id", "source_kind", "src_ip", "ended_at",
           "received_at", "record_json", "serialized_bytes")
HEALTH = ("processor_health", "processor_owner_health")
REMOTE = '''
import gzip, json, sqlite3, sys
db = sqlite3.connect("file:/var/lib/eta-processor/eta.sqlite3?mode=ro", uri=True, timeout=10)
db.execute("BEGIN")
top, count = db.execute("SELECT coalesce(max(rowid),0), count(*) FROM metadata").fetchone()
health = {}
for name in ("processor_health", "processor_owner_health"):
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone():
        cur = db.execute("SELECT * FROM " + name)
        health[name] = [dict(zip([c[0] for c in cur.description], r)) for r in cur]
with gzip.GzipFile(fileobj=sys.stdout.buffer, mode="wb", compresslevel=5) as out:
    out.write((json.dumps({"top": top, "count": count, "health": health}) + "\\n").encode())
    for row in db.execute("""SELECT m.rowid, m.evidence_id, m.exporter_id, m.source_kind, m.src_ip,
        m.ended_at, m.received_at, m.record_json, m.serialized_bytes, s.session_key, s.generation,
        t.evidence_id IS NOT NULL FROM metadata m
        LEFT JOIN metadata_sessions s ON s.evidence_id=m.evidence_id
        LEFT JOIN trusted_amx_records t ON t.evidence_id=m.evidence_id
        WHERE m.rowid > ? ORDER BY m.rowid LIMIT ?""", (SINCE, LIMIT)):
        out.write((json.dumps(row) + "\\n").encode())
    out.write(b'"end"\\n')
'''
def now():
    return datetime.now(timezone.utc).isoformat()
def fetch(args, since):
    known = f"{Path.home()}/.ssh/known_hosts {ROOT}/deploy/docker-demo-current-known-hosts"
    command = ["ssh", "-i", str(Path(args.key).expanduser()), "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
               "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", args.host,
               "cd / && sudo -n -u eta-processor /opt/eta-processor/.venv/bin/python -"]
    code = f"SINCE, LIMIT = {int(since)}, {BATCH}\n" + REMOTE
    done = subprocess.run(command, input=code.encode(), capture_output=True, timeout=300)
    if done.returncode:
        raise RuntimeError(done.stderr.decode(errors="replace").strip()[-300:] or "SSH failed")
    lines = gzip.decompress(done.stdout).decode().splitlines()
    if len(lines) < 2 or json.loads(lines[-1]) != "end":
        raise RuntimeError("incomplete transfer; nothing saved")
    return json.loads(lines[0]), [json.loads(line) for line in lines[1:-1]]
def cycle(store, args):
    with store.connect() as db:
        db.execute("CREATE TABLE IF NOT EXISTS live_sync_state (id INTEGER PRIMARY KEY CHECK(id=1), "
                   "last_rowid INTEGER, vm_rows INTEGER, mac_rows INTEGER, last_success_at TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS processor_owner_health (id INTEGER PRIMARY KEY "
                   "CHECK(id=1), instance_id TEXT NOT NULL, pid INTEGER NOT NULL, "
                   "checked_at TEXT NOT NULL, failure_code TEXT)")
        row = db.execute("SELECT last_rowid FROM live_sync_state WHERE id=1").fetchone()
    last = row[0] if row else 0
    head, rows = fetch(args, max(0, last - OVERLAP))
    if head["top"] < last:
        raise RuntimeError("the VM database was replaced; use a new --db file on the Mac")
    with store.connect() as db:
        before = db.execute("SELECT count(*) FROM metadata").fetchone()[0]
        for _, *meta, key, generation, trusted in rows:
            db.execute(f"INSERT INTO metadata ({','.join(COLUMNS)}) VALUES (?,?,?,?,?,?,?,?) "
                       "ON CONFLICT(evidence_id) DO UPDATE SET record_json=excluded.record_json, "
                       "serialized_bytes=excluded.serialized_bytes", meta)
            if key is not None:
                db.execute("INSERT OR REPLACE INTO metadata_sessions VALUES (?,?,?)",
                           (meta[0], key, generation))
            if trusted:
                db.execute("INSERT OR IGNORE INTO trusted_amx_records VALUES (?)", (meta[0],))
        for name in HEALTH:
            for item in head["health"].get(name, []):
                db.execute(f"INSERT OR REPLACE INTO {name} ({','.join(item)}) "
                           f"VALUES ({','.join('?' * len(item))})", list(item.values()))
        total = db.execute("SELECT count(*) FROM metadata").fetchone()[0]
        last = max([last, *(r[0] for r in rows)])
        db.execute("INSERT OR REPLACE INTO live_sync_state VALUES (1,?,?,?,?)",
                   (last, head["count"], total, now()))
    behind = head["top"] - last
    state = "OK" if total == head["count"] else "CATCHING UP" if behind else "MISMATCH"
    print(f"{datetime.now():%H:%M:%S}  {state}  new {total - before}  mac {total}  vm {head['count']}",
          flush=True)
    return behind > 0
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(ROOT / "data/live/eta.sqlite3"))
    parser.add_argument("--host", default="ubuntu@10.115.202.208")
    parser.add_argument("--key", default="~/Documents/keys/openstack-230.pem")
    parser.add_argument("--interval", type=int, default=20)
    parser.add_argument("--once", action="store_true", help="copy everything, then stop")
    args = parser.parse_args()
    store = Store(args.db)
    with ProcessorLock(args.db):
        while True:
            try:
                more = cycle(store, args)
            except (OSError, EOFError, zlib.error, sqlite3.Error, RuntimeError, ValueError,
                    subprocess.SubprocessError) as exc:
                print(f"{datetime.now():%H:%M:%S}  FAILED  {exc}", file=sys.stderr, flush=True)
                if args.once:
                    return 1
                more = False
            if not more:
                if args.once:
                    return 0
                time.sleep(args.interval)
if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("stopped")
