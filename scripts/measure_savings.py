#!/usr/bin/env python3
"""Measures how much data ETA-Hunter would send to a SIEM if only its alerts were exported. Reads only.

Compares every metadata record of the last 48 hours of traffic with the alerts for the same time,
both as JSON. ETA-Hunter must be running. This is lab traffic: say so when you show the result.
"""
import json, sqlite3, sys
from datetime import datetime, timedelta
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

DB = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "data/live/eta.sqlite3")


def main():
    try:
        with build_opener(ProxyHandler({})).open("http://127.0.0.1:8002/api/overview", timeout=60) as answer:
            state = json.load(answer)
    except OSError:
        sys.exit("ETA-Hunter is not running. Start it first: python3 start_eta.py")
    if not state.get("ready") or state.get("progress"):
        sys.exit("ETA-Hunter is still checking old hours. Try again in a few minutes.")
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as db:
        last = db.execute("SELECT max(ended_at) FROM metadata").fetchone()[0]
        since = (datetime.fromisoformat(last) - timedelta(hours=48)).isoformat()
        count, size = db.execute("SELECT count(*), sum(length(CAST(record_json AS BLOB))) FROM metadata WHERE ended_at>=?",
                                 (since,)).fetchone()
    alerts = [a for a in state["alerts"] if not a["hygiene"]]
    small = sum(len(json.dumps(a).encode()) for a in alerts)
    print(f"Traffic measured:      {since[:16]} to {last[:16]} UTC (48 hours at most)")
    print(f"All metadata records:  {count:,}, {size / 1e6:,.1f} MB")
    print(f"Suspicious alerts:     {len(alerts):,}, {small / 1e6:,.3f} MB")
    print(f"Less data to export:   {100 * (1 - small / size):.1f}%")
    print(f"Records per alert:     {count / max(len(alerts), 1):,.0f}")


if __name__ == "__main__":
    main()
