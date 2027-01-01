#!/usr/bin/env python3
"""Offline score for the "hard" lab run. Reads a COPY of the database; changes nothing.

Every attack and harmless lookalike was fixed before the run in pair_tls_profiles.HARD.
Each of the three test hours is judged on its own with the normal thresholds.
"""
import argparse, json, sqlite3, sys, tempfile, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
from eta_engine import Store
from eta_hunt import DETECTORS
from evaluate_lab_run import NETS, host_result
from pair_tls_profiles import PROFILES, cases, schedule


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(ROOT / "data/live/eta.sqlite3"))
    parser.add_argument("--start", type=int, help="start time; read from data/lab/hard-start.txt if left out")
    parser.add_argument("--seed", type=int, help="which pattern; read from the last run if left out")
    parser.add_argument("--json", default=str(ROOT / "data/lab/score-hard.json"))
    parser.add_argument("--before", action="store_true", help="use only the first checks, to compare")
    args = parser.parse_args()
    start = args.start or int((ROOT / "data/lab/hard-start.txt").read_text())
    saved = ROOT / "data/lab/hard-run.json"
    if args.seed is None:
        args.seed = json.loads(saved.read_text()).get("seed", 42) if saved.is_file() and not args.start else 42
    HARD = cases(args.seed)
    baseline, test = PROFILES["hard"]
    begin = datetime.fromtimestamp(start, timezone.utc)
    split = begin + timedelta(seconds=baseline)
    if time.time() < start + baseline + test + 300:
        sys.exit(f"Not finished. Run this after {(split + timedelta(seconds=test + 300)).astimezone():%d %b %H:%M}.")
    hours = [(split + timedelta(hours=i), split + timedelta(hours=i + 1)) for i in range(test // 3600)]
    results, planned, captured = {}, 0, 0
    with tempfile.TemporaryDirectory() as folder:
        copy = str(Path(folder) / "copy.sqlite3")
        source = sqlite3.connect(Path(args.db).resolve().as_uri() + "?mode=ro", uri=True)
        target = sqlite3.connect(copy)
        source.backup(target)
        target.close()
        source.close()
        store = Store(copy)
        for role, pair in HARD:
            tls, dns = schedule("hard", args.seed, role, pair)
            planned += len(tls) + len(dns)
            ip = NETS[f"{role}_gen"] + str(pair + 1)
            runs = [host_result(store, ip, begin, a, b, args.before) for a, b in hours]
            captured += runs[-1][1]["baseline"] + runs[-1][1]["test"]
            results[role, pair] = [found for found, _ in runs]
    print(f"HARD TEST {args.seed - 41}{', FIRST CHECKS ONLY' if args.before else ''}, {begin.astimezone():%d %b %H:%M} to {hours[-1][1].astimezone():%d %b %H:%M}. "
          f"Captured {captured:,} of {planned:,} planned sessions.")
    if captured < planned * .95:
        print("WARNING: more than 5% of the sessions are missing. Do not trust this score yet.")
    caught = missed = alarms = 0
    print("\nATTACKS                   hour 1   hour 2   hour 3")
    for key, (case, kind, expected, detail) in HARD.items():
        if kind != "attack":
            continue
        states = [r[expected]["state"] for r in results[key]]
        shown = [{"MET": "caught", "NOT MET": "missed"}.get(s, "no data") for s in states]
        ok = "MET" in states
        caught, missed = caught + ok, missed + (not ok)
        print(f"  {'CAUGHT' if ok else 'MISSED':<8}{key[0] + '_gen_' + str(key[1]):<16}"
              + "".join(f"{s:<9}" for s in shown) + detail)
        reasons = sorted({x for r in results[key] for x in r[expected]["reasons"]})
        if not ok and reasons:
            print(f"          could not be judged: {', '.join(reasons)}")
    print("\nHARMLESS TRAFFIC")
    for key, (case, kind, _, detail) in HARD.items():
        if kind == "attack":
            continue
        fired = {d: sum(r[d]["state"] == "MET" for r in results[key]) for d in DETECTORS}
        fired = {d: n for d, n in fired.items() if n}
        alarms += bool(fired)
        print(f"  {'ALARM' if fired else 'QUIET':<8}{key[0] + '_gen_' + str(key[1]):<16}{detail}"
              + "".join(f"\n          {d}, {n} of {len(hours)} hours" for d, n in fired.items()))
    extra = [(f"{key[0]}_gen_{key[1]}", d) for key, (_, kind, expected, _) in HARD.items() if kind == "attack"
             for d in DETECTORS if d != expected and any(r[d]["state"] == "MET" for r in results[key])]
    print("\nOTHER ALERTS on attack containers:", ", ".join(f"{n} {d}" for n, d in extra) or "none")
    print(f"\nSCORE: caught {caught} of {caught + missed} attacks. "
          f"{alarms} of {sum(v[1] != 'attack' for v in HARD.values())} harmless containers raised an alarm.")
    print("One container per case in a lab. This shows strengths and gaps, not a real-world accuracy percentage.")
    Path(args.json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json).write_text(json.dumps({f"{k[0]}_gen_{k[1]}": v for k, v in results.items()}, default=str, indent=1))


if __name__ == "__main__":
    main()
