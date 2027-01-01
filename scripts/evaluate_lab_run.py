#!/usr/bin/env python3
"""Offline lab score: what did the hunt detectors measure in a labelled run?
Reads a COPY of the database. Thresholds are the normal ones; nothing here
changes live results, which stay NOT_EVALUATED.
"""
import argparse, json, sqlite3, sys, tempfile
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eta_behaviour import review, settle
from eta_engine import Store, _session_flows
from eta_hunt import DETECTORS, HuntConfig, evaluate
EXPECTED = {"periodic": "c2_beaconing", "bulk-upload": "data_exfiltration",
            "cipher-change": "tls_fingerprint", "long-dns-label": "dns_tunneling",
            "large-upload": "low_slow_exfiltration"}
NETS = {"traffic_gen": "172.20.0.", "victim_gen": "172.21.0."}
def host_result(store, ip, begin, split, end, before=False):
    span = (ip, "live", begin, end + timedelta(microseconds=1))
    rows = store.flows(*span, include_context=True)
    trusted = [f for f in rows if f.trusted_amx]
    usable = [f for f in trusted if f.record.encrypted or f.record.is_dns]
    history = [f for f in usable if f.record.started_at >= begin and f.record.ended_at < split]
    current = [f for f in usable if f.record.started_at >= split and f.record.ended_at <= end]
    begin = max(begin, split - timedelta(hours=24))
    found = evaluate(current, history, split, end, HuntConfig() if before else HuntConfig(max_findings=512), history_start=begin)
    seen = review([f.record for f in _session_flows(current)], [f.record for f in _session_flows(history)], split)
    by_id = {f.evidence_id: f.record for f in current}
    out = {}
    for name in DETECTORS:
        items = [r for r in found if r["detector"] == name]
        met = [r for r in items if r["threshold_exceeded"] is True]
        measured = [r for r in items if r["threshold_exceeded"] is False]
        why = Counter(str(r["measurement_reason"]) for r in items if r["threshold_exceeded"] is None)
        met, extra, note = (met, None, None) if before else settle(name, met, by_id, seen)
        state = "MET" if met or extra else "NOT MET" if note else "NOT MET" if measured and not why else "NOT EVALUATED"
        out[name] = {"state": state, "reasons": dict(why), "why": extra and extra[0], "usual": note,
                     "observed": (met or measured or items or [{}])[0].get("observed")}
    counts = {"baseline": len(history), "test": len(current), "untrusted": len(rows) - len(trusted),
              "leftover": len(trusted) - len(usable),
              "window_edge": len(usable) - len(history) - len(current)}
    return out, counts
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--labels", required=True)
    parser.add_argument("--json", help="also save full details here")
    args = parser.parse_args()
    labels = json.loads(Path(args.labels).read_text())
    if labels["role"] != "traffic":
        sys.exit("Use labels.json from the traffic VM (10.0.1.87).")
    phase = labels["phases"]
    begin, split, end = (datetime.fromisoformat(v) for v in (
        phase["baseline"]["start"], phase["test"]["start"], phase["test"]["end"]))
    hours = (split - begin).total_seconds() / 3600
    attacks = {}
    for row in labels["labels"]:
        if row["phase"] == "test" and row["behaviour"] in EXPECTED:
            attacks[row["container"]] = EXPECTED[row["behaviour"]]
    results, total = {}, Counter()
    with tempfile.TemporaryDirectory() as folder:
        copy = str(Path(folder) / "copy.sqlite3")
        source = sqlite3.connect(Path(args.db).resolve().as_uri() + "?mode=ro", uri=True)
        target = sqlite3.connect(copy)
        source.backup(target)
        target.close()
        source.close()
        store = Store(copy)
        for prefix, net in NETS.items():
            for n in range(1, 11):
                found, counts = host_result(store, net + str(n + 1), begin, split, end)
                results[f"{prefix}_{n}"] = found
                total.update(counts)
    print(f"LAB SCORE - profile {labels['profile']}, baseline {hours:.1f} h"
          + ("" if hours >= 24 else "  (LAB BASELINE, under 24 h)"))
    print("records:", dict(total))
    print("\nATTACKS")
    caught = judged = 0
    for name, detector in sorted(attacks.items()):
        item = results[name][detector]
        if detector == "low_slow_exfiltration" and hours < 5:
            verdict = "NOT JUDGED (needs 5+ hours of history)"
        else:
            judged += 1
            caught += item["state"] == "MET"
            verdict = {"MET": "CAUGHT", "NOT MET": "MISSED"}.get(
                item["state"], "MISSED (not evaluated: " + ", ".join(item["reasons"]) + ")")
        print(f"  {name:<15}{detector:<23}{verdict}")
        if verdict.startswith("MISSED"):
            print("      measured:", json.dumps(item["observed"], default=str)[:600])
    normal = [name for name in results if name not in attacks]
    alarms = [(n, d) for n in normal for d in DETECTORS if results[n][d]["state"] == "MET"]
    print(f"\nFALSE ALARMS on {len(normal)} normal containers: {len(alarms)}")
    extra = [(n, d) for n in attacks for d in DETECTORS
             if d != attacks[n] and results[n][d]["state"] == "MET"]
    for title, rows in (("", alarms), ("OTHER ALERTS on attack containers", extra)):
        if title:
            print(f"{title}: {len(rows)}")
        for n, d in rows:
            print(f"  {n:<15}{d}: {json.dumps(results[n][d]['observed'], default=str)[:400]}")
    print("\nDETECTOR COVERAGE (20 containers)")
    for d in DETECTORS:
        states = Counter(results[n][d]["state"] for n in results)
        why = Counter(r for n in results for r in results[n][d]["reasons"])
        print(f"  {d:<25}met {states['MET']:<4}not met {states['NOT MET']:<4}"
              f"not evaluated {states['NOT EVALUATED']:<4}{dict(why) if why else ''}")
    print(f"\nSCORE: caught {caught} of {judged} attacks, {len(alarms)} false alarms")
    print("One example per attack in a lab. This is a function test, not real-world accuracy.")
    if args.json:
        Path(args.json).write_text(json.dumps(results, default=str, indent=1))
if __name__ == "__main__":
    main()
