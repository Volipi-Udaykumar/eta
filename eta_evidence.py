"""Python comparison of collected content with the alert that asked for it, and a forecast before collecting.

The result is about the measured behaviour only. "supported" does not mean an attack, and it never changes the alert.
"""
import re, statistics
from datetime import datetime

UPLOADS = {"data_exfiltration", "low_slow_exfiltration", "upload_ratio"}
CLOSE = .2          # allowed difference from the interval in the alert, the same as in the beacon check
MANY = 1_000_000    # bytes, the smallest upload that raises an alert
ONE_WAY = .95


def interval(alert_id, why):
    """Seconds between connections, as measured in a beacon alert."""
    found = re.search(r"one every ([\d,]+) s", why or "") if alert_id == "c2_beaconing" else None
    return float(found[1].replace(",", "")) or None if found else None


def forecast(alert, seconds):
    """What a collection of this length should see. None when the timing is not known."""
    every = interval(alert["id"], alert["why"])
    return {"every": every, "expected": int(seconds // every)} if every else None


def compare(alert_id, why, messages, counts):
    """(outcome, reason). Too little evidence is always "inconclusive"."""
    if not messages:
        return "inconclusive", "No message was collected."
    every = interval(alert_id, why)
    if every:
        sent = [datetime.fromisoformat(m["at"]).timestamp() for m in messages if m["sent"]]
        gaps = [b - a for a, b in zip(sent, sent[1:])]
        if len(gaps) < 2:
            return "inconclusive", f"Only {len(sent)} sent message{'' if len(sent) == 1 else 's'}. At least 3 are needed to compare the timing."
        good = all(abs(g / every - 1) <= CLOSE for g in gaps)
        text = f"{len(sent)} messages, about {statistics.median(gaps):.0f} s apart. The alert measured {every:.0f} s."
        return ("supported" if good else "contradicted"), text
    if alert_id in UPLOADS:
        up, down = counts.get("sent_bytes", 0), counts.get("received_bytes", 0)
        text = f"{up / 1e3:,.0f} KB sent and {down / 1e3:,.0f} KB received."
        if up >= MANY and up >= ONE_WAY * (up + down):
            return "supported", text
        if down > up and up + down >= MANY:
            return "contradicted", text + " Most data came in, not out."
        return "inconclusive", text + " This is too little to confirm a large upload."
    return "inconclusive", "This kind of alert cannot be compared with content yet. Read the content."
