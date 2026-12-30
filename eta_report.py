"""Turn one saved snapshot into a self-contained report page. No scripts, no outside links, no payloads."""
from datetime import datetime
from html import escape as esc

STATE = {"suspected": "Suspected", "clear": "No finding", "partial": "Partly checked", "weakness": "Weakness", "no_data": "Not enough data"}
DECISION = {"open": "Open, no decision yet", "investigating": "Investigating", "harmless": "Marked harmless",
            "confirmed": "Confirmed malicious by the analyst"}
LEVEL = {3: "High", 2: "Medium", 1: "Low"}
REASON = {"rolling_no_recent": "no traffic in the last 5 minutes of this hour",
          "rolling_short_history": "needs 5 or more full hours of history",
          "rolling_no_variation": "usual uploads never vary", "finding_budget_exceeded": "too many sessions to check at once", "missing_cipher": "cipher was not captured",
          "cipher_format_unknown": "cipher name format is not known", "certificate_hidden": "no certificate captured (TLS 1.3 hides it)",
          "missing_tls_version": "TLS version was not captured", "no_dns": "no DNS queries"}
STYLE = """body{font:15px/1.5 "Avenir Next","Segoe UI",system-ui,sans-serif;color:#111;background:#fff;max-width:900px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:28px 0 8px;border-bottom:1px solid #bbb;padding-bottom:4px}h3{font-size:15px;margin:14px 0 4px}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:6px 0}th,td{text-align:left;padding:5px 10px 5px 0;border-bottom:1px solid #ddd;vertical-align:top}
p{margin:4px 0 8px}ul{margin:0 0 8px;padding-left:20px}.dim{color:#555}.find{border-left:4px solid #a3261a;padding:2px 0 2px 14px;margin:12px 0}
.warn{color:#8a4b00}.wide{overflow-x:auto}.hash{overflow-wrap:anywhere}@media print{body{margin:0;max-width:none}h2,.find{break-after:avoid}tr,.find{break-inside:avoid}}"""


def size(n):
    return f"{n / 1e6:.1f} MB" if n >= 1e6 else f"{n / 1e3:.0f} KB" if n >= 1e3 else f"{n:.0f} B"


def when(text):
    return datetime.fromisoformat(text).astimezone().strftime("%d %b %Y, %H:%M") if text else "Unknown"


def table(head, rows):
    top = "<thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in head) + "</tr></thead>" if head else ""
    return ('<div class="wide"><table>' + top + "<tbody>" + "".join(
        "<tr>" + "".join(f"<td>{esc(str(c))}</td>" for c in row) + "</tr>" for row in rows) + "</tbody></table></div>")


def points(title, items):
    return f"<h3>{esc(title)}</h3><ul>" + "".join(f"<li>{esc(str(i))}</li>" for i in items) + "</ul>" if items else ""


def outcome(s):
    """One honest sentence. Never says safe, and never says malicious unless the analyst did."""
    found = [c for c in s["checks"] if c["state"] == "suspected"]
    made = {a["status"] for a in s["alerts"] if a["in_period"]}
    if "confirmed" in made:
        return "The analyst confirmed malicious activity on this host."
    if found and made == {"harmless"}:
        return "The analyst reviewed the alerts in this period and marked them harmless."
    if found:
        return (f"Suspected, not confirmed. {len(found)} of {len(s["checks"])} checks passed an alert threshold. "
                "This is based on metadata only.")
    if any(c["state"] == "clear" for c in s["checks"]):
        return "No completed check passed an alert threshold in this period. That does not prove the host is safe."
    return "There was not enough data in this period to judge the host."


def render(s):
    h, ai = s["host"], s["assessment"]
    b = [f"<h1>{esc(h['name'] or h['ip'])} investigation report</h1>",
         f'<p class="dim">{esc(h["ip"])}. {when(s["start"])} to {when(s["end"])}, compared with the 24 hours before. '
         f'Report version {s["version"]}, created {when(s["made_at"])}.</p>', "<h2>Outcome</h2>", f"<p>{esc(outcome(s))}</p>"]
    b.append("<h2>Alerts and analyst decisions</h2>")
    b.append(table(["Priority", "Alert", "Seen", "Decision", "Note"], [
        [LEVEL[a["level"]], a["title"], f"{when(a['first'])} to {when(a['last'])}", DECISION[a["status"]]
         + (f" ({when(a['made_at'])})" if a["made_at"] else ""), a["note"] or ""] for a in s["alerts"]])
        if s["alerts"] else "<p>No alerts for this host in the last 48 hours.</p>")
    b.append("<h2>Python findings</h2>")
    found = [c for c in s["checks"] if c["state"] in ("suspected", "weakness")]
    for c in found:
        b.append(f'<div class="find"><h3>{esc(c["title"])}{" (weakness to fix, not a sign of an attack)" if c["state"] == "weakness" else ""}</h3><p>{esc(" ".join([c["why"], *c.get("extra", [])]))}</p>'
                 f'<p><span class="dim">Could be harmless:</span> {esc("; ".join(c["benign"]))}</p>'
                 f'<p><span class="dim">Check next:</span> {esc(c["next"])}</p>'
                 f'<p><span class="dim">Related MITRE ATT&amp;CK technique, if malicious:</span> {esc(c["attack"])}</p></div>')
    if not found:
        b.append("<p>None in this period.</p>")
    b.append(table(["Check", "Result", "Why it could not be completed"], [
        [c["title"], STATE[c["state"]], "; ".join(REASON.get(r, r.replace("_", " ")) for r in c["reasons"])] for c in s["checks"]]))
    b.append("<h2>AI assessment</h2>")
    if not ai:
        b.append("<p>Not run. The Python findings do not depend on it.</p>")
    elif ai["status"] != "completed":
        b.append(f'<p class="warn">Failed on {when(ai["at"])}: {esc(ai["error"])} The Python findings are not affected.</p>')
    else:
        if ai.get("old"):
            b.append('<p class="warn">Made with older AI instructions that could contain mistakes.</p>')
        b.append(f'<p>{esc(ai["summary"])}</p>' + points("Measured by Python", ai["supports"])
                 + points("Harmless explanations", ai["harmless"]) + points("Still unknown", ai["missing"]) + points("Check next", ai["next"]))
        if ai.get("removed"):
            b.append(f'<p class="dim">{len(ai["removed"])} AI statement(s) were removed because Python measured otherwise'
                     + (", so Python wrote the summary" if ai.get("by_python") else "") + ".</p>")
        if ai["unknown"]:
            b.append(f'<p class="warn">Check this text: it contains numbers that are not in the evidence ({esc(", ".join(ai["unknown"]))}).</p>')
        b.append(f'<p class="dim">Written by {esc(ai["model"])}{", no AI needed," if ai["model"] == "Python" else ""} on {when(ai["at"])}. It is an explanation, not proof, and it cannot change the Python findings.</p>')
        b.append("<h3>Playbook text given to the AI</h3>" + (table(["Playbook", "When it applies", "Guidance", "Harmless lookalikes"], [
            [f"{p['id']} {p['title']} (version {p['version']})", p["criteria"], p["guidance"], " ".join(p["harmless_lookalikes"])]
            for p in ai["books"]]) if ai["books"] else "<p>No playbook matches these findings.</p>"))
    b.append("<h2>This hour compared with normal</h2>")
    rows = []
    for name, key, kind in (("TLS sessions", "tls", ""), ("Uploaded", "up", "b"), ("Downloaded", "down", "b"),
                            ("Largest single upload", "largest", "b"), ("Variation in timing", "vary", "%"), ("Destinations", "dests", ""),
                            ("Different JA3 fingerprints", "ja3", ""), ("DNS queries", "dns", ""), ("Different DNS names", "names", ""),
                            ("Longest DNS label", "longest", "")):
        rows.append([name] + ["Not known" if v is None else size(v) if kind == "b" else f"{v:.1f}%" if kind else f"{v:,.0f}"
                              for v in h["compare"][key]])
    b.append(table(["Measured", "This hour", "Usual hour", "Highest usual hour"], rows))
    b.append(f'<p class="dim">Normal is each of the {h["usual_hours"]} earlier hours that had traffic.</p>')
    b.append("<h2>Metadata captured</h2>" + table([], [
        ["TLS sessions", h["tls"]], ["With JA3", f"{h['ja3']} of {h['tls']}"], ["With JA3S", f"{h['ja3s']} of {h['tls']}"],
        ["With server name", f"{h['sni']} of {h['tls']}"], ["DNS queries with a reply", f"{h['dns_reply']} of {h['dns']}"],
        ["Late records ignored", h["untrusted"]], ["Last synced to this Mac", when(s["synced_at"])]]))
    b.append("<h2>Destinations</h2>" + (table(["Destination", "Type", "Sessions"], h["places"]) if h["places"] else "<p>None in this period.</p>"))
    label = "Sessions behind the finding" if found else "Latest sessions"
    b.append(f"<h2>{label}</h2>" + (table(["Time", "Type", "Destination", "Up", "Down", "Server or DNS name", "JA3", "Record"], [
        [datetime.fromisoformat(r["time"]).astimezone().strftime("%H:%M:%S"), r["kind"], r["dst"], size(r["up"]), size(r["down"]),
         r["dns"] if r["kind"] == "DNS" else r["sni"], r["ja3"] if r["kind"] == "TLS" else "", r["id"][:12]] for r in s["sessions"]])
        if s["sessions"] else "<p>None in this period.</p>"))
    if s["more_sessions"]:
        b.append(f'<p class="dim">{s["more_sessions"]} more are not listed here.</p>')
    precryption = s.get("precryption") or []
    b.append("<h2>Precryption</h2>")
    if precryption:
        b.append(table(["State", "Requested", "Started", "Deadline", "Ended"], [
            [r["state"], when(r["requested_at"]), when(r["started_at"]), when(r["expires_at"]),
             when(r["ended_at"])] for r in precryption]))
        if any(r["state"] == "stop_failed" for r in precryption):
            b.append('<p class="warn">Urgent: a collection stop could not be verified.</p>')
        b.append("<p>No decrypted content is saved in this report.</p>")
    else:
        b.append("<p>Not requested. No decrypted content was collected or used. "
                 "This does not mean the content was harmless.</p>")
    b.append("<h2>Limits of this report</h2><ul><li>Findings are suspected. The metadata source is not independently verified.</li>"
             "<li>Metadata shows who talked, when and how much. It does not show content, processes or users.</li>"
             "<li>There are no user logins yet, so the report does not say who made each decision.</li></ul>")
    b.append('<h2>Versions</h2><p class="dim hash">' + esc(", ".join(f"{k} {v}" for k, v in s["versions"].items()))
             + ". This report is a saved copy and does not change when new data arrives.</p>")
    title = esc(f"{h['name'] or h['ip']} report v{s['version']}")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{title}</title><style>{STYLE}</style></head><body>{''.join(b)}</body></html>")
