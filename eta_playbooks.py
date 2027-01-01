"""Playbooks and field dictionary: load, check and search. Plain Python, no model and no network."""
import hashlib, json, math, re
from collections import Counter
from pathlib import Path

from eta_behaviour import LIMITS as BEHAVIOUR
from eta_hunt import HuntConfig
from eta_rules import LIMITS

ROOT = Path(__file__).resolve().parent
# Project playbooks are in Git. Company playbooks stay on this Mac: data/ is never pushed.
FOLDERS = (ROOT / "playbooks", ROOT / "data/playbooks")
TEXT = ("meaning", "when_it_applies", "response_guidance")
LISTS = ("required_observations", "indicators", "harmless_lookalikes", "investigation_steps")
SECTIONS = {"meaning": "What it means", "when_it_applies": "When it applies", "indicators": "Signs that support it",
            "harmless_lookalikes": "Harmless lookalikes", "investigation_steps": "What to check",
            "response_guidance": "What to do", "required_observations": "Data it needs"}


def settings():
    """Every limit the detectors really use. Playbooks write {name}, so no number is typed twice."""
    c = HuntConfig()
    values = {"min_gaps": c.min_gaps, "beacon_cv_percent": c.beacon_cv * 100, "min_tx_mb": c.min_tx_bytes / 1e6,
              "outbound_share_percent": c.outbound_share * 100, "dns_unique_labels": c.dns_unique_labels,
              "dns_label_length": c.dns_label_length, "dga_domains": c.dga_domains, "destination_ips": c.destination_ips,
              "destination_ports": c.destination_ports, "tunnel_minutes": c.tunnel_seconds / 60,
              "tunnel_percent": c.tunnel_imbalance * 100, "correlation_minutes": c.correlation_seconds / 60,
              "upload_mb": LIMITS["upload_bytes"] / 1e6, "upload_ratio": LIMITS["upload_ratio"], "ja3_count": LIMITS["ja3_count"],
              "ja3_above_usual": LIMITS["ja3_above_usual"], "dns_failed_percent": LIMITS["dns_failed_share"] * 100,
              "rhythm_gaps": BEHAVIOUR["rhythm_gaps"], "rhythm_share_percent": BEHAVIOUR["rhythm_share"] * 100,
              "dns_hours": BEHAVIOUR["dns_hours"]}
    return {k: f"{v:.10g}" for k, v in values.items()}


def fill(value, known, unknown):
    if isinstance(value, list):
        return [fill(v, known, unknown) for v in value]
    if not isinstance(value, str):
        return value
    unknown.update(n for n in re.findall(r"\{(\w+)\}", value) if n not in known)
    return re.sub(r"\{(\w+)\}", lambda m: known.get(m[1], m[0]), value)

FIELDS = {
    "JA3": "Fingerprint of the TLS client. It shows which TLS software started the connection. It does not name the program, and different programs can share one.",
    "JA3S": "Fingerprint of the server's TLS answer. It depends on both the server and the client.",
    "JA4": "A newer client fingerprint that stays stable when a browser changes its extension order. Our AMX export does not contain it yet.",
    "SNI": "Server name the client asked for. The client writes it, so malware can put any name there. It can also be missing.",
    "TLS version": "The version both sides agreed on. TLS 1.3 hides the server certificate.",
    "cipher": "The encryption method both sides agreed on.",
    "certificate": "Subject, issuer and dates of the server certificate. Visible up to TLS 1.2 only.",
    "DNS query": "The name the host asked for. DNS over HTTPS or TLS is not visible.",
    "DNS reply code": "The result of the query. 0 means it worked, 3 or NXDOMAIN means the name does not exist.",
    "application": "What Gigamon believes the traffic is. It can be wrong or unknown.",
    "uploaded bytes": "Bytes sent by the host. This includes TLS overhead, so it is a little more than the real data.",
    "downloaded bytes": "Bytes sent back to the host, with TLS overhead.",
    "timing": "The gaps between the start times of sessions to one service. A low variation means it runs like a timer.",
    "MITRE ATT&CK": "A public list of attacker methods. A technique ID here means 'related if malicious', never proof.",
    "D3FEND": "A public list of defence methods from MITRE.",
}


def check(book):
    """Reasons why a playbook cannot be used."""
    wrong = [k for k in ("id", "title", "version", *TEXT) if not isinstance(book.get(k), str) or not book[k].strip()]
    wrong += [k for k in ("behaviors", *LISTS) if not isinstance(book.get(k), list) or not book[k]
              or not all(isinstance(v, str) for v in book[k])]
    return wrong


def load(folders=FOLDERS):
    """All usable playbooks and a list of problems. A company playbook replaces a project one with the same id."""
    books, problems, known = {}, [], settings()
    for folder in folders:
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            try:
                raw = path.read_text(encoding="utf-8")
                book = json.loads(raw)
                wrong = check(book) if isinstance(book, dict) else ["not a playbook"]
                missing = set()
                book = {k: fill(v, known, missing) for k, v in book.items()} if not wrong else book
                wrong += [f"unknown setting {n}" for n in sorted(missing)]
            except (OSError, ValueError) as exc:
                raw, book, wrong = "", {}, [type(exc).__name__]
            if wrong:
                problems.append(f"{path.name}: {', '.join(wrong)}")
                continue
            books[book["id"]] = {**book, "text_id": hashlib.sha256(json.dumps(book, sort_keys=True).encode()).hexdigest()[:8],
                                 "company": folder != FOLDERS[0]}
    return list(books.values()), problems


def words(text):
    return [w[:-1] if len(w) > 4 and w.endswith("s") else w for w in re.findall(r"[a-z0-9][a-z0-9./-]*[a-z0-9]|[a-z0-9]", text.lower())]


def chunks(books):
    for b in books:
        for key in SECTIONS:
            value = b[key]
            yield b, key, value if isinstance(value, str) else ". ".join(value) + "."


def rank(query, books, limit=4):
    """BM25 keyword ranking of playbook sections. Same question, same result, every time."""
    parts = [(b, k, t, words(b["title"] + " " + " ".join([*b["behaviors"], *b.get("keywords", [])]).replace("_", " ") + " " + t)) for b, k, t in chunks(books)]
    asked = {w for w in words(query) if w not in STOP}
    if not parts or not asked:
        return []
    average = sum(len(p[3]) for p in parts) / len(parts)
    seen = Counter(w for p in parts for w in set(p[3]))
    out = []
    for b, k, t, w in parts:
        n, score = Counter(w), 0.0
        for q in asked & set(w):
            rarity = math.log(1 + (len(parts) - seen[q] + 0.5) / (seen[q] + 0.5))
            score += rarity * n[q] * 2.2 / (n[q] + 1.2 * (0.25 + 0.75 * len(w) / average))
        if score > 1:
            out.append((score, b["id"], k, b, t))
    out.sort(key=lambda r: (-r[0], r[1], r[2]))
    return [{"book": r[3], "section": r[2], "text": r[4], "score": round(r[0], 2)} for r in out[:limit]]


STOP = set("a an and are as at be by can could did do does for from has have host how i in is it its me my of on or our should "
           "tell that the there this to was we were what when where which who why will with you your please show traffic gen".split())


def for_findings(ids, books):
    """Playbooks written for the measured behaviours. Chosen by behaviour, never by a guessed threat name."""
    return [b for b in books if set(b["behaviors"]) & set(ids)]
