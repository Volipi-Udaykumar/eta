"""Second look at one host and hour, using its last 24 hours. Works beside the ten hunt checks and does not change them.

`review` returns two things. `found`: attacks the one-hour checks cannot see, such as a beacon with uneven timing, an
upload in small pieces or a slow DNS tunnel. `usual`: alarms that this host's own history explains, such as an hourly
backup. History explains an alarm only when the same thing was there in at least half of the earlier hours.
"""
import functools, math, statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from eta_public_suffix import SuffixListError, load_suffix_list

LIMITS = {
    "rhythm_gaps": 30, "rhythm_hours": 3, "rhythm_near": .25, "rhythm_share": .9, "rhythm_longest": 1800,
    "upload_bytes": 1_000_000, "one_way": .95, "growth": 2, "growth_bytes": 100_000, "growth_sessions": 20, "growth_z": 5,
    "hours": 5,
    "dns_names": 10, "dns_bytes": 400, "dns_now": 5, "dns_hours": 3, "dns_length": 12, "dns_entropy_share": .8, "dns_changes": 3,
    "habit_share": .5, "update_sessions": 10, "print_sessions": 3, "print_history": 20}
HOUR = timedelta(hours=1)


@dataclass
class Review:
    found: dict = field(default_factory=dict)   # check: (why, records)
    usual: dict = field(default_factory=dict)   # check: (why, record ids, or None for the whole check)


def rhythm(starts):
    """Most gaps close to the middle gap. A few missing or extra connections do not hide it."""
    starts = sorted(set(starts))
    gaps = [(b - a).total_seconds() for a, b in zip(starts, starts[1:])]
    if len(gaps) < LIMITS["rhythm_gaps"]:
        return None
    middle = statistics.median(gaps)
    share = sum(abs(g - middle) <= LIMITS["rhythm_near"] * middle for g in gaps) / len(gaps)
    return (middle, share) if share >= LIMITS["rhythm_share"] and 0 < middle <= LIMITS["rhythm_longest"] else None


def bits(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0


def random_part(front):
    """The random-looking text in front of a domain, or "". It uses many characters evenly and mixes letters and digits."""
    labels = ["".join(c for c in x if c.isalnum()) for x in front.lower().split(".")]
    for text in ("".join(labels), max(labels, key=len)):
        letters = 16 if set(text) <= set("0123456789abcdef") else 36
        changes = sum(a.isdigit() != b.isdigit() for a, b in zip(text, text[1:]))
        if (len(text) >= LIMITS["dns_length"] and changes >= LIMITS["dns_changes"]
                and bits(text) >= LIMITS["dns_entropy_share"] * math.log2(min(len(text), letters))):
            return text
    return ""


@functools.lru_cache(maxsize=20_000)
def split_name(name):
    """(domain, the part in front of it), or None."""
    try:
        suffixes = load_suffix_list()
    except SuffixListError:
        return None
    domain = suffixes.registrable_domain(name)
    return (domain, name[:-len(domain) - 1]) if domain and len(name) > len(domain) + 1 else None


def one_way(r):
    return r.tx_bytes >= LIMITS["one_way"] * (r.tx_bytes + r.rx_bytes)


def habit(hours, active):
    """In at least half of the earlier hours, and in at least five."""
    return len(hours) >= max(LIMITS["hours"], LIMITS["habit_share"] * len(active))


def size(n):
    return f"{n / 1e6:,.1f} MB" if n >= 1e6 else f"{n / 1e3:,.0f} KB"


def review(now, past, start):
    """now and past are records of one host with interim reports already joined; start is the start of this hour."""
    out = Review()
    back = lambda r: int((start - r.started_at) / HOUR)  # 0 is the hour just before this one
    tls_now, tls_past = [r for r in now if not r.is_dns], [r for r in past if not r.is_dns]
    active = {back(r) for r in tls_past}

    # Beacon with uneven timing, or too slow for one hour.
    services = defaultdict(list)
    for r in tls_now + tls_past:
        services[r.dst_ip, r.dst_port].append(r)
    best = None
    for (ip, port), rows in services.items():
        fresh = [r for r in rows if r.started_at >= start]
        beat = rhythm(r.started_at for r in rows)
        if len(fresh) >= 2 and beat and len({back(r) if r.started_at < start else -1 for r in rows}) >= LIMITS["rhythm_hours"]:
            if not best or len(rows) > best[0]:
                best = len(rows), (f"{len(rows)} connections, one every {beat[0]:.0f} s to {ip}:{port} over several hours. "
                                   f"{beat[1] * 100:.0f}% of the gaps are within 25% of this. The timing is uneven or slow, "
                                   "but it keeps the same rhythm."), fresh
    if best:
        out.found["c2_beaconing"] = best[1:]

    # Uploads added up per destination and hour.
    def hourly(rows):
        sums = defaultdict(lambda: [0, 0])
        for r in rows:
            sums[back(r)][0] += r.tx_bytes
            sums[back(r)][1] += 1
        return sums
    explained, ids = [], set()
    for ip in sorted({r.dst_ip for r in tls_now}):
        rows, old = [r for r in tls_now if r.dst_ip == ip], [r for r in tls_past if r.dst_ip == ip]
        if len({back(r) for r in old}) < LIMITS["hours"]:
            old = tls_past  # a new destination is compared with everything this host normally sends
        if len({back(r) for r in old}) < LIMITS["hours"]:
            continue
        pushed, before = [r for r in rows if one_way(r)], hourly(r for r in old if one_way(r))
        total, top = sum(r.tx_bytes for r in pushed), max((v[0] for v in before.values()), default=0)
        if total >= LIMITS["upload_bytes"] and total >= LIMITS["growth"] * top:
            out.found.setdefault("data_exfiltration", (
                f"{size(total)} uploaded to {ip} in {len(pushed)} one-way session{'s' if len(pushed) > 1 else ''} this hour. "
                f"The most in any earlier hour is {size(top)}.", pushed))
        else:
            for r in pushed:
                same = {back(p) for p in old if p.dst_ip == ip and one_way(p) and p.tx_bytes >= .5 * r.tx_bytes}
                if r.tx_bytes >= LIMITS["upload_bytes"] and habit(same, active):
                    ids.add(r.record_id)
                    explained.append(len(same))
    totals, sizes = [v[0] for v in hourly(tls_past).values()], sorted(r.tx_bytes for r in tls_past)
    total = sum(r.tx_bytes for r in tls_now)
    if (len(tls_now) >= LIMITS["growth_sessions"] and len(totals) >= LIMITS["hours"] and total >= LIMITS["growth_bytes"]
            and total >= LIMITS["growth"] * max(totals)):
        # Not only more sessions: far more than a quarter of them are above the upper quarter of the history.
        large = sizes[int(.75 * len(sizes))]
        above = [r for r in tls_now if r.tx_bytes > large]
        if (len(above) / len(tls_now) - .25) / math.sqrt(.1875 / len(tls_now)) >= LIMITS["growth_z"]:
            out.found["low_slow_exfiltration"] = (
                f"{size(total)} uploaded this hour. The most in any earlier hour is {size(max(totals))}. "
                f"{100 * len(above) / len(tls_now):.0f}% of the sessions are larger than {size(large)}; normally 25% are.", above)
    if len(tls_now) >= LIMITS["growth_sessions"] and sizes and "low_slow_exfiltration" not in out.found:
        above = sum(r.tx_bytes > sizes[int(.75 * len(sizes))] for r in tls_now) / len(tls_now)
        if (above - .25) / math.sqrt(.1875 / len(tls_now)) < 2:
            out.usual["low_slow_exfiltration"] = ("The upload grew because there were more sessions. "
                                                  "Each session has its usual size.", None)
    if ids:
        out.usual["data_exfiltration"] = (f"Uploads of this size to the same destination were there in {min(explained)} "
                                          f"of {len(active)} earlier hours, such as a backup.", ids)

    # Random-looking names under one domain, added up over three hours.
    names = defaultdict(lambda: defaultdict(list))  # domain: hours back: [(front, record)]
    for r in now + past:
        got = split_name(r.dns_query_name.lower().rstrip(".")) if r.is_dns and r.dns_query_name else None
        text = got and random_part(got[1])
        if text:
            names[got[0]][-1 if r.started_at >= start else back(r)].append((text, r))
    dns_hours = {back(r) for r in past if r.is_dns}
    known = []
    for domain, slots in names.items():
        often = {h for h, v in slots.items() if h >= 0 and len({n for n, _ in v}) >= LIMITS["dns_now"]}
        if habit(often, dns_hours):
            known.append((domain, len(often)))
            continue
        older = {n for h, v in slots.items() if h >= LIMITS["dns_hours"] - 1 for n, _ in v}
        recent = {n for h, v in slots.items() if h < LIMITS["dns_hours"] - 1 for n, _ in v} - older
        fresh = [(n, r) for n, r in slots.get(-1, []) if n not in older]
        carried = sum(len(n) * bits(n) / 8 for n in recent)
        if len(recent) >= LIMITS["dns_names"] and carried >= LIMITS["dns_bytes"] and len({n for n, _ in fresh}) >= LIMITS["dns_now"]:
            out.found.setdefault("dns_tunneling", (
                f"{len(recent)} different random-looking names under {domain} in the last {LIMITS['dns_hours']} hours, "
                f"{len({n for n, _ in fresh})} of them in this hour. Together they could carry about {carried:,.0f} bytes.", [r for _, r in fresh]))
    long = {(split_name(r.dns_query_name.lower().rstrip(".")) or ("?",))[0] for r in now
            if r.is_dns and r.dns_query_name and (len(r.dns_query_name.split(".")[0]) >= 30
                                                  or random_part(r.dns_query_name.split(".")[0]))}
    if known and long <= set(dict(known)):
        out.usual["dns_tunneling"] = (f"Names like these under {known[0][0]} were there in {known[0][1]} of {len(dns_hours)} "
                                      "earlier hours, such as names from a content network.", None)

    # All traffic moved to a new fingerprint, to places used before: the TLS software was updated.
    before = {r.ja3_hash for r in tls_past if r.ja3_hash}
    marked = sorted((r for r in tls_now if r.ja3_hash), key=lambda r: r.started_at)
    first = next((i for i, r in enumerate(marked) if r.ja3_hash not in before), None)
    counted = Counter(r.ja3_hash for r in marked)
    fresh = [r for r in marked if r.ja3_hash not in before and counted[r.ja3_hash] >= LIMITS["print_sessions"]]
    if (fresh and len(active) >= LIMITS["hours"] and sum(bool(r.ja3_hash) for r in tls_past) >= LIMITS["print_history"]
            and any(r.ja3_hash in before and r.started_at > fresh[0].started_at for r in marked)):
        out.found["tls_fingerprint"] = (f"{len(fresh)} sessions with a TLS fingerprint this host has not used in "
                                        f"{len(active)} earlier hours, while its usual software keeps running.", fresh)
    if before and first is not None:
        after, places = marked[first:], {(r.dst_ip, r.dst_port) for r in tls_past}
        if (len(after) >= LIMITS["update_sessions"] and len({r.ja3_hash for r in after}) == 1
                and all((r.dst_ip, r.dst_port) in places for r in after)):
            out.usual["tls_fingerprint"] = (f"All {len(after)} sessions moved to one new fingerprint and the old one stopped, "
                                            "to the same destinations as before. This fits a software update.", None)
    return out


def settle(check, met, by_id, seen):
    """(hunt results that remain, new result or None, reason why the rest is usual or None)."""
    kept, note = met, None
    if met and check in seen.usual:
        why, ids = seen.usual[check]
        if check == "tls_fingerprint" and any(m["observed"].get("issuer_changes") for m in met):
            return met, None, None
        kept = [] if ids is None else [m for m in met if any(
            i in by_id and by_id[i].record_id not in ids for i in m["supporting_evidence_ids"]["current"])]
        note = why if not kept else None
    return kept, None if kept else seen.found.get(check), note
