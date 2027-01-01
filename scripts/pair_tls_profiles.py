"""Deterministic schedules and labels for the bounded pair lab."""
from __future__ import annotations

import datetime
import random
import string
from dataclasses import dataclass


PROFILES = {"short": (70 * 60, 30 * 60), "long": (375 * 60, 60 * 60),
            "day": (87300, 3600), "hard": (6 * 3600, 3 * 3600)}
UNATTENDED = {"day", "hard"}  # overnight profiles: longer limit, a missed event is logged and skipped
MAX_SECONDS = 8 * 60 * 60
DAY_MAX_SECONDS = 27 * 60 * 60
CLEANUP_SECONDS = 5


@dataclass(frozen=True)
class Attempt:
    offset: int
    phase: str
    behaviour: str
    kind: str
    upload: int = 0
    reply: int = 0
    name: str = ""
    service: int = 0  # destination pair; 0 means the same pair
    ciphers: str = ""


# What each container does in the "hard" profile, fixed before the run. Expected is the detector that
# should alert; harmless rows must not alert. Nothing here is tuned to what the detectors can do.
HARD = {
    ("traffic", 1): ("beacon-5", "attack", "c2_beaconing", "60 s beacon, timing varies 5% either way"),
    ("traffic", 2): ("beacon-10", "attack", "c2_beaconing", "60 s beacon, timing varies 10% either way"),
    ("traffic", 3): ("beacon-20", "attack", "c2_beaconing", "60 s beacon, timing varies 20% either way"),
    ("traffic", 4): ("beacon-new", "attack", "c2_beaconing", "exact 60 s beacon to a new destination"),
    ("traffic", 5): ("beacon-slow", "attack", "c2_beaconing", "exact beacon every 5 minutes"),
    ("traffic", 6): ("upload-2mb", "attack", "data_exfiltration", "three 2 MB uploads an hour"),
    ("traffic", 7): ("upload-split", "attack", "data_exfiltration", "ten 600 KB uploads an hour"),
    ("traffic", 8): ("upload-slow", "attack", "low_slow_exfiltration", "every upload 3 times larger"),
    ("traffic", 9): ("ja3-few", "attack", "tls_fingerprint", "new TLS software, 5 sessions an hour"),
    ("traffic", 10): ("upload-busy", "attack", "data_exfiltration", "5 MB uploads hidden in a busy host"),
    ("victim", 1): ("dns-short", "attack", "dns_tunneling", "40 random 20-character names an hour"),
    ("victim", 2): ("dns-slow", "attack", "dns_tunneling", "12 random 35-character names an hour"),
    ("victim", 3): ("dns-strong", "attack", "dns_tunneling", "40 random 35-character names an hour"),
    ("victim", 4): ("health-check", "harmless", "", "monitoring check every 60 s"),
    ("victim", 5): ("software-update", "harmless", "", "TLS software updated"),
    ("victim", 6): ("backup", "harmless", "", "three 5 MB backups every hour, also before"),
    ("victim", 7): ("cdn-names", "harmless", "", "40 random CDN names every hour, also before"),
    ("victim", 8): ("downloads", "harmless", "", "5 MB downloads"),
    ("victim", 9): ("normal", "harmless", "", "normal traffic"),
    ("victim", 10): ("many-services", "harmless", "", "normal traffic to four services"),
}


# A second set, fixed before the improved checks ran on real traffic. Two attacks are expected to be missed.
HARD2 = {
    ("traffic", 1): ("beacon", "attack", "c2_beaconing", "90 s beacon, up to 20% earlier", (90, -.2, 0)),
    ("traffic", 2): ("beacon", "attack", "c2_beaconing", "45 s beacon, timing varies 15% either way", (45, -.15, .15)),
    ("traffic", 3): ("beacon", "attack", "c2_beaconing", "10 minute beacon, timing varies 10% either way", (600, -.1, .1)),
    ("traffic", 4): ("beacon-gaps", "attack", "c2_beaconing", "60 s beacon with 1 in 10 calls missing", (60, -.03, .03)),
    ("traffic", 5): ("upload", "attack", "data_exfiltration", "twelve 250 KB uploads an hour", (12, 250_000)),
    ("traffic", 6): ("upload", "attack", "data_exfiltration", "five 1.5 MB uploads an hour", (5, 1_500_000)),
    ("traffic", 7): ("names", "attack", "dns_tunneling", "20 random 32-character hex names an hour", (20, 32, "0123456789abcdef")),
    ("traffic", 8): ("names", "attack", "dns_tunneling", "12 random 45-character names an hour", (12, 45, string.ascii_lowercase + string.digits)),
    ("traffic", 9): ("tool", "attack", "tls_fingerprint", "a second TLS program, 4 sessions an hour", (4,)),
    ("traffic", 10): ("larger", "attack", "low_slow_exfiltration", "every upload 2.5 times larger", (2.5,)),
    ("victim", 1): ("beacon", "attack", "c2_beaconing", "exact 60 s beacon", (60, 0, 0)),
    ("victim", 2): ("beacon", "attack", "c2_beaconing", "60 s beacon, timing varies 50% either way", (60, -.5, .5)),
    ("victim", 3): ("names", "attack", "dns_tunneling", "5 random 40-character names an hour", (5, 40, string.ascii_lowercase + string.digits)),
    ("victim", 4): ("beacon", "harmless", "", "monitoring check every 5 minutes", (300, 0, 0)),
    ("victim", 5): ("update", "harmless", "", "TLS software updated in the second hour", ()),
    ("victim", 6): ("backup", "harmless", "", "hourly backups of 3 to 5 MB, also before", ()),
    ("victim", 7): ("pool", "harmless", "", "40 random-looking CDN names, used again and again", ()),
    ("victim", 8): ("downloads", "harmless", "", "5 MB downloads", ()),
    ("victim", 9): ("busier", "harmless", "", "three times more normal traffic", ()),
    ("victim", 10): ("beacon", "harmless", "", "checks at random times, 30 s to 5 minutes", (165, -.8, .8)),
}
SECOND = 43


def cases(seed: int) -> dict:
    return {k: v[:4] for k, v in HARD2.items()} if seed == SECOND else HARD


def second_schedule(seed: int, role: str, pair: int) -> tuple[list[Attempt], list[Attempt]]:
    baseline, test = PROFILES["hard"]
    duration, (case, kind, _, _, how) = baseline + test, HARD2[role, pair]
    rng, other = random.Random(f"second:{seed}:{role}:{pair}"), pair % 10 + 1
    tls: list[Attempt] = []
    dns: list[Attempt] = []
    phase = lambda t: "baseline" if t < baseline else "test"
    add = lambda t, name, up, down, service=0, ciphers="": tls.append(
        Attempt(int(t), phase(t), name, "tls", int(up), int(down), service=service, ciphers=ciphers))
    ask = lambda t, name, behaviour: dns.append(Attempt(int(t), phase(t), behaviour, "dns", name=name + ".example.com"))
    t = rng.uniform(45, 120)
    while t < duration:
        testing = t >= baseline
        new = case == "update" and t >= baseline + 4500
        add(t, "normal", rng.randint(500, 5000) * (how[0] if case == "larger" and testing else 1), rng.randint(2048, 40960),
            ciphers="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" if new else "")
        t += rng.uniform(45, 120) / (3 if case == "busier" and testing else 1)
    if case.startswith("beacon"):
        t = rng.uniform(5, 40)
        while t < duration - 5:
            if case != "beacon-gaps" or rng.random() >= .1:
                add(t, "beacon", rng.randint(400, 900), rng.randint(500, 2000), other)
            t += how[0] * (1 + rng.uniform(how[1], how[2]))
    pool = ["d" + "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(14)) for _ in range(40)]
    for hour in range(duration // 3600):
        start, testing = hour * 3600, hour * 3600 >= baseline
        at = lambda i, n: start + 3600 * (i + rng.uniform(.2, .8)) / n
        if testing and case == "upload":
            [add(at(i, how[0]), case, how[1], 200) for i in range(how[0])]
        if testing and case == "tool":
            [add(at(i, how[0]), case, rng.randint(500, 3000), rng.randint(2048, 9000), other,
                 "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256") for i in range(how[0])]
        if testing and case == "names":
            [ask(at(i, how[0]), "".join(rng.choice(how[2]) for _ in range(how[1])), case) for i in range(how[0])]
        if case == "pool":
            [ask(at(i, 30), rng.choice(pool), case) for i in range(30)]
        if case == "backup":
            [add(start + 600 + 20 * i, case, rng.randint(3_000_000, 5_000_000), 200) for i in range(2)]
        if testing and case == "downloads":
            [add(at(i, 3), case, 700, 5_000_000) for i in range(3)]
    t = rng.uniform(75, 105)
    while t < duration:
        ask(t, rng.choice(("www", "api", "mail", "img")), "normal-dns")
        t += rng.uniform(75, 105)
    return sorted(tls, key=lambda event: event.offset), sorted(dns, key=lambda event: event.offset)


def hard_schedule(seed: int, role: str, pair: int) -> tuple[list[Attempt], list[Attempt]]:
    if seed == SECOND:
        return second_schedule(seed, role, pair)
    baseline, test = PROFILES["hard"]
    duration = baseline + test
    case = HARD[role, pair][0]
    rng = random.Random(f"hard:{seed}:{role}:{pair}")
    tls: list[Attempt] = []
    dns: list[Attempt] = []
    other = pair % 10 + 1

    def add(offset: float, behaviour: str, upload: int, reply: int, service: int = 0, ciphers: str = "") -> None:
        phase = "baseline" if offset < baseline else "test"
        tls.append(Attempt(int(offset), phase, behaviour, "tls", upload, reply, service=service, ciphers=ciphers))

    low, high = (12, 26) if case == "upload-busy" else (45, 120)
    offset = rng.randint(low, high)
    while offset < duration:
        testing = offset >= baseline
        upload = rng.randint(500, 5000) * (3 if case == "upload-slow" and testing else 1)
        ciphers = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" if case == "software-update" and testing else ""
        service = rng.choice((0, other, other % 10 + 1, (other + 1) % 10 + 1)) if case == "many-services" else 0
        add(offset, case if testing and case in ("upload-slow", "software-update") else "normal", upload, rng.randint(2048, 40960), service, ciphers)
        offset += rng.randint(low, high)

    vary = {"beacon-5": 3, "beacon-10": 6, "beacon-20": 12}.get(case, 0)
    if case in ("beacon-5", "beacon-10", "beacon-20", "beacon-new", "beacon-slow", "health-check"):
        step = 300 if case == "beacon-slow" else 60
        offset = baseline if case == "beacon-new" else rng.randint(5, 40)
        while offset < duration:
            add(offset, case, rng.randint(400, 900), rng.randint(500, 2000), other)
            offset += step + (rng.randint(-vary, vary) if vary else 0)

    for hour in range(duration // 3600):
        start = hour * 3600
        testing = start >= baseline
        if testing and case in ("upload-2mb", "upload-split", "upload-busy"):
            count, size = {"upload-2mb": (3, 2_000_000), "upload-split": (10, 600_000),
                           "upload-busy": (3, 5_000_000)}[case]
            for i in range(count):
                add(start + 3600 * (i + rng.uniform(.2, .8)) / count, case, size, 200)
        if case == "backup":
            for i in range(3):
                add(start + 600 + 20 * i, case, 5_000_000, 200)
        if case == "downloads" and testing:
            for i in range(3):
                add(start + 3600 * (i + rng.uniform(.2, .8)) / 3, case, 700, 5_000_000)
        if testing and case == "ja3-few":
            for i in range(5):
                add(start + 3600 * (i + rng.uniform(.2, .8)) / 5, case, rng.randint(500, 3000),
                    rng.randint(2048, 9000), ciphers="TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")
        names = {"dns-short": (40, 20), "dns-slow": (12, 35), "dns-strong": (40, 35), "cdn-names": (40, 32)}.get(case)
        if names and (testing or case == "cdn-names"):
            count, length = names
            for i in range(count):
                label = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(length))
                moment = int(start + 3600 * (i + rng.uniform(.1, .9)) / count)
                dns.append(Attempt(moment, "test" if testing else "baseline", case, "dns",
                                   name=label + ".example.com"))

    offset = rng.randint(75, 105)
    while offset < duration:
        name = rng.choice(("www", "api", "mail", "img")) + ".example.com"
        dns.append(Attempt(offset, "baseline" if offset < baseline else "test", "normal-dns", "dns", name=name))
        offset += rng.randint(75, 105)
    return sorted(tls, key=lambda event: event.offset), sorted(dns, key=lambda event: event.offset)


def schedule(profile: str, seed: int, role: str, pair: int) -> tuple[list[Attempt], list[Attempt]]:
    if profile == "hard":
        return hard_schedule(seed, role, pair)
    baseline, test = PROFILES[profile]
    duration = baseline + test
    rng = random.Random(f"{seed}:{role}:{pair}")
    tls: list[Attempt] = []
    dns: list[Attempt] = []

    def phase(offset: int) -> str:
        return "baseline" if offset < baseline else "test"

    offset = 0 if role == "traffic" and pair == 1 else rng.randint(30, 90)
    while offset < duration:
        current = phase(offset)
        behaviour = "periodic" if role == "traffic" and pair == 1 else "normal"
        upload = rng.randint(500, 5000)
        if role == "traffic" and current == "test":
            if pair == 3:
                behaviour = "cipher-change"
            elif pair == 5:
                behaviour = "large-upload"
                upload *= 10
        tls.append(Attempt(offset, current, behaviour, "tls", upload, rng.randint(2048, 40960)))
        offset += 60 if role == "traffic" and pair == 1 else rng.randint(30, 90)

    if role == "traffic" and pair == 2:
        for numerator in (1, 5, 9):
            tls.append(Attempt(baseline + test * numerator // 10, "test",
                               "bulk-upload", "tls", 5 * 1024 * 1024, 200))

    offset = rng.randint(75, 105)
    while offset < duration:
        name = rng.choice(("www", "api", "mail", "img")) + ".example.com"
        dns.append(Attempt(offset, phase(offset), "normal-dns", "dns", name=name))
        offset += rng.randint(75, 105)

    if role == "traffic" and pair == 4:
        used: set[str] = set()
        while len(used) < 40:
            label = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(35))
            if label in used:
                continue
            used.add(label)
            offset = baseline + test * len(used) // 41
            dns.append(Attempt(offset, "test", "long-dns-label", "dns",
                               name=label + ".example.com"))
    return sorted(tls, key=lambda event: event.offset), sorted(dns, key=lambda event: event.offset)


def labels(profile: str, role: str, pairs: int, seed: int, start: int) -> dict:
    baseline, test = PROFILES[profile]

    def timestamp(value: int) -> str:
        return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).isoformat()

    phases = {
        "baseline": {"start": timestamp(start), "end": timestamp(start + baseline)},
        "test": {"start": timestamp(start + baseline), "end": timestamp(start + baseline + test)},
    }
    prefix = "traffic_gen" if role == "traffic" else "victim_gen"
    records = []
    for pair in range(1, pairs + 1):
        if profile == "hard":
            events = [event for stream in hard_schedule(seed, role, pair) for event in stream]
            records += [{"container": f"{prefix}_{pair}", "phase": phase, "behaviour": behaviour, **phases[phase]}
                        for phase, behaviour in sorted({(event.phase, event.behaviour) for event in events})]
            continue
        for phase in ("baseline", "test"):
            behaviours = {"normal", "normal-dns"}
            if role == "traffic" and pair == 1:
                behaviours.remove("normal")
                behaviours.add("periodic")
            elif role == "traffic" and phase == "test":
                special = {2: "bulk-upload", 3: "cipher-change", 4: "long-dns-label",
                           5: "large-upload"}.get(pair)
                if special:
                    if pair in (3, 5):
                        behaviours.remove("normal")
                    behaviours.add(special)
            for behaviour in sorted(behaviours):
                records.append({"container": f"{prefix}_{pair}", "phase": phase,
                                "behaviour": behaviour, **phases[phase]})
    if profile == "hard":
        cases = [{"container": f"{owner}_gen_{pair}", "case": case, "kind": kind, "expected": expected, "detail": detail}
                 for (owner, pair), (case, kind, expected, detail) in HARD.items()]
        return {"role": role, "profile": profile, "seed": seed, "phases": phases, "labels": records, "cases": cases}
    return {"role": role, "profile": profile, "seed": seed, "phases": phases, "labels": records}
