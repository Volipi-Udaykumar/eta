"""Deterministic schedules and labels for the bounded pair lab."""
from __future__ import annotations

import datetime
import random
import string
from dataclasses import dataclass


PROFILES = {"short": (70 * 60, 30 * 60), "long": (375 * 60, 60 * 60),
            "day": (87300, 3600)}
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


def schedule(profile: str, seed: int, role: str, pair: int) -> tuple[list[Attempt], list[Attempt]]:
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
    return {"role": role, "profile": profile, "seed": seed, "phases": phases, "labels": records}
