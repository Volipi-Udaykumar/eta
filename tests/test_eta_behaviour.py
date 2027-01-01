import hashlib, random, re, sqlite3, string
from datetime import datetime, timedelta, timezone

import pytest

from eta_behaviour import random_part, review, rhythm, settle
from eta_dashboard import Data, measure, unchanged
from eta_engine import MetadataRecord

START = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
PRINT = lambda name: hashlib.md5(name.encode()).hexdigest()
AT = lambda s: START + timedelta(seconds=s)


def tls(s, up=2000, down=9000, dst="10.0.1.254", port=443, ja3="usual"):
    return MetadataRecord(record_id=f"{s}{dst}{port}{ja3}{up}", src_ip="172.20.0.2", dst_ip=dst, dst_port=port, protocol="TLS_1_3",
                          application="ssl", started_at=AT(s), ended_at=AT(s + .5), tx_bytes=up, rx_bytes=down, ja3_hash=PRINT(ja3))


def dns(s, name):
    return MetadataRecord(record_id=f"{s}{name}", src_ip="172.20.0.2", dst_ip="10.0.1.9", dst_port=53, protocol="17", application="dns",
                          started_at=AT(s), ended_at=AT(s + .01), tx_bytes=80, rx_bytes=90, dns_query_name=name, dns_reply_code="0")


def look(records):
    return review([r for r in records if r.started_at >= START], [r for r in records if r.started_at < START], START)


def everyday(seed=1, hours=10, more=1):
    """Random arrivals and uneven sizes to three places."""
    rng, out, t = random.Random(seed), [], -hours * 3600
    while t < 3600:
        out.append(tls(round(t, 3), int(min(rng.lognormvariate(7.6, .8), 200_000)), 9000, f"10.0.1.{rng.randint(1, 3)}"))
        t += rng.expovariate((more if t >= 0 else 1) / 70)
    return out


def label(rng, n, letters=string.ascii_lowercase + string.digits):
    return "".join(rng.choice(letters) for _ in range(n))


def beacon(every, low, high, hours=6, lost=0.0, seed=2):
    rng, t, out = random.Random(seed), -hours * 3600.0, []
    while t < 3590:
        if rng.random() >= lost:
            out.append(tls(round(t, 3), rng.randint(300, 900), rng.randint(300, 900), "10.0.9.9"))
        t += every * (1 + rng.uniform(low, high))
    return out


@pytest.mark.parametrize("how", [(60, -.2, .2), (90, -.2, 0), (300, 0, 0), (600, -.1, .1), (60, -.03, .03, 6, .06)])
def test_uneven_slow_or_incomplete_beacons_are_found(how):
    why, used = look(everyday() + beacon(*how)).found["c2_beaconing"]
    every = float(re.search(r"one every (\d+) s", why)[1])
    assert abs(every / (how[0] * (1 + (how[1] + how[2]) / 2)) - 1) < .1
    assert all(r.dst_ip == "10.0.9.9" and r.started_at >= START for r in used)


@pytest.mark.parametrize("records", [everyday(), everyday(more=3), everyday() + beacon(165, -.8, .8), beacon(60, 0, 0, hours=0)])
def test_ordinary_or_too_short_traffic_is_not_a_beacon(records):
    assert "c2_beaconing" not in look(records).found


def test_rhythm_needs_enough_gaps():
    assert rhythm(AT(60 * i) for i in range(30)) is None and rhythm(AT(60 * i) for i in range(31))


def test_small_uploads_are_added_up_but_a_usual_backup_is_not_new():
    pieces = [tls(300 * i + 7, 300_000, 5000, "10.0.8.8") for i in range(8)]
    assert "2.4 MB" in look(everyday() + pieces).found["data_exfiltration"][0]
    backup = [tls(h * 3600 + 600, 5_000_000, 90_000, "10.0.8.8") for h in range(-10, 1)]
    seen = look(everyday() + backup)
    assert "data_exfiltration" not in seen.found and backup[-1].record_id in seen.usual["data_exfiltration"][1]
    larger = look(everyday() + backup + [tls(1900, 20_000_000, 90_000, "10.0.8.8")])
    assert "data_exfiltration" in larger.found  # much more than the usual backup


def test_a_few_earlier_attack_hours_do_not_make_an_upload_usual():
    attack = [tls(h * 3600 + 600, 5_000_000, 90_000, "10.0.8.8") for h in range(-3, 1)]
    assert "data_exfiltration" not in look(everyday() + attack).usual


def test_more_sessions_are_usual_and_larger_sessions_are_not():
    assert "low_slow_exfiltration" in look(everyday(more=3)).usual
    larger = [r if r.started_at < START else r.model_copy(update={"tx_bytes": r.tx_bytes * 4}) for r in everyday()]
    assert "low_slow_exfiltration" in look(larger).found


@pytest.mark.parametrize("text,wanted", [
    ("k3j9x2m7q1z8w4v6", True), ("9f8a7b6c5d4e3f2a1b0c9d8e", True), ("ab2c3dq4rs5tuv.wx6yz7ghj8kmnp", True),
    ("www", False), ("static-content-2024", False), ("login-prod-eu1", False), ("internationalization", False), ("aaaaaaaaaaaa1111", False)])
def test_random_names(text, wanted):
    assert bool(random_part(text)) is wanted


def test_slow_dns_tunnel_and_usual_cdn_names():
    rng = random.Random(3)
    slow = [dns(h * 3600 + 250 * i, label(rng, 35) + ".example.com") for h in (-1, 0) for i in range(12)]
    why, used = look(everyday() + slow).found["dns_tunneling"]
    assert "24 different" in why and len(used) == 12
    cdn = [dns(h * 3600 + 80 * i, label(rng, 32) + ".example.com") for h in range(-10, 1) for i in range(40)]
    seen = look(everyday() + cdn)
    assert "dns_tunneling" in seen.usual and "dns_tunneling" not in seen.found
    both = look(everyday() + cdn + [dns(10 * i, label(rng, 40) + ".badsite.net") for i in range(30)])
    assert "dns_tunneling" in both.found and "dns_tunneling" not in both.usual


def test_same_names_again_are_not_a_tunnel():
    rng = random.Random(4)
    pool = [label(rng, 14) + ".cloudfront.net" for _ in range(40)]
    names = [dns(h * 3600 + 100 * i, rng.choice(pool)) for h in range(-10, 1) for i in range(30)]
    assert "dns_tunneling" not in look(everyday() + names).found


def test_update_and_second_tls_program():
    changed = [r if r.started_at < AT(600) else r.model_copy(update={"ja3_hash": PRINT("new")}) for r in everyday()]
    assert "tls_fingerprint" in look(changed).usual
    second = everyday() + [tls(700 * i + 100, ja3="other", dst="10.0.7.7") for i in range(4)]
    seen = look(second)
    assert "tls_fingerprint" in seen.found and "tls_fingerprint" not in seen.usual
    # moving to a new destination at the same time is not an ordinary update
    moved = [r if r.started_at < AT(600) else r.model_copy(update={"ja3_hash": PRINT("new"), "dst_ip": "10.0.7.7"}) for r in everyday()]
    assert "tls_fingerprint" not in look(moved).usual


def test_new_certificate_issuer_is_never_explained_away():
    changed = [r if r.started_at < AT(600) else r.model_copy(update={"ja3_hash": PRINT("new")}) for r in everyday()]
    item = {"observed": {"issuer_changes": ["x"]}, "supporting_evidence_ids": {"current": []}}
    assert settle("tls_fingerprint", [item], {}, look(changed))[0] == [item]


def test_no_history_gives_no_opinion():
    now = [tls(60 * i, 900_000, 100) for i in range(30)]
    seen = review(now, [], START)
    assert not seen.usual and not seen.found


def test_flow_marked_harmless_stays_quiet_until_it_changes(tmp_path):
    path = tmp_path / "eta.sqlite3"
    sqlite3.connect(path).close()
    data = Data(str(path))
    flow = lambda dst: ('{"dst": "%s", "port": 443, "from": "2026-01-01T00:00:00+00:00", "until": "2026-01-01T00:30:00+00:00"}' % dst)

    def hit(hour, every, dst="10.0.1.254"):
        with data.memory() as db:
            db.execute("INSERT INTO hits VALUES (?,?,?,?,?,?)", ("172.21.0.5", "c2_beaconing", f"2026-01-01T{hour:02}:00:00+00:00",
                                                                f"60 connections, one every {every} s.", flow(dst), 24))
    hit(1, 60)
    first = data.alerts()[0]
    data.decide({"ip": first["ip"], "id": first["id"], "best": first["best"], "status": "harmless", "note": "monitoring"})
    hit(5, 61), hit(9, 90), hit(13, 60, "10.0.9.9")
    found = {(a["best"][11:13], a["status"]) for a in data.alerts()}
    assert found == {("01", "harmless"), ("05", "harmless"), ("09", "open"), ("13", "open")}
    assert "monitoring" in next(a["note"] for a in data.alerts() if a["best"][11:13] == "05")
    data.decide({"ip": first["ip"], "id": first["id"], "best": first["best"], "status": "open", "note": ""})
    assert {a["status"] for a in data.alerts()} == {"open"}


def test_accepted_uploads_may_not_grow():
    assert measure("data_exfiltration", "One session uploaded 5.0 MB. Normal") == 5e6 and measure("tls_fingerprint", "x 5.0 MB") is None
    assert unchanged("data_exfiltration", 7e6, 5e6) and not unchanged("data_exfiltration", 8e6, 5e6)


def test_second_pattern_is_fixed_and_fits_the_lab():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from pair_tls_profiles import HARD, HARD2, PROFILES, cases, schedule
    assert cases(42) is HARD and set(cases(43)) == set(HARD)
    for role, pair in HARD2:
        a, b = schedule("hard", 43, role, pair), schedule("hard", 43, role, pair)
        assert a == b
        assert all(0 <= e.offset < sum(PROFILES["hard"]) for part in a for e in part)
        assert all(0 <= e.service <= 10 and e.upload <= 5_000_000 for e in a[0]) and all(len(e.name.split(".")[0]) <= 63 for e in a[1])
