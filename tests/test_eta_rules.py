from datetime import datetime, timedelta, timezone

import pytest

import eta_playbooks as library
from eta_dashboard import PRIORITY, TITLES, wrong_claims
from eta_engine import MetadataRecord
from eta_rules import RULES, evaluate_rules, support, version, weak_cipher

START = datetime(2026, 1, 2, 10, tzinfo=timezone.utc)
count = iter(range(10**6))


def rec(minute=0, **change):
    at = START + timedelta(minutes=minute)
    base = dict(record_id=f"r{next(count)}", src_ip="172.20.0.2", dst_ip="10.0.0.9", dst_port=443, protocol="TLS", application="ssl",
                started_at=at, ended_at=at + timedelta(seconds=1), tx_bytes=1000, rx_bytes=5000, tls_version="TLS_1_3")
    return MetadataRecord(**{**base, **change})


def dns(name, code="0", **change):
    return rec(protocol="17", application="dns", application_id="32", dst_port=53, tls_version=None, dns_query_name=name,
               dns_reply_code=code, **change)


def state(rule, now, past=()):
    return evaluate_rules(list(now), list(past))[rule][0]


@pytest.mark.parametrize("text,wanted", [("TLS_1_3", (1, 3)), ("TLSv1.2", (1, 2)), ("TLS 1.0", (1, 0)), ("SSLv3", (0, 3)), ("tls1.1", (1, 1)), ("?", None), (None, None)])
def test_version(text, wanted):
    assert version(text) == wanted


@pytest.mark.parametrize("text,wanted", [("TLS_RSA_WITH_RC4_128_SHA", True), ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", True), ("0x000a", True), ("DES-CBC3-SHA", True),
                                         ("TLS_AES_256_GCM_SHA384", False), ("0x1302", False), ("ECDHE-RSA-AES128-GCM-SHA256", False), ("4866", None), ("", None)])
def test_weak_cipher(text, wanted):
    assert weak_cipher(text) is wanted


def test_normal_traffic_is_quiet_and_missing_fields_are_not_called_clear():
    result = evaluate_rules([rec(i) for i in range(30)] + [dns("www.example.com") for _ in range(30)], [rec(-60 * h) for h in range(1, 8)])
    assert not [r for r in RULES if result[r][0] == "suspected"]
    assert result["weak_cipher"][0] == "no_data" and result["certificate"][0] == "no_data" and result["ja3_diversity"][0] == "no_data"


def test_each_rule_finds_its_case():
    assert state("weak_tls", [rec(tls_version="TLS_1_0")]) == "suspected"
    assert state("weak_cipher", [rec(cipher_suite="TLS_RSA_WITH_RC4_128_MD5")]) == "suspected"
    assert state("plain_http", [rec(protocol="6", application="http", dst_port=80, tls_version=None)]) == "suspected"
    assert state("certificate", [rec(tls_certificate_subject="CN=a", tls_certificate_issuer="CN=a")]) == "suspected"
    assert state("certificate", [rec(tls_certificate_subject="CN=a", tls_certificate_issuer="CN=ca", tls_validity_not_after="2025-01-01 00:00:00")]) == "suspected"
    assert state("certificate", [rec(tls_certificate_subject="CN=a", tls_certificate_issuer="CN=ca", tls_validity_not_after="2027-01-01 00:00:00")]) == "clear"
    assert state("port_mismatch", [rec(dst_port=53)]) == "suspected"
    assert state("port_mismatch", [rec(dst_port=18201), rec(dst_port=8443)]) == "clear"
    assert state("dns_failures", [dns(f"x{i}.example.com", "3") for i in range(15)] + [dns("a.example.com")] * 10) == "suspected"
    assert state("dns_failures", [dns(f"x{i}.example.com", "3") for i in range(5)]) == "clear"


def test_upload_needs_size_and_ratio():
    assert state("upload_ratio", [rec(tx_bytes=120_000_000, rx_bytes=1_000_000) for _ in range(2)]) == "suspected"
    assert state("upload_ratio", [rec(tx_bytes=120_000_000, rx_bytes=60_000_000) for _ in range(2)]) == "clear"
    assert state("upload_ratio", [rec(tx_bytes=9_000_000, rx_bytes=1)]) == "clear"


def test_many_fingerprints_are_compared_with_the_hosts_own_history():
    prints = [rec(i, ja3_hash=f"{i:032x}") for i in range(4)]
    quiet = [rec(-60 * h, ja3_hash="a" * 32) for h in range(1, 8)]
    browser = [rec(-60 * h - i, ja3_hash=f"{h * 100 + i:032x}") for h in range(1, 8) for i in range(6)]
    assert state("ja3_diversity", prints, quiet) == "suspected"
    assert state("ja3_diversity", prints, browser) == "clear"
    assert state("ja3_diversity", prints, quiet[:2]) == "no_data"


def test_support_facts():
    assert "Nearly fixed" in support([rec(i) for i in range(10)], [], [])[0]
    assert support([rec(i) for i in range(10)], [], ["10.0.0.9:443"])[1].startswith("New destination")


def test_every_check_has_a_valid_playbook():
    books, problems = library.load(library.FOLDERS[:1])
    assert not problems and set(RULES) <= set(TITLES)
    for check in TITLES:
        assert library.for_findings([check], books), check
        assert check in PRIORITY


def test_playbooks_have_no_fixed_limits():
    """Limits come from the detector settings. Only names such as TLS 1.2 or 3DES may contain a number."""
    import json
    import re
    for path in library.FOLDERS[0].glob("*.json"):
        book = json.loads(path.read_text())
        text = " ".join(str(book[k]) for k in (*library.TEXT, *library.LISTS))
        assert not re.search(r"\d", re.sub(r"\{\w+\}|TLS 1\.\d|JA3S?|3DES|RC4", "", text)), path.name


def test_playbook_text_follows_the_detector_settings(monkeypatch):
    monkeypatch.setitem(library.LIMITS, "upload_ratio", 25)
    book = next(b for b in library.load(library.FOLDERS[:1])[0] if b["id"] == "PB-EXFIL")
    assert "at least 25 times" in book["when_it_applies"] and "{" not in book["when_it_applies"]


def test_a_playbook_with_an_unknown_setting_is_not_used(tmp_path):
    import json
    book = json.loads((library.FOLDERS[0] / "PB-C2.json").read_text())
    (tmp_path / "a.json").write_text(json.dumps({**book, "meaning": "above {made_up}"}))
    assert library.load([tmp_path]) == ([], ["a.json: unknown setting made_up"])


@pytest.mark.parametrize("question,wanted", [("how do I recognise dns tunneling", "PB-DNS-TUNNEL"), ("is this a port scan", "PB-SCAN"),
                                             ("ja3 changed after an update", "PB-JA3"), ("is it a backup or data theft", "PB-EXFIL"),
                                             ("old deprecated tls", "PB-WEAK-TLS"), ("command and control beacon", "PB-C2")])
def test_search_finds_the_right_playbook(question, wanted):
    assert library.rank(question, library.load(library.FOLDERS[:1])[0])[0]["book"]["id"] == wanted


def test_high_number_claim():
    host = {"checks": [{"id": "c2_beaconing", "state": "suspected"}], "new_places": [], "busier": False}
    text = "The data shows a high number of encrypted callbacks with consistent timing."
    assert wrong_claims(text, host) == [text] and wrong_claims(text, {**host, "busier": True}) == []
