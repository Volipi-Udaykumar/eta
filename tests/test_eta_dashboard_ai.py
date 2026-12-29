import pytest

from eta_dashboard import wrong_claims


def host(*found, new=()):
    names = ("c2_beaconing", "data_exfiltration", "low_slow_exfiltration", "dns_tunneling", "tls_fingerprint")
    return {"checks": [{"id": n, "state": "suspected" if n in found else "clear"} for n in names], "new_places": list(new)}


# Real mistakes made by llama3.1 on 30 Dec 2026 for a host with only a beacon finding.
@pytest.mark.parametrize("text", [
    "traffic_gen_1 has beacon-like connections, with 60 connections every 60 seconds.",
    "The host's upload and download activity are also unusual, but the causes for these anomalies are unknown.",
    "Unusually large upload", "Slow, steady data upload",
    "The approval for the new destination 10.0.1.254:18201 is unknown."])
def test_real_mistakes_are_caught(text):
    assert wrong_claims(text, host("c2_beaconing")) == [text]


@pytest.mark.parametrize("text", [
    "60 connections, one every 60 s.", "Beacon-like regular connections were measured.",
    "No unusually large upload was found.", "Timing varies only 0.4%, below the 5% limit.",
    "The asset role is unknown.", "Check the process that opened the connections."])
def test_correct_statements_stay(text):
    assert wrong_claims(text, host("c2_beaconing")) == []


def test_true_claims_stay():
    assert wrong_claims("An unusually large upload was measured.", host("data_exfiltration")) == []
    assert wrong_claims("It contacted a new destination.", host("c2_beaconing", new=["10.0.0.1:443"])) == []
    assert wrong_claims("This looks like beacon traffic.", host("data_exfiltration"))
