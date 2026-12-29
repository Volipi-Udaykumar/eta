from eta_report import outcome, render


def snapshot(state="suspected", decision="open", ai=None):
    check = {"title": "Beacon", "state": state, "why": "60 connections", "benign": ["Health check"], "next": "Look",
             "attack": "T1071", "reasons": []}
    keys = ("tls", "up", "down", "largest", "vary", "dests", "ja3", "dns", "names", "longest")
    now = "2026-12-29T07:30:00+00:00"
    return {"host": {"name": "<img src=x>", "ip": "172.20.0.2", "compare": {k: [1, None, 2] for k in keys}, "usual_hours": 1,
                     "tls": 1, "ja3": 1, "ja3s": 1, "sni": 1, "dns": 0, "dns_reply": 0, "untrusted": 0, "places": []},
            "checks": [check], "start": now, "end": now, "made_at": now, "version": 1, "assessment": ai, "sessions": [],
            "more_sessions": 0, "synced_at": None, "versions": {"checks": 1},
            "alerts": [{"title": "Beacon", "level": 2, "status": decision, "note": "<script>", "made_at": None,
                        "first": now, "last": now, "in_period": True}]}


def test_outcome_never_claims_more_than_the_evidence():
    assert "not confirmed" in outcome(snapshot())
    assert "does not prove" in outcome(snapshot(state="clear"))
    assert "not enough data" in outcome(snapshot(state="no_data"))
    assert "analyst confirmed" in outcome(snapshot(decision="confirmed"))


def test_report_escapes_text_and_shows_missing_parts():
    page = render(snapshot())
    assert "<script" not in page and "<img" not in page
    assert "Not run." in page and "Not requested." in page
    assert "Failed on" in render(snapshot(ai={"status": "failed", "at": "2026-12-29T07:30:00+00:00", "error": "no model"}))
