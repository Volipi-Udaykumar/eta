import copy
import json
import ssl
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

import pytest

from eta_dashboard import handler
from eta_precryption import Precryption, UNAVAILABLE, WARNING
from eta_report import render
from test_eta_report import snapshot


class Clock:
    def __init__(self):
        self.value = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.listeners = []

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += timedelta(seconds=seconds)
        for listener in self.listeners:
            listener()


class Timer:
    def __init__(self, delay, callback):
        self.delay, self.callback, self.daemon = delay, callback, False

    def start(self):
        pass

    def cancel(self):
        pass


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    directory = tmp_path_factory.mktemp("fake-fm-ca")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


@pytest.fixture
def fake_fm(certificate):
    clock = Clock()
    session = {"id": "session-1", "name": "lab", "precryption": {"enabled": False, "policy_id": None},
               "other": {"settings": [1, "preserve"]}}
    state = {"session": session, "policy": None, "expires": None, "deploy_failures": 0,
             "wrong_readback": False, "wrong_policy": False, "deploys": 0, "calls": []}

    def independent_expiry():
        if state["expires"] and clock.value >= datetime.fromisoformat(state["expires"]):
            state["session"]["precryption"]["enabled"] = False

    clock.listeners.append(independent_expiry)

    class FakeHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def response(self, status, value):
            data = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def request(self):
            if self.headers.get("Authorization") != "Bearer test-secret-token":
                self.response(401, {})
                return
            state["calls"].append((self.command, self.path))
            size = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(size)) if size else None
            if self.command == "GET" and self.path == "/session":
                result = copy.deepcopy(state["session"])
                if state["wrong_readback"] and result["precryption"]["enabled"]:
                    result["other"]["settings"] = ["changed"]
                    state["wrong_readback"] = False
                return self.response(200, result)
            if self.command == "PUT" and self.path == "/session":
                state["session"] = data
                return self.response(200, {})
            if self.command == "POST" and self.path == "/policy":
                if not isinstance(data, dict):
                    return self.response(400, {})
                state["policy"], state["expires"] = data["rule"], data["expires"]
                return self.response(200, {"id": "policy-1"})
            if self.command == "GET" and self.path == "/policy":
                return self.response(200, {} if state["wrong_policy"] else state["policy"])
            if self.command == "POST" and self.path == "/deploy":
                state["deploys"] += 1
                if state["deploy_failures"]:
                    state["deploy_failures"] -= 1
                    return self.response(500, {})
                return self.response(200, {})
            self.response(404, {})

        do_GET = request
        do_POST = request
        do_PUT = request

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*map(str, certificate))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state, clock, server.server_port, certificate[0]
    server.shutdown()
    server.server_close()
    thread.join()


class FakeAdapter:
    """Test-only HTTPS client for the loopback fake; this is not an FM contract."""
    independent_expiry = True

    def __init__(self, port, cert):
        self.url = f"https://127.0.0.1:{port}"
        context = ssl.create_default_context(cafile=str(cert))
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = Request(self.url + path, data=data, method=method,
                          headers={"Authorization": "Bearer test-secret-token",
                                   "Content-Type": "application/json"})
        with self.opener.open(request, timeout=3) as response:
            return json.load(response)

    def get_session(self, session_id):
        return self.request("GET", "/session")

    def put_session(self, session_id, value):
        self.request("PUT", "/session", value)

    def create_policy(self, rule, expires):
        return self.request("POST", "/policy", {"rule": rule, "expires": expires})["id"]

    def get_policy(self, policy_id):
        return self.request("GET", "/policy")

    def deploy(self, session_id):
        self.request("POST", "/deploy", {})


@pytest.fixture
def setup(tmp_path, fake_fm, monkeypatch):
    state, clock, port, cert = fake_fm
    for key, value in {"ETA_PRECRYPTION": "lab", "FM_URL": f"https://127.0.0.1:{port}",
                       "FM_TOKEN": "test-secret-token", "FM_CA_FILE": str(cert),
                       "FM_SESSION_ID": "session-1", "FM_SOURCE_IP": "192.0.2.1"}.items():
        monkeypatch.setenv(key, value)
    alert = {"ip": "192.0.2.1", "id": "c2_beaconing", "best": "2026-01-01T00:00:00+00:00",
             "hygiene": False, "status": "open",
             "flow": {"dst": "192.0.2.2", "port": 443, "transport": "TCP", "tcp_verified": True}}
    body = {"ip": alert["ip"], "id": alert["id"], "best": alert["best"], "actor": "Analyst",
            "reason": "Investigate the alert", "confirmed": True,
            "flow": {"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "dst_port": 443, "protocol": "TCP"}}
    adapter = FakeAdapter(port, cert)
    service = Precryption(tmp_path / "findings.sqlite3", lambda: [alert], adapter, clock, Timer)
    return service, state, clock, alert, body, adapter


def test_off_and_real_control_disabled(setup, monkeypatch):
    service, state, _, _, body, _ = setup
    monkeypatch.delenv("ETA_PRECRYPTION")
    assert "off" in service.available()
    with pytest.raises(RuntimeError, match="off"):
        service.start(body)
    assert not state["calls"]
    monkeypatch.setenv("ETA_PRECRYPTION", "lab")
    service.adapter = None
    assert service.available() == UNAVAILABLE
    with pytest.raises(RuntimeError, match="disabled"):
        service.start(body)
    assert not state["calls"]


@pytest.mark.parametrize("name", ["ma", "MAS-AMX"])
def test_forbidden_session(setup, name):
    service, state, _, _, body, _ = setup
    state["session"]["name"] = name
    with pytest.raises(RuntimeError, match="forbidden"):
        service.start(body)
    assert all(method == "GET" for method, _ in state["calls"])


def test_masked_session_changes_nothing(setup):
    service, state, _, _, body, _ = setup
    state["session"]["other"]["settings"] = ["****"]
    with pytest.raises(RuntimeError, match="masked"):
        service.start(body)
    assert state["calls"] == [("GET", "/session")]


@pytest.mark.parametrize("bad", ["empty", "wrong", "weakness", "resolved", "udp", "unverified"])
def test_rejects_bad_alerts_and_rules(setup, bad):
    service, state, _, alert, body, _ = setup
    if bad == "empty":
        alert["flow"]["dst"] = ""
    elif bad == "wrong":
        body["id"] = "other"
    elif bad == "weakness":
        alert["hygiene"] = True
    elif bad == "resolved":
        alert["status"] = "confirmed"
    elif bad == "udp":
        alert["flow"]["transport"] = "UDP"
    else:
        alert["flow"]["tcp_verified"] = False
    with pytest.raises(RuntimeError):
        service.start(body)
    assert not state["calls"]


@pytest.mark.parametrize(("change", "reason"), [
    ("source", "allowed TCP source flow"),
    ("resolved", "unresolved suspected alerts"),
    ("incomplete", "incomplete flow"),
])
def test_alert_disabled_reason(setup, change, reason):
    service, state, _, alert, _, _ = setup
    assert service.alert_reason(alert) is None
    if change == "source":
        alert["ip"] = "192.0.2.3"
    elif change == "resolved":
        alert["status"] = "confirmed"
    else:
        alert["flow"]["dst"] = ""
    disabled_reason = service.alert_reason(alert)
    assert disabled_reason is not None and reason in disabled_reason
    assert not state["calls"]


@pytest.mark.parametrize("headers", [
    {"Origin": "http://attacker.invalid", "Content-Type": "application/json"},
    {"Origin": "http://localhost", "Host": "attacker.invalid", "Content-Type": "application/json"},
])
def test_wrong_origin_and_host_rejected(setup, headers):
    service, _, _, _, body, _ = setup
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(type("Data", (), {"precryption": service})(), 0))
    port = server.server_port
    server.RequestHandlerClass = handler(type("Data", (), {"precryption": service})(), port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = Request(f"http://127.0.0.1:{port}/api/precryption/start", json.dumps(body).encode(), headers)
        with pytest.raises(HTTPError) as error:
            build_opener(ProxyHandler({})).open(req, timeout=3)
        assert error.value.code == 403
        assert service.current() is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("failure", ["deploy", "readback", "policy"])
def test_failure_disables_and_verifies(setup, failure):
    service, state, _, _, body, _ = setup
    if failure == "deploy":
        state["deploy_failures"] = 1
    elif failure == "readback":
        state["wrong_readback"] = True
    else:
        state["wrong_policy"] = True
    with pytest.raises(RuntimeError):
        service.start(body)
    assert state["session"]["precryption"]["enabled"] is False
    assert state["deploys"] == 2
    assert service.current() is None
    assert service.for_host(body["ip"])[0]["state"] == "failed"


def test_deadline_and_independent_expiry(setup):
    service, state, clock, _, body, _ = setup
    row = service.start(body)
    assert row["state"] == "active"
    assert datetime.fromisoformat(row["expires_at"]) - clock() == timedelta(minutes=5)
    assert state["session"]["other"] == {"settings": [1, "preserve"]}
    clock.advance(300)
    assert state["session"]["precryption"]["enabled"] is False
    service.expire()
    assert service.for_host(body["ip"])[0]["state"] == "expired"
    assert not any("clear" in path for _, path in state["calls"])


def test_restart_recovers_expired_collection(setup):
    service, state, clock, alert, body, adapter = setup
    service.start(body)
    clock.advance(301)
    restarted = Precryption(service.database, lambda: [alert], adapter, clock, Timer)
    restarted.recover()
    assert state["session"]["precryption"]["enabled"] is False
    assert restarted.for_host(body["ip"])[0]["state"] == "expired"


def test_restart_reschedules_unexpired_collection(setup):
    service, state, clock, alert, body, adapter = setup
    service.start(body)
    clock.advance(60)
    restarted = Precryption(service.database, lambda: [alert], adapter, clock, Timer)
    restarted.recover()
    assert isinstance(restarted.alarm, Timer)
    assert restarted.alarm.delay == 240
    assert state["session"]["precryption"]["enabled"] is True
    clock.advance(240)
    assert state["session"]["precryption"]["enabled"] is False
    restarted.expire()
    assert restarted.for_host(body["ip"])[0]["state"] == "expired"


def test_independent_expiry_is_mandatory(setup):
    service, state, _, _, body, adapter = setup
    adapter.independent_expiry = False
    assert "independent expiry" in service.available()
    with pytest.raises(RuntimeError, match="independent expiry"):
        service.start(body)
    assert not state["calls"]


def test_stop_failure_blocks_new_collection(setup):
    service, state, _, _, body, _ = setup
    service.start(body)
    state["deploy_failures"] = 1
    with pytest.raises(RuntimeError, match="Urgent"):
        service.stop()
    assert service.current()["state"] == "stop_failed"
    assert "attention" in service.available()
    assert "Urgent" in render({**snapshot(), "precryption": service.for_host(body["ip"])})


def test_two_starts_at_once(setup):
    service, state, clock, alert, body, adapter = setup
    other = Precryption(service.database, lambda: [alert], adapter, clock, Timer)
    barrier = threading.Barrier(2)
    results = []

    def start(instance):
        barrier.wait()
        try:
            instance.start(body)
            results.append("started")
        except RuntimeError:
            results.append("rejected")

    threads = [threading.Thread(target=start, args=(instance,)) for instance in (service, other)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert sorted(results) == ["rejected", "started"]
    assert state["session"]["precryption"]["enabled"] is True


def test_token_not_saved_or_returned(setup, capsys):
    service, _, _, _, body, _ = setup
    result = service.start(body)
    service.stop()
    assert "test-secret-token" not in json.dumps(result)
    assert "test-secret-token" not in json.dumps(service.for_host(body["ip"]))
    with open(service.database, "rb") as database:
        assert b"test-secret-token" not in database.read()
    assert "test-secret-token" not in str(capsys.readouterr())
    assert WARNING == "Lab only. Data from other connections on this VM may also be captured."


def test_tls_verification_is_required(fake_fm, tmp_path):
    _, _, port, _ = fake_fm
    other_key = tmp_path / "other.key"
    other_cert = tmp_path / "other.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=other", "-keyout", str(other_key), "-out", str(other_cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with pytest.raises(URLError):
        FakeAdapter(port, other_cert).get_session("session-1")


def test_failed_stop_is_tried_again_until_it_works(setup):
    service, state, _, _, body, _ = setup
    service.start(body)
    state["deploy_failures"] = 2
    with pytest.raises(RuntimeError, match="Urgent"):
        service.stop()
    service.expire()
    assert service.current()["state"] == "stop_failed" and service.alarm.delay == 30
    service.expire()
    assert service.current() is None and service.for_host(body["ip"])[0]["state"] == "expired"
    assert state["session"]["precryption"]["enabled"] is False


def test_restart_retries_a_failed_stop(setup):
    service, state, clock, alert, body, adapter = setup
    service.start(body)
    state["deploy_failures"] = 1
    with pytest.raises(RuntimeError, match="Urgent"):
        service.stop()
    restarted = Precryption(service.database, lambda: [alert], adapter, clock, Timer)
    restarted.recover()
    assert restarted.current() is None and state["session"]["precryption"]["enabled"] is False


@pytest.mark.parametrize("fields,wanted", [
    ({"protocol": "6", "application": "https", "tcp_flags": "27"}, True),  # how AMX sends TLS; stored as HTTPS
    ({"protocol": "TLS_1_3", "application": "https", "tcp_flags": "31"}, True),
    ({"protocol": "TLS_1_3", "application": "https"}, False),  # nothing proves TCP
    ({"protocol": "17", "application": "quic"}, False),
    ({"protocol": "17", "application": "dns", "application_id": "32"}, False)])
def test_tls_records_from_amx_count_as_tcp(fields, wanted):
    from eta_dashboard import over_tcp
    from eta_engine import MetadataRecord
    at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    record = MetadataRecord(record_id="r", src_ip="192.0.2.1", dst_ip="192.0.2.2", dst_port=443, started_at=at,
                            ended_at=at + timedelta(seconds=1), tx_bytes=1, rx_bytes=1, **fields)
    assert over_tcp(record) is wanted
