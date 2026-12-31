import base64, json, os, socket, stat, struct, subprocess, sys, threading, time
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

import eta_uctv_agent as vm
from eta_dashboard import handler, over_tcp
from eta_precryption import LIMIT, OFF, Precryption, hide, readable
from eta_uctv import UctvAgent, vm_of

ROOT = Path(__file__).resolve().parents[1]


class Clock:
    def __init__(self):
        self.value = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.value


class Timer:
    def __init__(self, delay, callback):
        self.delay, self.callback, self.daemon, self.cancelled = delay, callback, False, False

    def start(self):
        pass

    def cancel(self):
        self.cancelled = True


class FakeAgent:
    def __init__(self):
        self.on, self.calls, self.answer, self.broken, self.ident = False, [], None, 0, None

    def problem(self, ip=None):
        return None if not ip or vm_of(ip) else "This host is not a lab container, so it cannot be collected."

    def start(self, rule, seconds, ident):
        self.calls.append(("start", rule, seconds))
        if isinstance(self.answer, Exception):
            self.on = True  # it was turned on, but the answer was lost
            raise self.answer
        if self.answer:
            return self.answer
        self.on, self.ident = True, ident
        return {"mirror": "mirror1", "containers": 5}

    def stop(self, ip):
        self.calls.append(("stop", ip))
        if self.broken:
            self.broken -= 1
            raise RuntimeError("The VM did not answer.")
        self.on = False
        text = b"GET /a HTTP/1.1\r\nCookie: sid=topsecret\r\n\r\npassword=hunter2&x=1"
        return {"ident": self.ident, "counts": {"other_connections_dropped": 3},
                "messages": [{"at": 1.0, "sent": True, "port": 5000, "data": base64.b64encode(text).decode()}]}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("ETA_PRECRYPTION", "lab")
    alert = {"ip": "172.20.0.2", "id": "c2_beaconing", "best": "2026-01-01T00:00:00+00:00", "hygiene": False,
             "status": "open", "flow": {"dst": "10.0.1.254", "port": 18201, "transport": "TCP", "tcp_verified": True}}
    body = {**{k: alert[k] for k in ("ip", "id", "best")}, "actor": "Analyst", "reason": "Check it", "confirmed": True,
            "flow": {"src_ip": "172.20.0.2", "dst_ip": "10.0.1.254", "dst_port": 18201, "protocol": "TCP"}}
    agent, clock = FakeAgent(), Clock()
    make = lambda: Precryption(tmp_path / "findings.sqlite3", lambda: [alert], agent, clock, Timer)
    return make(), agent, clock, alert, body, make


def test_off_by_default(lab, monkeypatch):
    service, agent, _, _, body, _ = lab
    monkeypatch.delenv("ETA_PRECRYPTION")
    assert service.available() == OFF
    with pytest.raises(RuntimeError, match="off"):
        service.start(body)
    assert not agent.calls


def test_start_and_stop_keep_only_masked_content(lab):
    service, agent, _, _, body, _ = lab
    row = service.start(body)
    assert row["state"] == "active" and agent.calls[0][2] == LIMIT == 300
    assert service.available() == "Another collection is still open."
    service.stop()
    done = service.for_host("172.20.0.2")[0]
    assert (done["state"], done["messages"], agent.on, service.current()) == ("completed", 1, False, None)
    text = service.content(done["id"])["messages"][0]["text"]
    assert "GET /a" in text and "x=1" in text
    raw = Path(service.database).read_bytes()
    assert b"topsecret" not in raw and b"hunter2" not in raw
    assert "content" not in done  # reports and the overview never carry the content


@pytest.mark.parametrize("change", [{"confirmed": False}, {"actor": " "}, {"reason": ""}, {"best": "other"},
                                    {"flow": {"src_ip": "172.20.0.2", "dst_ip": "10.0.1.254", "dst_port": 1, "protocol": "TCP"}}])
def test_bad_requests_change_nothing(lab, change):
    service, agent, _, _, body, _ = lab
    with pytest.raises(RuntimeError):
        service.start({**body, **change})
    assert not agent.calls and service.current() is None


@pytest.mark.parametrize("change,flow", [({"hygiene": True}, {}), ({"status": "harmless"}, {}), ({"ip": "10.0.1.254"}, {}),
    ({"ip": "10.115.202.208"}, {}), ({}, {"port": None}), ({}, {"port": 0}), ({}, {"transport": "UDP"}), ({}, {"tcp_verified": False})])
def test_alerts_that_cannot_be_collected(lab, change, flow):
    service, agent, _, alert, body, _ = lab
    alert.update(change)
    alert["flow"].update(flow)
    assert service.alert_reason(alert)
    with pytest.raises(RuntimeError):
        service.start({**body, **{k: alert[k] for k in ("ip", "id", "best")}})
    assert not agent.calls


def test_refused_start_is_recorded_and_frees_the_page(lab):
    service, agent, _, _, body, _ = lab
    agent.answer = {"error": "50 containers are running.", "off": True}
    with pytest.raises(RuntimeError, match="50 containers"):
        service.start(body)
    assert service.current() is None and service.rows()[0]["error"] == "50 containers are running."


def test_lost_answer_is_stopped_first(lab):
    service, agent, _, _, body, _ = lab
    agent.answer = RuntimeError("The VM did not answer in time.")
    with pytest.raises(RuntimeError, match="checking that it is off"):
        service.start(body)
    assert agent.on and service.current()["state"] == "stop_failed" and service.alarm.delay == 0
    service.expire()
    assert not agent.on and service.current() is None and service.rows()[0]["state"] == "failed"
    assert "did not answer" in service.rows()[0]["error"]


def test_content_of_another_collection_is_not_used(lab):
    service, agent, _, _, body, _ = lab
    service.start(body)
    agent.ident = 999
    service.stop()
    assert service.rows()[0]["messages"] == 0


def test_expiry_and_failed_stop_are_retried(lab):
    service, agent, clock, _, body, _ = lab
    service.start(body)
    service.expire()
    assert agent.on  # too early
    clock.value += timedelta(seconds=300)
    agent.broken = 2
    service.expire()
    assert service.current()["state"] == "stop_failed" and service.alarm.delay == 30
    with pytest.raises(RuntimeError, match="Urgent"):
        service.stop()
    service.expire()
    row = service.rows()[0]
    assert (row["state"], row["error"], agent.on) == ("expired", None, False)


@pytest.mark.parametrize("state", ["starting", "active", "stopping", "stop_failed"])
def test_restart_stops_what_was_left_open(lab, state):
    service, agent, clock, _, body, make = lab
    service.start(body)
    service.update(service.current()["id"], state)
    clock.value += timedelta(seconds=301)
    again = make()
    again.recover()
    assert again.alarm.delay == 0
    again.expire()
    assert not agent.on and again.current() is None


def test_two_starts_at_once(lab):
    service, agent, _, _, body, make = lab
    other, gate, results = make(), threading.Barrier(2), []

    def go(which):
        gate.wait()
        try:
            which.start(body)
            results.append("started")
        except RuntimeError:
            results.append("rejected")
    threads = [threading.Thread(target=go, args=(s,)) for s in (service, other)]
    [t.start() for t in threads]
    [t.join(5) for t in threads]
    assert sorted(results) == ["rejected", "started"]


@pytest.mark.parametrize("headers", [{"Origin": "http://attacker.invalid"}, {"Origin": "http://localhost", "Host": "attacker.invalid"}])
def test_other_websites_cannot_press_the_button(lab, headers):
    service, agent, _, _, body, _ = lab
    server = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = server.server_port
    server.RequestHandlerClass = handler(type("Data", (), {"precryption": service})(), port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(HTTPError) as error:
            build_opener(ProxyHandler({})).open(Request(f"http://127.0.0.1:{port}/api/precryption/start",
                json.dumps(body).encode(), {"Content-Type": "application/json", **headers}), timeout=3)
        assert error.value.code == 403 and not agent.calls
    finally:
        server.shutdown()
        server.server_close()


def test_older_table_gets_the_content_column(tmp_path):
    import sqlite3
    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE precryption (id INTEGER PRIMARY KEY, state TEXT NOT NULL, session_id TEXT NOT NULL, alert_ip TEXT, "
                   "alert_id TEXT, alert_best TEXT, dst_ip TEXT, dst_port INTEGER, actor TEXT, reason TEXT, requested_at TEXT, "
                   "started_at TEXT, expires_at TEXT, ended_at TEXT, policy_id TEXT, error TEXT)")
    assert Precryption(path, list, FakeAgent()).rows() == []


@pytest.mark.parametrize("text,gone,stays", [
    ("Authorization: Bearer abc.def\r\nHost: x", "abc", "Host: x"), ("Set-Cookie: a=b1; Path=/\r\n", "b1", "Set-Cookie"),
    ('{"password": "p4ss", "user": "u"}', "p4ss", '"user": "u"'), ("api_key=k9&page=2", "k9", "page=2"),
    ("access_token=zz99", "zz99", "access_token"), ("X-Api-Key: qq77", "qq77", "X-Api-Key")])
def test_secrets_are_hidden(text, gone, stays):
    assert gone not in hide(text) and stays in hide(text)


def test_pieces_are_joined_before_secrets_are_hidden():
    part = lambda at, sent, data: {"at": at, "sent": sent, "port": 1, "data": base64.b64encode(data).decode()}
    out = readable([part(1, True, b"GET / HTTP/1.1\r\nCook"), part(1.1, True, b"ie: s=topsecret\r\n"), part(1.2, False, bytes(range(200)))])
    assert len(out) == 2 and "topsecret" not in out[0]["text"] and "not text" in out[1]["text"]


@pytest.mark.parametrize("ip,where", [("172.20.0.2", "10.0.1.87"), ("172.21.0.9", "10.0.1.254"), ("10.115.202.208", None), ("x", None)])
def test_each_container_belongs_to_one_vm(ip, where):
    assert vm_of(ip) == where


def test_ssh_checks_host_keys():
    command = " ".join(UctvAgent().command("10.0.1.87"))
    assert command.count("StrictHostKeyChecking=yes") == 2 and "StrictHostKeyChecking=no" not in command


@pytest.mark.parametrize("fields,wanted", [
    ({"protocol": "6", "application": "https", "tcp_flags": "27"}, True),  # how AMX sends TLS; stored as HTTPS
    ({"protocol": "TLS_1_3", "application": "https", "tcp_flags": "31"}, True),
    ({"protocol": "TLS_1_3", "application": "https"}, False),  # nothing proves TCP
    ({"protocol": "17", "application": "quic"}, False),
    ({"protocol": "17", "application": "dns", "application_id": "32"}, False)])
def test_tls_records_from_amx_count_as_tcp(fields, wanted):
    from eta_engine import MetadataRecord
    at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    record = MetadataRecord(record_id="r", src_ip="192.0.2.1", dst_ip="192.0.2.2", dst_port=443, started_at=at,
                            ended_at=at + timedelta(seconds=1), tx_bytes=1, rx_bytes=1, **fields)
    assert over_tcp(record) is wanted


# --- the part that runs on the VM ---
def packet(src, dst, sport, dport, data, seq=1, tunnel=4789):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, 24, 512, 0, 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return struct.pack("!II", 0x08000000, 0) + bytes(12) + b"\x08\x00" + ip + tcp


def test_tunnel_packets_are_read_and_joined():
    body = packet("172.20.0.2", "10.0.1.254", 40000, 18201, b"x" * 2600)
    udp = struct.pack("!HHHH", 55014, 4789, 8 + len(body), 0) + body
    part = lambda at, end, more: {"src": "10.0.1.87", "id": 7, "at": at, "more": more, "data": udp[at:end]}
    pieces = vm.Pieces()
    assert pieces.add(part(1480, len(udp), False)) is None  # out of order
    port, tcp = vm.inner(pieces.add(part(0, 1480, True)), 4789)
    assert (port, tcp["src"], tcp["dport"], len(tcp["data"])) == (55014, "172.20.0.2", 18201, 2600)
    for broken in (b"", udp[:20], udp[:60], udp[:-1], os.urandom(200)):
        assert vm.inner(broken, 4789) is None


FAKE = r'''#!PYTHON
import json, os, subprocess, sys
from pathlib import Path
home = Path(os.environ["FAKE"]); path = home / "state.json"; s = json.loads(path.read_text())
name, a = Path(sys.argv[0]).name, sys.argv[1:]; s["calls"].append([name, *a])
save = lambda: path.write_text(json.dumps(s))
if name == "uctvl":
    if a[0] == "mirror-list": print("mirror1")
    elif a[0] == "mirror-show": print("Dst iface        : lo\nTunnel type      : vxlan\nTunnel remote IP : 127.0.0.1\nTunnel dst port  : 4789")
    elif a[0] == "precryption-show":
        print("Precryption : " + ("enabled\nimap: %s, emap: %s app_map:" % tuple(s["on"]) if s["on"] else "disabled"))
    elif a[0] == "app-map-add": s["apps"][a[1]] = Path(a[2]).read_text().strip()
    elif a[0] == "app-map-show": print(s["apps"][a[1]])
    elif a[0] == "app-map-delete": s["apps"].pop(a[1])
    elif a[0] == "map-add": s["maps"][a[1]] = Path(a[2]).read_text()
    elif a[0] == "map-show": print(s["maps"].get(a[1], ""))
    elif a[0] == "map-delete": s["maps"].pop(a[1])
    elif a[0] == "precryption-enable":
        if s["crash"]: s["restarts"] += 1; save(); sys.exit("Error: RPC failure")
        if len(a) < 8 or a[7] not in s["apps"]: save(); print("Error: Invalid name"); sys.exit(0)
        s["on"] = [a[3], a[5]]
    elif a[0] == "precryption-disable":
        if s["stuck"]: save(); print("Error: RPC failure"); sys.exit(0)
        s["on"] = None
elif name == "docker": print("\n".join(["id"] * s["count"]) if a[0] == "ps" else "172.20.0.2 \n172.20.0.3 ")
elif name == "ss": print('UNCONN 0 0 127.0.0.1:%d 0.0.0.0:* users:(("uctvd",pid=1,fd=2))' % s["port"])
elif name == "systemd-run":
    unit = next(x for x in a if x.startswith("--unit=")).split("=")[1]
    s["units"].append(unit)
    if "collect" in unit:
        save(); subprocess.Popen(a[-3:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True); sys.exit()
elif name == "systemctl":
    if a[0] == "show": print(s["restarts"])
    elif a[0] == "is-active": print("active" if a[1].split(".")[0] in s["units"] else "inactive")
    elif a[0] == "stop":
        unit = a[1].split(".")[0]
        s["units"] = [u for u in s["units"] if u != unit]
        if "collect" in unit: subprocess.run(["pkill", "-f", str(home / "run/agent.py") + " collect"])
save()
'''


@pytest.fixture
def box(tmp_path, monkeypatch):
    """The real VM script with stand-ins for uctvl, docker, ss and systemd, and real packets on loopback."""
    if not sys.platform.startswith("linux") or os.geteuid():
        pytest.skip("needs root on Linux")
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("uctvl", "docker", "ss", "systemd-run", "systemctl"):
        (tools / name).write_text(FAKE.replace("PYTHON", sys.executable))
        (tools / name).chmod(0o755)
    state = {"on": None, "maps": {}, "apps": {}, "units": [], "count": 5, "restarts": 0, "crash": False, "stuck": False, "port": 45014, "calls": []}
    (tmp_path / "state.json").write_text(json.dumps(state))
    for key, value in {"PATH": f"{tools}:{os.environ['PATH']}", "FAKE": str(tmp_path), "ETA_PRECRYPTION_SETTLE": "0",
                       "ETA_PRECRYPTION_DIR": str(tmp_path / "run")}.items():
        monkeypatch.setenv(key, value)

    class Box(UctvAgent):
        def problem(self, ip=None):
            return None

        def command(self, address):
            return [sys.executable, "-"]

        def get(self):
            return json.loads((tmp_path / "state.json").read_text())

        def set(self, **values):
            (tmp_path / "state.json").write_text(json.dumps({**self.get(), **values}))
    yield Box()
    subprocess.run(["pkill", "-f", str(tmp_path / "run/agent.py")])


RULE = {"src_ip": "172.20.0.2", "dst_ip": "10.0.1.254", "dst_port": 18201}


def test_whole_collection_on_the_vm(box):
    assert box.start(RULE, 300, 7) == {"mirror": "mirror1", "containers": 5, "apps": "action==passAll,appName==eta-none"}
    s = box.get()
    assert s["on"] == ["eta_i_7", "eta_e_7"] and "eta-precryption-stop" in s["units"]
    assert s["maps"]["eta_i_7"].strip() == "prio==1,action==pass,nw_proto==6,nw_src==10.0.1.254/32,nw_dst==172.20.0.2/32,tp_src==18201"
    assert s["maps"]["eta_e_7"].strip() == "prio==1,action==pass,nw_proto==6,nw_src==172.20.0.2/32,nw_dst==10.0.1.254/32,tp_dst==18201"
    order = [c[:2] for c in s["calls"]]
    units = [c[2] for c in s["calls"] if c[0] == "systemd-run"]
    assert units == ["--unit=eta-precryption-stop", "--unit=eta-precryption-collect"]
    assert max(i for i, c in enumerate(order) if c[0] == "systemd-run") < order.index(["uctvl", "precryption-enable"])
    assert box.start(RULE, 300, 8)["error"].startswith("Another collection")
    agent, kernel = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    agent.bind(("127.0.0.1", 45014))
    to, host = ("127.0.0.1", 4789), "10.0.1.254"
    agent.sendto(packet("172.20.0.2", host, 40000, 18201, b"GET /WANTED HTTP/1.1\r\n"), to)
    agent.sendto(packet("172.20.0.2", host, 40000, 18201, b"GET /WANTED HTTP/1.1\r\n"), to)  # sent twice
    agent.sendto(packet(host, "172.20.0.2", 18201, 40000, b"200 ANSWER"), to)
    agent.sendto(packet("172.20.0.3", host, 40001, 18201, b"UNWANTED other container"), to)
    agent.sendto(packet("172.20.0.2", host, 40002, 18202, b"UNWANTED other port"), to)
    agent.sendto(packet("172.20.0.2", "10.0.1.9", 40003, 18201, b"UNWANTED other server"), to)
    kernel.sendto(packet("172.20.0.2", host, 40000, 18201, b"\x17\x03\x03 still encrypted", 900), to)
    time.sleep(1.5)
    answer = box.stop("172.20.0.2")
    got = [(m["sent"], base64.b64decode(m["data"])) for m in answer["messages"]]
    assert got == [(True, b"GET /WANTED HTTP/1.1\r\n"), (False, b"200 ANSWER")]
    assert answer["ident"] == 7 and answer["counts"]["other_connections_dropped"] == 3
    s = box.get()
    assert s["on"] is None and s["units"] == [] and s["maps"] == s["apps"] == {}
    assert stat.S_IMODE(os.stat(os.environ["ETA_PRECRYPTION_DIR"]).st_mode) == 0o700
    assert b"UNWANTED" not in b"".join(p.read_bytes() for p in Path(os.environ["ETA_PRECRYPTION_DIR"]).iterdir() if p.is_file())


def test_vm_timer_stops_it_without_the_mac(box):
    box.start(RULE, 300, 7)
    run = next(c for c in box.get()["calls"] if c[0] == "systemd-run")
    assert "--on-active=300s" in run and "--property=Restart=on-failure" in run
    assert subprocess.run(run[-3:], capture_output=True).returncode == 0
    assert box.get()["on"] is None
    assert box.stop("172.20.0.2")["ident"] == 7  # the content can still be fetched afterwards


@pytest.mark.parametrize("change,rule,words", [
    ({"count": 41}, {}, "41 containers"), ({}, {"src_ip": "172.20.0.99"}, "No running container"),
    ({"on": ["fm_i", "fm_e"]}, {}, "already on")])
def test_vm_refuses_and_changes_nothing(box, change, rule, words):
    box.set(**change)
    answer = box.start({**RULE, **rule}, 300, 7)
    assert words in answer["error"] and answer["off"] is True
    assert not [c for c in box.get()["calls"] if c[0] == "systemd-run" or c[1] in ("map-add", "precryption-enable", "precryption-disable")]


def test_agent_crash_is_reported_and_left_off(box):
    box.set(crash=True)
    answer = box.start(RULE, 300, 7)
    assert answer["off"] is True and "RPC failure" in answer["error"]
    assert box.get()["units"] == [] and box.get()["maps"] == {}


def test_stop_that_does_not_work_is_never_called_off(box, monkeypatch):
    box.start(RULE, 300, 7)
    box.set(stuck=True)
    monkeypatch.setattr(vm.time, "sleep", lambda s: None)
    times = iter([0, 1, 100, 200])
    monkeypatch.setattr(vm.time, "time", lambda: next(times))
    with pytest.raises(RuntimeError, match="could not be verified as off"):
        vm.turn_off()
    assert "eta-precryption-stop" in box.get()["units"]  # the VM keeps trying
