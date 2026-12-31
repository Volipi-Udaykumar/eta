#!/usr/bin/env python3
"""One bounded collection on one Docker VM. Runs there as root; eta_uctv.py sends it over SSH.

Order matters: the stop timer and the second filter are running before Precryption is turned on, so a
lost connection, a closed laptop or a stopped dashboard cannot leave it on.
"""
import base64, ipaddress, json, os, re, shutil, socket, struct, subprocess, sys, time
from pathlib import Path

HOME = Path(os.environ.get("ETA_PRECRYPTION_DIR", "/run/eta-precryption"))
STOP, COLLECT = "eta-precryption-stop", "eta-precryption-collect"
MOST = 40           # containers: the largest number tested in this lab
KEEP = 1_000_000    # bytes of content kept for one collection
SETTLE = float(os.environ.get("ETA_PRECRYPTION_SETTLE", "8"))


def run(*command):
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


def uctvl(*command):
    done = run(shutil.which("uctvl") or "/usr/lib/uctv/uctvl", *command)
    text = (done.stdout + done.stderr).strip()
    if done.returncode or re.search(r"^Error\b", text, re.M):
        raise RuntimeError(f"uctvl {command[0]}: {text[-200:] or 'failed'}")
    return text


def mirrors():
    names = uctvl("mirror-list").split()
    if any(not re.fullmatch(r"[\w.-]+", n) for n in names):
        raise RuntimeError("The mirror list could not be read.")
    return names


def is_on(mirror):
    found = re.search(r"Precryption\s*:\s*(enabled|disabled)", uctvl("precryption-show", mirror))
    if not found:
        raise RuntimeError("The Precryption state could not be read.")
    return found[1] == "enabled"


def restarts():
    return run("systemctl", "show", "uctv.service", "-p", "NRestarts", "--value").stdout.strip()


def containers():
    ids = run("docker", "ps", "-q").stdout.split()
    if not ids:
        return 0, []
    done = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", *ids)
    return len(ids), done.stdout.split()


def active(unit):
    return run("systemctl", "is-active", unit).stdout.strip() in ("active", "activating")


def turn_off():
    """Turn it off and prove it. Waits, because the agent needs a moment after a restart."""
    end, last = time.time() + 60, "unknown"
    while time.time() < end:
        try:
            names = mirrors()
            for name in names:
                if is_on(name):
                    uctvl("precryption-disable", name)
            if not any(is_on(name) for name in names):
                return
            last = "still on"
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            last = str(exc)
        time.sleep(2)
    raise RuntimeError(f"Precryption could not be verified as off ({last}).")


def messages():
    try:
        lines = (HOME / "content.jsonl").read_text().splitlines()
    except FileNotFoundError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass  # the last line can be half written
    return out


def counts():
    try:
        return json.loads((HOME / "counts.json").read_text())
    except (FileNotFoundError, ValueError):
        return {}


def stop():
    turn_off()
    time.sleep(1)  # let the last packets reach the second filter
    return clear()


def clear():
    run("systemctl", "stop", COLLECT + ".service")
    run("systemctl", "stop", STOP + ".timer")
    try:
        job = json.loads((HOME / "job.json").read_text())
    except (FileNotFoundError, ValueError):
        job = {}
    for name in job.get("maps", []):
        try:
            uctvl("app-map-delete" if name.startswith("eta_a_") else "map-delete", name)
        except (RuntimeError, subprocess.TimeoutExpired):
            pass  # an unused map does nothing
    return {"messages": messages(), "counts": counts(), "ident": job.get("ident")}


def start(job):
    src, dst = str(ipaddress.IPv4Address(job["src"])), str(ipaddress.IPv4Address(job["dst"]))
    port, seconds, ident = int(job["port"]), int(job["seconds"]), int(job["ident"])
    apps = {"all": "action==passAll,appName==eta-none", "curl": "action==dropAll,appName==curl"}.get(job.get("apps", "all"))
    if not apps or not (1 <= port <= 65535 and 30 <= seconds <= 300):
        raise RuntimeError("The request is out of range.")
    if active(STOP + ".timer") or active(COLLECT + ".service"):
        raise RuntimeError("Another collection is already running on this VM.")
    names = mirrors()
    if len(names) != 1:
        raise RuntimeError(f"Expected one mirror on this VM, found {len(names)}.")
    if is_on(names[0]):
        raise RuntimeError("Precryption is already on. Turn it off in FM first.")
    count, addresses = containers()
    if count > MOST:
        raise RuntimeError(f"{count} containers are running. The tested limit is {MOST}, so nothing was started.")
    if src not in addresses:
        raise RuntimeError(f"No running container on this VM has the address {src}.")
    shown = uctvl("mirror-show", names[0])
    field = lambda label: (re.search(rf"^{label}\s*:\s*(\S+)", shown, re.M) or [None, ""])[1]
    iface, remote, tunnel = field("Dst iface"), field("Tunnel remote IP"), field("Tunnel dst port")
    if not iface or not remote or field("Tunnel type") != "vxlan" or not tunnel.isdigit():
        raise RuntimeError("The tunnel settings of this VM are not supported.")

    shutil.rmtree(HOME, ignore_errors=True)
    HOME.mkdir(mode=0o700, parents=True)
    os.umask(0o077)
    inward, outward, programs = f"eta_i_{ident}", f"eta_e_{ident}", f"eta_a_{ident}"
    here = HOME / "agent.py"
    here.write_bytes(base64.b64decode(SOURCE) if "SOURCE" in globals() else Path(__file__).read_bytes())
    (HOME / "job.json").write_text(json.dumps({"src": src, "dst": dst, "port": port, "ident": ident, "iface": iface,
                                              "remote": remote, "tunnel": int(tunnel), "maps": [inward, outward, programs]}))
    head = "prio==1,action==pass,nw_proto==6"
    (HOME / "in.map").write_text(f"{head},nw_src=={dst}/32,nw_dst=={src}/32,tp_src=={port}\n")
    (HOME / "out.map").write_text(f"{head},nw_src=={src}/32,nw_dst=={dst}/32,tp_dst=={port}\n")
    (HOME / "app.map").write_text(apps + "\n")
    before, tried = restarts(), False
    try:
        for name, file in ((inward, "in.map"), (outward, "out.map")):
            uctvl("map-add", name, str(HOME / file))
            if src not in uctvl("map-show", name):
                raise RuntimeError("The filter could not be verified.")
        uctvl("app-map-add", programs, str(HOME / "app.map"))
        timer = run("systemd-run", "--collect", f"--unit={STOP}", f"--on-active={seconds}s",
                    "--timer-property=AccuracySec=1s", "--property=Type=oneshot", "--property=Restart=on-failure",
                    "--property=RestartSec=10", sys.executable, str(here), "stop")
        if timer.returncode or not active(STOP + ".timer"):
            raise RuntimeError("The automatic stop could not be set.")
        run("systemd-run", "--collect", f"--unit={COLLECT}", f"--property=RuntimeMaxSec={seconds + 90}",
            sys.executable, str(here), "collect")
        for _ in range(50):
            if (HOME / "ready").exists():
                break
            time.sleep(.1)
        else:
            raise RuntimeError("The second filter did not start.")
        tried = True
        uctvl("precryption-enable", names[0], "-i", inward, "-e", outward, "-a", programs)
        time.sleep(SETTLE)
        if restarts() != before:
            raise RuntimeError("The UCT-V agent restarted while turning on.")
        shown = uctvl("precryption-show", names[0])
        if not is_on(names[0]) or inward not in shown or outward not in shown:
            raise RuntimeError("Precryption did not turn on with this filter.")
        return {"mirror": names[0], "containers": count, "apps": uctvl("app-map-show", programs)}
    except Exception as exc:
        reason = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
        try:
            stop() if tried else clear()
        except Exception as problem:
            return {"error": reason, "off": False, "problem": str(problem)}
        return {"error": reason, "off": True}


def agent_ports():
    """UDP ports owned by the UCT-V agent. Decrypted packets come from it; ordinary mirrored ones from the kernel."""
    found = set()
    for line in run("ss", "-Hunap").stdout.splitlines():
        parts = line.split()
        if '"uctvd"' in line and len(parts) > 3 and parts[3].rsplit(":", 1)[-1].isdigit():
            found.add(int(parts[3].rsplit(":", 1)[-1]))
    return found


def ipv4(data):
    """Header fields and payload of one IPv4 packet, or None."""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    size, total = (data[0] & 15) * 4, struct.unpack("!H", data[2:4])[0]
    ident, part = struct.unpack("!HH", data[4:8])
    if size < 20 or not size <= total <= len(data):
        return None
    return {"proto": data[9], "src": socket.inet_ntoa(data[12:16]), "dst": socket.inet_ntoa(data[16:20]), "id": ident,
            "more": bool(part & 0x2000), "at": (part & 0x1fff) * 8, "data": data[size:total]}


class Pieces:
    """Joins IP fragments: a long decrypted message does not fit in one tunnel packet."""
    def __init__(self):
        self.open = {}

    def add(self, p):
        if not p["more"] and not p["at"]:
            return p["data"]
        key = (p["src"], p["id"])
        if key not in self.open and len(self.open) >= 64:
            self.open.pop(next(iter(self.open)))
        got = self.open.setdefault(key, {"parts": {}, "end": None})
        got["parts"][p["at"]] = p["data"]
        if not p["more"]:
            got["end"] = p["at"] + len(p["data"])
        whole = b""
        while len(whole) in got["parts"] and got["parts"][len(whole)]:
            whole += got["parts"][len(whole)]
        if got["end"] is None or len(whole) != got["end"]:
            return None
        del self.open[key]
        return whole


def inner(datagram, tunnel):
    """(UDP source port, TCP fields) of one VXLAN datagram, or None."""
    if len(datagram) < 30 or struct.unpack("!H", datagram[2:4])[0] != tunnel or datagram[28:30] != b"\x08\x00":
        return None
    p = ipv4(datagram[30:])
    if not p or p["proto"] != 6 or p["more"] or p["at"] or len(p["data"]) < 20:
        return None
    t = p["data"]
    sport, dport, seq = struct.unpack("!HHI", t[:8])
    return struct.unpack("!H", datagram[:2])[0], {"src": p["src"], "dst": p["dst"], "sport": sport, "dport": dport,
                                                  "seq": seq, "data": t[(t[12] >> 4) * 4:]}


def collect():
    """The second filter. Only the chosen container, destination and port are written; everything else is dropped."""
    os.umask(0o077)
    job = json.loads((HOME / "job.json").read_text())
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind((job["iface"], 0))
    sock.settimeout(1)
    ports, looked, pieces, seen, kept = agent_ports(), time.time(), Pieces(), set(), 0
    count = {"kept": 0, "other_connections_dropped": 0, "ordinary_mirrored": 0, "cut": False}
    noted = 0
    with open(HOME / "content.jsonl", "a") as out:
        (HOME / "ready").touch()
        while True:
            if time.time() - noted > 1:
                noted = time.time()
                (HOME / "counts.new").write_text(json.dumps(count))
                os.replace(HOME / "counts.new", HOME / "counts.json")
            try:
                frame, where = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if where[2] != socket.PACKET_OUTGOING or frame[12:14] != b"\x08\x00":
                continue
            p = ipv4(frame[14:])
            if not p or p["proto"] != 17 or p["dst"] != job["remote"]:
                continue
            whole = pieces.add(p)
            got = inner(whole, job["tunnel"]) if whole else None
            if not got or not got[1]["data"]:
                continue
            source, t = got
            if source not in ports and time.time() - looked > 1:
                ports, looked = agent_ports(), time.time()
            if source not in ports:
                count["ordinary_mirrored"] += 1
                continue
            sent = (t["src"], t["dst"], t["dport"]) == (job["src"], job["dst"], job["port"])
            back = (t["dst"], t["src"], t["sport"]) == (job["src"], job["dst"], job["port"])
            if not sent and not back:
                count["other_connections_dropped"] += 1
                continue
            client = t["sport"] if sent else t["dport"]
            key = (client, sent, t["seq"], len(t["data"]))
            if key in seen:
                continue
            seen.add(key)
            if kept + len(t["data"]) > KEEP:
                count["cut"] = True
                continue
            kept += len(t["data"])
            count["kept"] += 1
            out.write(json.dumps({"at": time.time(), "sent": sent, "port": client,
                                  "data": base64.b64encode(t["data"]).decode()}) + "\n")
            out.flush()


def main(action, job=None):
    if action == "collect":
        return collect()
    try:
        answer = start(job) if action == "start" else stop()
    except Exception as exc:
        answer = {"error": str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__, "off": action == "start"}
    print(json.dumps(answer))
    return 1 if action == "stop" and "error" in answer else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
