#!/usr/bin/env python3
"""Start, check or stop the 9-hour hard lab test on both Docker VMs, from this Mac.

Copies four scripts into a new folder on each VM and starts them there. It does not touch
containers, Gigamon, network settings or older test folders. Nothing starts unless both VMs pass.
"""
import argparse, base64, json, subprocess, sys, time
from datetime import datetime
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from pair_tls_profiles import PROFILES

LAB = "/home/ubuntu/eta-pair-lab-20261227-2336"
VMS = {"traffic": "10.0.1.87", "victim": "10.0.1.254"}
FILES = ("pair_tls_supervisor.py", "pair_tls_profiles.py", "pair_tls_endpoint.py", "lab_metadata_test_server.py")
SAVED = ROOT / "data/lab/hard-run.json"
LENGTH = sum(PROFILES["hard"])
LIMIT = LENGTH + 1800

CHECK = r'''
import base64, json, os, subprocess, time
from pathlib import Path
out = {"problems": [], "tls": [], "time": time.time()}
run = lambda *c: subprocess.run(c, capture_output=True, text=True)
lab = Path(LAB)
if not lab.is_dir():
    out["problems"].append("lab folder not found: " + LAB)
if run("pgrep", "-f", "pair_tls_supervisor.py --supervise").stdout.strip():
    out["problems"].append("another lab test is already running")
names = run("docker", "ps", "--format", "{{.Names}}").stdout.split()
gone = [f"{ROLE}_gen_{n}" for n in range(1, 11) if f"{ROLE}_gen_{n}" not in names]
if gone:
    out["problems"].append("containers not running: " + ", ".join(gone))
used = run("ss", "-Hltn").stdout
busy = [p for p in range(18201, 18211) if f":{p} " in used]
if busy:
    out["problems"].append(f"ports already in use: {busy}")
certs, keys = {}, {}
for path in sorted(lab.rglob("*")) if lab.is_dir() else []:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        continue
    text = path.read_text(errors="ignore")
    if text.count("-----BEGIN CERTIFICATE-----") == 1 and text.strip().startswith("-----BEGIN CERTIFICATE-----"):
        certs[str(path)] = run("openssl", "x509", "-in", str(path), "-noout", "-pubkey").stdout
    elif "PRIVATE KEY-----" in text:
        public = run("openssl", "pkey", "-in", str(path), "-pubout", "-passin", "pass:").stdout
        if public:
            keys.setdefault(public, str(path))
for cert, public in certs.items():
    if public not in keys or " does match" not in run("openssl", "x509", "-in", cert, "-noout", "-checkhost", "eta-sink.test").stdout:
        continue
    if run("openssl", "x509", "-in", cert, "-noout", "-checkend", str(SECONDS)).returncode:
        continue
    for ca in certs:
        good = run("openssl", "verify", "-CAfile", ca, cert).returncode == 0
        if good and run("openssl", "x509", "-in", ca, "-noout", "-checkend", str(SECONDS)).returncode == 0:
            mark = run("openssl", "x509", "-in", ca, "-noout", "-fingerprint", "-sha256").stdout.strip()
            out["tls"].append([mark, ca, cert, keys[public]])
if not out["tls"]:
    out["problems"].append("no lab certificate for eta-sink.test that stays valid until the test ends")
print(json.dumps(out))
'''
START = r'''
import base64, json, subprocess, sys
from pathlib import Path
folder = Path(FOLDER)
folder.mkdir(mode=0o755)
for name, data in FILES.items():
    (folder / name).write_bytes(base64.b64decode(data))
done = subprocess.run([sys.executable, str(folder / "pair_tls_supervisor.py"), "--start", "--state", FOLDER + "/state",
    "--role", ROLE, "--pairs", "10", "--profile", "hard", "--seed", SEED, "--max-seconds", str(LIMIT),
    "--start-at", str(BEGIN), "--ca", TLS[1], "--cert", TLS[2], "--key", TLS[3]], capture_output=True, text=True)
print(json.dumps({"ok": done.returncode == 0, "say": (done.stdout + done.stderr).strip()[-400:]}))
'''
CONTROL = r'''
import json, subprocess, sys
done = subprocess.run([sys.executable, FOLDER + "/pair_tls_supervisor.py", "--" + ACTION, "--state", FOLDER + "/state"],
                      capture_output=True, text=True)
print(json.dumps({"ok": done.returncode == 0, "say": (done.stdout or done.stderr).strip()[-2000:]}))
'''


def remote(args, role, code, **values):
    options = ["-i", str(Path(args.key).expanduser()), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15",
               "-o", f"UserKnownHostsFile={Path.home()}/.ssh/known_hosts {ROOT}/deploy/docker-demo-current-known-hosts"]
    quoted = " ".join("'" + o.replace("'", "'\\''") + "'" for o in options)
    proxy = f"ProxyCommand=ssh {quoted} -W %h:%p {args.jump}"
    head = "".join(f"{k} = {v!r}\n" for k, v in values.items())
    done = subprocess.run(["ssh", *options, "-o", proxy, "ubuntu@" + VMS[role], "sudo -n python3 -"],
                          input=head + code, capture_output=True, text=True, timeout=180)
    if done.returncode:
        raise RuntimeError(f"{role} VM: " + (done.stderr.strip()[-400:] or "SSH failed"))
    return json.loads(done.stdout.strip().splitlines()[-1])


def status(args, run, action="status"):
    good = True
    for role in VMS:
        got = remote(args, role, CONTROL, FOLDER=run["folder"], ACTION=action)
        try:
            s = json.loads(got["say"])
        except ValueError:
            print(f"  {role:<8} {got['say']}")
            good = False
            continue
        print(f"  {role:<8} {s['reason']}, preflight {s['preflight']}, {s['total']} sessions, {s['failed']} failed, "
              f"{s['services_running']} services")
        good &= s["preflight"] == "passed" and s["total"] > 0 and s["reason"] in ("running", "profile complete")
    return good


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "check", "status", "stop"))
    parser.add_argument("--pattern", type=int, choices=(1, 2), default=2, help="2 is the new pattern, 1 repeats the first test")
    parser.add_argument("--jump", default="ubuntu@10.115.202.208")
    parser.add_argument("--key", default="~/Documents/keys/openstack-230.pem")
    args = parser.parse_args()
    if args.action in ("status", "stop"):
        if not SAVED.is_file():
            sys.exit("No hard test has been started from this Mac.")
        return 0 if status(args, json.loads(SAVED.read_text()), args.action) or args.action == "stop" else 1
    print("Checking both VMs. Nothing is started yet.")
    found = {role: remote(args, role, CHECK, LAB=LAB, ROLE=role, SECONDS=LIMIT + 3600) for role in VMS}
    now, problems = time.time(), []
    for role, got in found.items():
        problems += [f"{role} VM: {p}" for p in got["problems"]]
        if abs(got["time"] - now) > 30:
            problems.append(f"{role} VM: its clock differs from this Mac by {got['time'] - now:.0f} s")
    common = [t[0] for t in found["traffic"]["tls"] if t[0] in {v[0] for v in found["victim"]["tls"]}]
    if not common and not problems:
        problems.append("the two VMs do not share one lab CA certificate")
    if problems:
        print("NOT STARTED:\n  " + "\n  ".join(problems))
        return 1
    print("Both VMs are ready: containers, ports, clocks and certificates are fine.")
    if args.action == "check":
        return 0
    begin = (int(time.time()) + 240) // 60 * 60 + 60
    run = {"start": begin, "folder": f"{LAB}/hard-{begin}", "seed": 41 + args.pattern}
    payload = {f: base64.b64encode((ROOT / "scripts" / f).read_bytes()).decode() for f in FILES}
    started = []
    for role in VMS:
        tls = next(t for t in found[role]["tls"] if t[0] == common[0])
        try:
            got = remote(args, role, START, FOLDER=run["folder"], FILES=payload, ROLE=role, LIMIT=LIMIT, BEGIN=begin, TLS=tls, SEED=str(run["seed"]))
        except (RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            got = {"ok": False, "say": str(exc)}
        if not got["ok"]:
            print(f"NOT STARTED on the {role} VM: {got['say']}")
            for other in started:
                for _ in range(12):  # it accepts a stop only once its services are up
                    stop = remote(args, other, CONTROL, FOLDER=run["folder"], ACTION="stop")
                    if stop["ok"]:
                        break
                    time.sleep(10)
                print(f"Stopping the {other} VM:", "stopped" if stop["ok"] else stop["say"][:200])
            return 1
        started.append(role)
    SAVED.parent.mkdir(parents=True, exist_ok=True)
    SAVED.write_text(json.dumps(run))
    (ROOT / "data/lab/hard-start.txt").write_text(str(begin))
    clock = lambda t: datetime.fromtimestamp(t).strftime("%d %b %H:%M")
    print(f"STARTED on both VMs, pattern {args.pattern}.\n  normal traffic from {clock(begin)}\n  attacks from {clock(begin + PROFILES['hard'][0])}"
          f"\n  ends at {clock(begin + LENGTH)}\nWaiting for the first sessions, about {max(1, round((begin + 120 - time.time()) / 60))} minutes.", flush=True)
    time.sleep(max(0, begin + 120 - time.time()))
    good = status(args, run)
    print("RUNNING. You can close the Mac." if good else "PROBLEM: send me a photo of this.")
    return 0 if good else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped watching. If it said STARTED, the test keeps running on the VMs.")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAILED: {exc}")
