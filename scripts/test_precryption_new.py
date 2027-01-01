#!/usr/bin/env python3
"""Checks the newer parts of one-click Precryption on the real lab VMs, from this Mac. Takes about 5 minutes.

1. It stops by itself after 3 messages.   2. It keeps only one chosen connection and stops when that one ends.
Only made-up messages are used. A small test server runs on 10.0.1.254 port 18201 and stops by itself.
"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eta_precryption import readable
from eta_uctv import UctvAgent

IP, CLIENTS, SERVER = "172.20.0.2", "10.0.1.87", "10.0.1.254"
RULE = {"src_ip": IP, "dst_ip": SERVER, "dst_port": 18201}
SERVE = f"ADDRESS = {SERVER!r}" + r'''
import json, os, shutil, socket, subprocess, sys, time
from pathlib import Path
CODE = """
import ssl, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path.startswith("/slow/"): time.sleep(5)
        body = ("answer to " + self.path).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
server = ThreadingHTTPServer((sys.argv[1], 18201), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain("crt", "key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"""
def answers():
    with socket.socket() as s:
        s.settimeout(2)
        return s.connect_ex((ADDRESS, 18201)) == 0
def say():
    run = lambda *c: subprocess.run(c, capture_output=True, text=True)
    run("systemctl", "stop", "eta-test-server.service")
    if answers():
        return "Port 18201 is already used by another program on this VM."
    home = Path("/run/eta-test-server")
    shutil.rmtree(home, ignore_errors=True); home.mkdir(mode=0o755)
    os.umask(0o077)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(home / "key"), "-out", str(home / "crt"),
        "-days", "1", "-subj", "/CN=eta-test")
    (home / "serve.py").write_text(CODE)
    for f in home.iterdir():
        shutil.chown(f, "nobody")
    done = run("systemd-run", "--collect", "--unit=eta-test-server", "--property=User=nobody", "--property=RuntimeMaxSec=900",
               "--property=WorkingDirectory=" + str(home), sys.executable, str(home / "serve.py"), ADDRESS)
    for _ in range(20):
        if answers():
            return None
        time.sleep(.5)
    return "The test server did not start. " + done.stderr[-200:]
print(json.dumps(say()))
'''
END = 'import json, subprocess\nsubprocess.run(["systemctl", "stop", "eta-test-server.service"])\nprint(json.dumps(None))\n'
FIVE = r'''
import json, subprocess, time
out = []
for n in range(1, 6):
    out.append(subprocess.run(["docker", "exec", "traffic_gen_1", "curl", "-sk", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}",
                               f"https://10.0.1.254:18201/ASK-{n}"], capture_output=True, text=True).stdout.strip() or "none")
    time.sleep(3)
print(json.dumps(out))
'''
LONG = r'''
import json, re, subprocess, time
def ports():
    pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", "traffic_gen_1"], capture_output=True, text=True).stdout.strip()
    shown = subprocess.run(["nsenter", "-t", pid, "-n", "ss", "-Htn", "state", "established", "dport", "=", ":18201"],
                           capture_output=True, text=True).stdout
    return {int(p) for p in re.findall(r"172\.20\.0\.2\]?:(\d+)\s", shown)}
found, before = [], ports()
for word, last in (("MINE", 16), ("OTHER", 30)):
    subprocess.run(["docker", "exec", "-d", "traffic_gen_1", "curl", "-sk", "-m", "170", "-o", "/dev/null",
                    f"https://10.0.1.254:18201/slow/{word}-[01-{last}]"])
    for _ in range(20):
        time.sleep(.25)
        new = ports() - before
        if new:
            break
    found.append(sorted(new)); before |= new
print(json.dumps(found))
'''


def collect(agent, seconds, send=None, **choice):
    """(answer of the VM, readable text, whether it stopped by itself). Always ends with Precryption off."""
    answer, done, alone = None, None, False
    try:
        answer = agent.start(RULE, seconds, int(time.time()) % 1000000, **choice)
        if "error" in answer:
            print("  Did not start:", answer["error"])
        else:
            print("  On. Waiting for it to stop by itself")
            if send:
                print("  Server answers:", ", ".join(agent.call(CLIENTS, send)), "(200 means it worked)")
            end = time.time() + seconds - 20
            while time.time() < end and not alone:
                time.sleep(3)
                alone = agent.finished(IP)
    finally:
        if answer is None or not (answer.get("error") and answer.get("off")):
            done = agent.stop(IP)
        print("  Verified: off")
    if not done or "error" in answer:
        return {}, "", False
    print("  Counts:", json.dumps(done["counts"]))
    return done["counts"], "\n".join(m["text"] for m in readable(done["messages"])), alone


def main():
    agent, results = UctvAgent(), {}
    if agent.problem(IP):
        sys.exit(agent.problem(IP))
    print("Starting the test server on", SERVER)
    problem = agent.call(SERVER, SERVE)
    if problem:
        sys.exit("NOT STARTED: " + problem)
    try:
        print("\nTEST 1: stop after 3 messages")
        counts, text, alone = collect(agent, 120, FIVE, enough=3)
        kept = [n for n in range(1, 6) if f"/ASK-{n}" in text]
        print("  Messages kept:", kept or "none")
        results["Stops by itself after 3 messages"] = alone and kept == [1, 2, 3] and counts.get("stopped_by") == "enough evidence"

        print("\nTEST 2: only one chosen connection. Two connections are open to the same server.")
        found = agent.call(CLIENTS, LONG)
        if [len(f) for f in found] != [1, 1]:
            print("  The two connections could not be told apart:", found)
            results["Keeps only the chosen connection"] = False
        else:
            counts, text, alone = collect(agent, 150, client=found[0][0])
            mine, other = text.count("/slow/MINE"), text.count("/slow/OTHER")
            print(f"  Kept from the chosen connection: {mine}. Kept from the other one: {other}")
            results["Keeps only the chosen connection"] = mine > 0 and other == 0
            results["Stops when that connection ends"] = alone and counts.get("stopped_by") == "the connection ended"
    finally:
        agent.call(SERVER, END)
    print()
    for name, good in results.items():
        print(f"{'PASS' if good else 'FAIL'}  {name}")
    good = len(results) == 3 and all(results.values())
    print("\nRESULT:", "PASS" if good else "FAIL", "\nPrecryption is off.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
