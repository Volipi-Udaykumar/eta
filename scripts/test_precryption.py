#!/usr/bin/env python3
"""Checks one-click Precryption once in the lab, from this Mac, with made-up messages. Takes about 1 minute.

Turns it on for traffic_gen_1 to 10.0.1.254 port 18201, sends one wanted and two unwanted messages,
turns it off, and checks that only the wanted one was kept. The test servers must be running.
"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eta_precryption import readable
from eta_uctv import UctvAgent

SEND = r'''
import json, subprocess
def get(name, port, word):
    done = subprocess.run(["docker", "exec", name, "curl", "-sk", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}",
                           f"https://10.0.1.254:{port}/{word}"], capture_output=True, text=True)
    return done.stdout.strip()
print(json.dumps([get("traffic_gen_1", 18201, "WANTED-TEST-123"), get("traffic_gen_1", 18202, "UNWANTED-TEST-456"),
                  get("traffic_gen_2", 18201, "UNWANTED-TEST-789")]))
'''


def once(agent, ip):
    """One full on, send, off. True when only the wanted message was kept."""
    print(f"\nPrograms: {agent.apps}. Turning on (about 25 seconds)")
    answer, done = None, None
    try:
        answer = agent.start({"src_ip": ip, "dst_ip": "10.0.1.254", "dst_port": 18201}, 120, int(time.time()) % 1000000)
        if "error" in answer:
            print("Did not start:", answer["error"])
        else:
            print(f"On, with {answer['containers']} containers running. Program rule: {answer['apps']}")
            print("Server answers:", ", ".join(c or "none" for c in agent.call("10.0.1.87", SEND)), "(all should be 200)")
            time.sleep(3)
    finally:
        if answer is None or not (answer.get("error") and answer.get("off")):
            print("Turning off")
            done = agent.stop(ip)
        print("Verified: off")
    if "error" in answer:
        return False
    text = "\n".join(m["text"] for m in readable(done["messages"]))
    print("Counts:", json.dumps(done["counts"]))
    wanted, unwanted = "/WANTED-TEST-123" in text, "/UNWANTED" in text
    print("Wanted message kept:  ", "yes" if wanted else "NO")
    print("Unwanted message kept:", "YES" if unwanted else "no")
    return wanted and not unwanted


def main():
    agent, ip = UctvAgent(), "172.20.0.2"
    if agent.problem(ip):
        sys.exit(agent.problem(ip))
    for agent.apps in ("all", "curl"):
        if once(agent, ip):
            print("\nRESULT: PASS. Start ETA-Hunter with:\n  ETA_PRECRYPTION=lab "
                  + ("" if agent.apps == "all" else "ETA_PRECRYPTION_APPS=curl ") + "python3 start_eta.py")
            return
    sys.exit("\nRESULT: FAIL. Precryption is off.")


if __name__ == "__main__":
    main()
