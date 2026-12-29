#!/usr/bin/env python3
"""Start the live sync and the dashboard together. Ctrl-C stops both."""
import socket, subprocess, sys, time, webbrowser
from pathlib import Path
from urllib.request import ProxyHandler, build_opener
ROOT = Path(__file__).resolve().parent
URL = "http://127.0.0.1:8002"


def answers(url):
    try:
        build_opener(ProxyHandler({})).open(url, timeout=2).close()
        return True
    except OSError:
        return False


def main():
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", 8002)) == 0:
            sys.exit("The dashboard is already running in another window. Stop it there with Ctrl-C first.")
    if not answers("http://127.0.0.1:11434"):
        print("Note: Ollama is not running, so AI chat will not answer. Start the Ollama app for it.")
    programs = {"sync": [sys.executable, "-u", "scripts/sync_live.py"],
                "dashboard": [sys.executable, "-u", "eta_dashboard.py"]}
    running, begun, opened, quick = {}, {}, False, {}
    try:
        while True:
            for name, command in programs.items():
                process = running.get(name)
                if process and process.poll() is None:
                    continue
                if name == "dashboard" and not (ROOT / "data/live/eta.sqlite3").is_file():
                    continue
                if process:
                    quick[name] = quick.get(name, 0) + 1 if time.time() - begun[name] < 20 else 0
                    if quick[name] >= 2:
                        sys.exit(f"The {name} keeps stopping. The reason is printed above. "
                                 + ("Is the sync already open in another window?" if name == "sync" else ""))
                    print(f"The {name} stopped. Starting it again.")
                    time.sleep(3)
                running[name], begun[name] = subprocess.Popen(command, cwd=ROOT), time.time()
            if not opened and "dashboard" in running and answers(URL):
                opened = True
                webbrowser.open(URL)
            time.sleep(1)
    finally:
        for process in running.values():
            process.terminate()
        for process in running.values():
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nETA-Hunter stopped. The VM keeps collecting.")
