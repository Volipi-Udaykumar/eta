#!/usr/bin/env python3
"""Time-limited supervisor for bidirectional TLS traffic in the ETA lab."""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

from pair_tls_endpoint import parent_death_guard


HOSTS = {
    "traffic": {"local": "10.0.1.87", "remote": "10.0.1.254",
                "prefix": "traffic_gen", "subnet": "172.20.0.", "gateway": "172.20.0.1"},
    "victim": {"local": "10.0.1.254", "remote": "10.0.1.87",
               "prefix": "victim_gen", "subnet": "172.21.0.", "gateway": "172.21.0.1"},
}
SIZES = (200, 1000, 1200, 1300, 1400, 3000)
SCRIPT = Path(__file__).resolve()
ENDPOINT = SCRIPT.with_name("pair_tls_endpoint.py")


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class FailurePolicy:
    def __init__(self) -> None:
        self.total = 0
        self.failed = 0
        self.consecutive = 0

    def record(self, success: bool) -> bool:
        self.total += 1
        self.failed += int(not success)
        self.consecutive = 0 if success else self.consecutive + 1
        return self.consecutive >= 5 or self.failed * 100 > self.total * 2


def curl_command(container: str, remote: str, port: int, version: str,
                 size: int, method: str, ca_pem: str, pid: int, ca_path: str,
                 container_curl: bool) -> list[str]:
    curl = [
        "curl", "-q", "--http1.1", "--proto", "=https", "--noproxy", "*",
        "--cacert", "/proc/self/fd/3" if container_curl else ca_path,
        "--resolve", f"eta-sink.test:{port}:{remote}",
        f"--tlsv{version}", "--tls-max", version, "--connect-timeout", "4", "--max-time", "10",
        "--silent", "--show-error", "--output", "/dev/null",
        "--write-out", "%{http_code} %{ssl_verify_result} %{size_upload} %{size_download} "
                       "%{size_request} %{local_ip} %{local_port} %{remote_ip} %{remote_port}",
        "--header", f"X-ETA-Response-Size: {size}",
    ]
    path = "/"
    if method == "POST":
        curl.extend(["--data-binary", "x" * 1024])
        path = "/upload"
    curl.append(f"https://eta-sink.test:{port}{path}")
    if not container_curl:
        return ["nsenter", "-t", str(pid), "-n", *curl]
    shell = (
        "exec 4<&0\n"
        f"{shlex.join(curl)} 3<<'ETA_CA_CERTIFICATE' &\n{ca_pem.rstrip()}\n"
        "ETA_CA_CERTIFICATE\n"
        "client=$!\n"
        "( read -r keepalive || kill -TERM \"$client\" 2>/dev/null || : ) <&4 &\n"
        "watcher=$!\n"
        "wait \"$client\"; result=$?\n"
        "kill \"$watcher\" 2>/dev/null || :\n"
        "wait \"$watcher\" 2>/dev/null || :\n"
        "exit \"$result\"\n"
    )
    return ["docker", "exec", "-i", container, "sh", "-c", shell]


def control(state: Path, command: str) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(str(state / "control.sock"))
        client.sendall(command.encode("ascii"))
        result = bytearray()
        while True:
            data = client.recv(65536)
            if not data:
                break
            result.extend(data)
    return json.loads(result)


def guarded(command: list[str]) -> list[str]:
    return [sys.executable, str(SCRIPT), "_exec", str(os.getpid()), *command]


class Supervisor:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.host = HOSTS[args.role]
        self.state = Path(args.state).resolve()
        self.events = self.state / "events.jsonl"
        self.command_log = self.state / "commands.log"
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.policy = FailurePolicy()
        self.children: list[subprocess.Popen] = []
        self.child_commands: dict[subprocess.Popen, tuple[str, str]] = {}
        self.client_processes: set[subprocess.Popen] = set()
        self.containers: dict[int, tuple[int, bool]] = {}
        self.reason = "running"
        self.started = now()
        self.ca_pem = Path(args.ca).read_text(encoding="ascii")
        if not re.fullmatch(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+"
                            r"-----END CERTIFICATE-----\s*", self.ca_pem):
            raise ValueError("CA file must contain exactly one PEM certificate")
        ssl.PEM_cert_to_DER_cert(self.ca_pem)

    def record(self, name: str, **fields: object) -> None:
        with self.events.open("a", encoding="utf-8") as output:
            output.write(json.dumps({"time": now(), "event": name, **fields}, sort_keys=True) + "\n")

    def command(self, name: str, started: str, result: str) -> None:
        with self.command_log.open("a", encoding="utf-8") as output:
            output.write(f"{name} | start={started} | end={now()} | {result}\n")

    def inspect(self, container: str) -> tuple[int, str]:
        cmd = ["docker", "inspect", "--format",
               '{{.State.Running}} {{.State.Pid}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}',
               container]
        started = now()
        try:
            result = subprocess.run(guarded(cmd), check=True, capture_output=True, text=True, timeout=8)
            self.command("docker inspect", started, "exit=0")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            self.command("docker inspect", started, type(exc).__name__)
            raise RuntimeError(f"cannot inspect {container}") from exc
        fields = result.stdout.split()
        if len(fields) != 3 or fields[0] != "true" or int(fields[1]) <= 0:
            raise RuntimeError(f"{container} is not running on exactly one network")
        return int(fields[1]), fields[2]

    def has_container_curl(self, container: str) -> bool:
        cmd = ["docker", "exec", container, "sh", "-c",
               "if command -v curl >/dev/null; then echo present; else echo absent; fi"]
        started = now()
        try:
            result = subprocess.run(guarded(cmd), check=True, capture_output=True, text=True, timeout=8)
            self.command("docker exec curl availability", started, "exit=0")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            self.command("docker exec curl availability", started, type(exc).__name__)
            raise RuntimeError(f"cannot check curl in {container}") from exc
        if result.stdout.strip() not in ("present", "absent"):
            raise RuntimeError(f"unexpected curl check result in {container}")
        return result.stdout.strip() == "present"

    def spawn(self, name: str, command: list[str], output) -> subprocess.Popen:
        started = now()
        try:
            process = subprocess.Popen(command, stdout=output, stderr=output, close_fds=True)
        except OSError as exc:
            self.command(name, started, type(exc).__name__)
            raise
        self.command(name, started, f"started pid={process.pid}")
        self.children.append(process)
        self.child_commands[process] = (name, started)
        return process

    def start_services(self, output) -> None:
        for n in range(1, self.args.pairs + 1):
            container = f'{self.host["prefix"]}_{n}'
            pid, address = self.inspect(container)
            expected = self.host["subnet"] + str(n + 1)
            if address != expected:
                raise RuntimeError(f"{container} has {address}, expected {expected}")
            self.containers[n] = (pid, self.has_container_curl(container))
            self.spawn("namespace TLS server", [
                "nsenter", "-t", str(pid), "-n", sys.executable, str(ENDPOINT), "server",
                "--bind", address, "--port", "18080", "--client", self.host["gateway"],
                "--cert", self.args.cert, "--key", self.args.key, "--parent", str(os.getpid()),
                "--observe-host", self.host["remote"], "--observe-port", str(18100 + n),
            ], output)
            self.spawn("TCP forwarder", [
                sys.executable, str(ENDPOINT), "forward", "--bind", self.host["local"],
                "--port", str(18100 + n), "--client", self.host["remote"], "--target", address,
                "--parent", str(os.getpid()),
            ], output)

    def run_client(self, n: int, attempt: int) -> bool:
        container = f'{self.host["prefix"]}_{n}'
        version = "1.3" if n % 2 else "1.2"
        size = SIZES[(attempt - 1) % len(SIZES)]
        method = "POST" if attempt % 4 == 0 else "GET"
        pid, container_curl = self.containers[n]
        cmd = curl_command(container, self.host["remote"], 18100 + n, version, size, method,
                           self.ca_pem, pid, self.args.ca, container_curl)
        command_name = "docker exec curl" if container_curl else "namespace host curl"
        started = now()
        try:
            process = subprocess.Popen(guarded(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
        except OSError as exc:
            self.command(command_name, started, type(exc).__name__)
            self.record("client_error", container=container, error=type(exc).__name__)
            return False
        if process.stdout is None or process.stderr is None:
            process.kill()
            process.wait(timeout=3)
            raise RuntimeError("client output pipes unavailable")
        with self.lock:
            self.client_processes.add(process)
        try:
            process.wait(timeout=14)
            stdout = process.stdout.read()
            stderr = process.stderr.read()
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
            self.command(command_name, started, "timeout after 14 seconds")
            self.record("client_error", container=container, error="timeout")
            return False
        finally:
            if process.stdin:
                process.stdin.close()
            with self.lock:
                self.client_processes.discard(process)
        fields = stdout.split()
        try:
            success = (
                process.returncode == 0 and len(fields) == 9 and fields[0:2] == ["200", "0"]
                and int(fields[2]) == (1024 if method == "POST" else 0)
                and int(fields[3]) == size and fields[5] == self.host["subnet"] + str(n + 1)
                and fields[7:] == [self.host["remote"], str(18100 + n)]
            )
        except ValueError:
            success = False
        self.command(command_name, started, f"exit={process.returncode} success={success}")
        self.record("client_request", container=container, attempt=attempt, version=version,
                    method=method, expected_response=size, result=fields if success else None,
                    error=stderr.strip()[:300] if not success else None, success=success)
        return success

    def worker(self, n: int) -> None:
        delay = self.args.start_at - time.time()
        if delay > 0 and self.stop.wait(delay):
            return
        deadline = time.monotonic() + self.args.duration
        attempt = 0
        while not self.stop.is_set() and time.monotonic() < deadline:
            attempt += 1
            try:
                success = self.run_client(n, attempt)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                self.record("client_error", container=f'{self.host["prefix"]}_{n}',
                            error=f"{type(exc).__name__}: {exc}")
                success = False
            with self.lock:
                should_stop = self.policy.record(success)
                if should_stop:
                    self.reason = "failure threshold exceeded"
                    self.stop.set()
            if should_stop or (self.args.count and attempt >= self.args.count):
                return
            if self.stop.wait(min(self.args.interval, max(0, deadline - time.monotonic()))):
                return

    def status(self) -> dict:
        log = self.state / "services.log"
        ready = 0
        if log.exists():
            with log.open(encoding="utf-8") as source:
                ready = sum('"event": "listening"' in line for line in source)
        with self.lock:
            return {"role": self.args.role, "reason": self.reason, "started": self.started,
                    "total": self.policy.total, "failed": self.policy.failed,
                    "consecutive_failures": self.policy.consecutive,
                    "services_running": sum(child.poll() is None for child in self.children),
                    "services_ready": ready, "clients_running": len(self.client_processes),
                    "state": str(self.state)}

    def terminate_children(self) -> None:
        with self.lock:
            processes = list(self.client_processes) + self.children
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            if process in self.child_commands:
                name, started = self.child_commands[process]
                self.command(name, started, f"exit={process.returncode}")

    def serve(self) -> None:
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        signal.signal(signal.SIGINT, lambda *_: self.stop.set())
        deadline = time.monotonic() + self.args.max_seconds
        control_path = self.state / "control.sock"
        with (self.state / "services.log").open("a", encoding="utf-8") as output:
            try:
                self.start_services(output)
                if self.args.start_at <= time.time() + 1:
                    raise RuntimeError("scheduled start elapsed before services were ready")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(str(control_path))
                    os.chmod(control_path, 0o600)
                    listener.listen(4)
                    listener.settimeout(0.5)
                    workers = [threading.Thread(target=self.worker, args=(n,), daemon=True)
                               for n in range(1, self.args.pairs + 1)]
                    for worker in workers:
                        worker.start()
                    self.record("supervisor_started", role=self.args.role, pairs=self.args.pairs)
                    while not self.stop.is_set() and time.monotonic() < deadline:
                        if any(child.poll() is not None for child in self.children):
                            self.reason = "service exited unexpectedly"
                            self.stop.set()
                            break
                        try:
                            connection, _ = listener.accept()
                        except socket.timeout:
                            continue
                        with connection:
                            connection.settimeout(3)
                            request = connection.recv(64).decode("ascii")
                            if request == "STOP":
                                self.reason = "requested stop"
                                self.stop.set()
                            elif request != "STATUS":
                                connection.sendall(b'{"error":"unknown command"}')
                                continue
                            connection.sendall(json.dumps(self.status()).encode("utf-8"))
                    if not self.stop.is_set():
                        self.reason = "time limit"
                        self.stop.set()
            except (OSError, ValueError, RuntimeError) as exc:
                self.reason = f"startup or supervisor error: {type(exc).__name__}: {exc}"
                self.stop.set()
                self.record("supervisor_error", error=self.reason)
                raise
            finally:
                self.stop.set()
                self.terminate_children()
                if control_path.exists():
                    control_path.unlink()
                status = self.status()
                (self.state / "status.json").write_text(json.dumps(status, sort_keys=True) + "\n",
                                                         encoding="utf-8")
                self.record("supervisor_stopped", **status)


def main() -> None:
    if len(sys.argv) >= 5 and sys.argv[1] == "_exec":
        parent_death_guard(int(sys.argv[2]))
        os.execvp(sys.argv[3], sys.argv[3:])
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    for option in ("dry-run", "start", "status", "stop", "supervise"):
        action.add_argument(f"--{option}", action="store_true")
    parser.add_argument("--state", required=True)
    parser.add_argument("--role", choices=tuple(HOSTS))
    parser.add_argument("--pairs", type=int, default=1)
    parser.add_argument("--duration", type=int, default=120)
    parser.add_argument("--max-seconds", type=int, default=600)
    parser.add_argument("--start-at", type=int, default=0)
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--ca")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args()
    state = Path(args.state).resolve()
    if args.status or args.stop:
        try:
            print(json.dumps(control(state, "STOP" if args.stop else "STATUS"), sort_keys=True))
        except (OSError, ValueError) as exc:
            if args.status and (state / "status.json").is_file():
                print((state / "status.json").read_text(encoding="utf-8"), end="")
            else:
                parser.exit(1, f"supervisor control failed: {exc}\n")
        return
    if (args.role is None or not 1 <= args.pairs <= 10 or not 1 <= args.duration <= 1800
            or not 1 <= args.max_seconds <= 1800 or args.duration > args.max_seconds
            or args.interval < 1 or args.count < 0 or not args.ca or not args.cert or not args.key):
        parser.error("invalid role, limits, cadence, or TLS files")
    if args.dry_run:
        print(json.dumps({"role": args.role, "pairs": args.pairs, "duration": args.duration,
                          "max_seconds": args.max_seconds, "interval": args.interval,
                          "start_at": args.start_at, "count": args.count}, sort_keys=True))
        return
    if args.start:
        if args.start_at <= time.time():
            parser.error("--start-at must be a future Unix timestamp")
        if args.start_at + args.duration > time.time() + min(args.max_seconds, 1795) - 5:
            parser.error("scheduled traffic and cleanup must fit inside the supervisor time limit")
        state.mkdir(mode=0o700, parents=True, exist_ok=False)
        command = [sys.executable, str(SCRIPT), "--supervise", "--state", str(state),
                   "--role", args.role, "--pairs", str(args.pairs), "--duration", str(args.duration),
                   "--max-seconds", str(args.max_seconds), "--start-at", str(args.start_at),
                   "--interval", str(args.interval), "--count", str(args.count),
                   "--ca", args.ca, "--cert", args.cert, "--key", args.key]
        with (state / "supervisor.log").open("a", encoding="utf-8") as output:
            process = subprocess.Popen(["timeout", "--foreground", "--signal=TERM", "--kill-after=5s",
                                        "1795s", *command],
                                       stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                                       start_new_session=True, close_fds=True)
        print(json.dumps({"pid": process.pid, "state": str(state)}))
        return
    Supervisor(args).serve()


if __name__ == "__main__":
    main()
