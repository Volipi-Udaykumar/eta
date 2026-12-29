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
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from pair_tls_endpoint import parent_death_guard
from pair_tls_profiles import Attempt, CLEANUP_SECONDS, DAY_MAX_SECONDS, MAX_SECONDS, PROFILES, UNATTENDED, labels, schedule


HOSTS = {
    "traffic": {"local": "10.0.1.87", "remote": "10.0.1.254",
                "prefix": "traffic_gen", "subnet": "172.20.0.", "gateway": "172.20.0.1"},
    "victim": {"local": "10.0.1.254", "remote": "10.0.1.87",
               "prefix": "victim_gen", "subnet": "172.21.0.", "gateway": "172.21.0.1"},
}
SIZES = (200, 1000, 1200, 1300, 1400, 3000)
SCRIPT = Path(__file__).resolve()
ENDPOINT = SCRIPT.with_name("pair_tls_endpoint.py")
DNS_SERVER = SCRIPT.with_name("lab_metadata_test_server.py")


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class FailurePolicy:
    def __init__(self, day: bool = False) -> None:
        self.day = day
        self.total = 0
        self.failed = 0
        self.consecutive = 0

    def record(self, success: bool) -> bool:
        self.total += 1
        self.failed += int(not success)
        self.consecutive = 0 if success else self.consecutive + 1
        if self.day:
            return self.consecutive >= 150 or (
                self.total >= 1000 and self.failed * 100 > self.total * 10)
        return self.consecutive >= 5 or self.failed * 100 > self.total * 2


def curl_command(container: str, remote: str, port: int, version: str,
                 size: int, method: str, ca_pem: str, pid: int, ca_path: str,
                 container_curl: bool, upload: int | None = None,
                 cipher_change: bool = False, ciphers: str = "") -> list[str]:
    curl = [
        "curl", "-q", "--http1.1", "--proto", "=https", "--noproxy", "*",
        "--cacert", "/proc/self/fd/3" if container_curl else ca_path,
        "--resolve", f"eta-sink.test:{port}:{remote}",
        f"--tlsv{version}", "--tls-max", version, "--connect-timeout", "4",
        "--max-time", "35" if upload is not None else "10",
        "--silent", "--show-error", "--output", "/dev/null",
        "--write-out", "%{http_code} %{ssl_verify_result} %{size_upload} %{size_download} "
                       "%{size_request} %{local_ip} %{local_port} %{remote_ip} %{remote_port}",
        "--header", f"X-ETA-Response-Size: {size}",
    ]
    if cipher_change or ciphers:
        curl.extend(["--tls13-ciphers", ciphers or "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"])
    if upload is not None:
        curl.extend(["--header", "X-ETA-Random-Response: 1"])
    path = "/"
    if method == "POST":
        curl.extend(["--data-binary", "@-" if upload is not None else "x" * 1024])
        path = "/upload"
    curl.append(f"https://eta-sink.test:{port}{path}")
    if not container_curl and upload is None:
        return ["nsenter", "-t", str(pid), "-n", *curl]
    feed = f"head -c {upload} /dev/urandom | " if upload is not None else ""
    ca_redirect = f" 3<<'ETA_CA_CERTIFICATE'" if container_curl else ""
    ca_content = f"{ca_pem.rstrip()}\nETA_CA_CERTIFICATE\n" if container_curl else ""
    shell = (
        "exec 4<&0\n"
        f"{feed}{shlex.join(curl)}{ca_redirect} &\n{ca_content}"
        "client=$!\n"
        "( read -r keepalive || kill -TERM \"$client\" 2>/dev/null || : ) <&4 &\n"
        "watcher=$!\n"
        "wait \"$client\"; result=$?\n"
        "kill \"$watcher\" 2>/dev/null || :\n"
        "wait \"$watcher\" 2>/dev/null || :\n"
        "exit \"$result\"\n"
    )
    if container_curl:
        return ["docker", "exec", "-i", container, "sh", "-c", shell]
    return ["nsenter", "-t", str(pid), "-n", "sh", "-c", shell]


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


def read_ca(path: str) -> str:
    pem = Path(path).read_text(encoding="ascii")
    if not re.fullmatch(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+"
                        r"-----END CERTIFICATE-----\s*", pem):
        raise ValueError("CA file must contain exactly one PEM certificate")
    ssl.PEM_cert_to_DER_cert(pem)
    return pem


def validate_tls_files(args: argparse.Namespace) -> None:
    read_ca(args.ca)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)


def dns_exchange(remote: str, name: str) -> tuple[int, int]:
    if remote not in {host["local"] for host in HOSTS.values()}:
        raise ValueError("DNS destination is not a lab host")
    labels = name.split(".")
    if len(labels) < 3 or labels[-2:] != ["example", "com"] or any(
            not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels):
        raise ValueError("DNS name is outside the lab zone")
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    question += b"\0" + struct.pack("!HH", 1, 1)
    ident = os.urandom(2)
    query = ident + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(query, (remote, 53))
        response, peer = client.recvfrom(4096)
    if (peer != (remote, 53) or len(response) < 12 + len(question)
            or response[:2] != ident or response[12:12 + len(question)] != question):
        raise ValueError("unexpected DNS response")
    flags, questions, answers = struct.unpack("!3H", response[2:8])
    if not flags & 0x8000 or flags & 0x000F or questions != 1 or answers < 1:
        raise ValueError("DNS responder did not return an answer with NOERROR")
    return len(query), len(response)


def verify_dns(remote: str, token: str, source: str | None = None) -> None:
    if remote not in {host["local"] for host in HOSTS.values()}:
        raise ValueError("probe destination is outside the lab")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        if source is not None:
            if source not in {host["local"] for host in HOSTS.values()} or source == remote:
                raise ValueError("probe source is outside the lab")
            client.bind((source, 0))
        client.sendto(token.encode("ascii"), (remote, 53))
        response, peer = client.recvfrom(512)
    if peer != (remote, 53) or response != token.encode("ascii"):
        raise RuntimeError("port 53 is blocked or is not our DNS responder")


def probe(remote: str, port: int, token: str) -> None:
    if not 18201 <= port <= 18210:
        raise ValueError("probe destination is outside the lab")
    verify_dns(remote, token)
    with socket.create_connection((remote, port), timeout=3):
        pass


class Supervisor:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.host = HOSTS[args.role]
        self.state = Path(args.state).resolve()
        self.events = self.state / "events.jsonl"
        self.attempts = self.state / "attempts.jsonl"
        self.command_log = self.state / "commands.log"
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.policy = FailurePolicy(getattr(args, "profile", None) in UNATTENDED)
        self.children: list[subprocess.Popen] = []
        self.child_commands: dict[subprocess.Popen, tuple[str, str]] = {}
        self.client_processes: set[subprocess.Popen] = set()
        self.containers: dict[int, tuple[int, bool]] = {}
        self.reason = "running"
        self.started = now()
        self.profile_ready = threading.Event()
        self.preflight_passed = False
        self.start_monotonic = time.monotonic() + args.start_at - time.time()
        self.ca_pem = read_ca(args.ca)

    def record(self, name: str, **fields: object) -> None:
        with self.events.open("a", encoding="utf-8") as output:
            output.write(json.dumps({"time": now(), "event": name, **fields}, sort_keys=True) + "\n")

    def command(self, name: str, started: str, result: str) -> None:
        with self.command_log.open("a", encoding="utf-8") as output:
            output.write(f"{name} | start={started} | end={now()} | {result}\n")

    def record_attempt(self, container: str, event: Attempt, port: int, result: bool,
                       sent: int | None, received: int | None, error: str | None = None,
                       started: str | None = None) -> None:
        entry = {"time": started or now(), "end": now(), "container": container, "phase": event.phase,
                 "behaviour": event.behaviour, "port": port,
                 "bytes": {"sent": sent, "received": received},
                 "requested_bytes": {"sent": event.upload, "received": event.reply}
                 if event.kind == "tls" else None,
                 "name": event.name if event.kind == "dns" else None,
                 "result": "success" if result else "failure", "error": error}
        with self.lock:
            with self.attempts.open("a", encoding="utf-8") as output:
                output.write(json.dumps(entry, sort_keys=True) + "\n")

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
        port_base = 18200 if self.args.profile else 18100
        if self.args.profile:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
                    check.bind((self.host["local"], 53))
            except OSError as exc:
                raise RuntimeError(f"TCP port 53 unavailable on {self.host['local']}: {exc}") from exc
            peer_subnet = "172.21.0.0/22" if self.args.role == "traffic" else "172.20.0.0/22"
            self.spawn("DNS responder port 53", [
                sys.executable, str(DNS_SERVER), "--dns-only", "--bind", self.host["local"],
                "--client", self.host["remote"], "--peer-subnet", peer_subnet,
                "--probe-token", self.probe_token(), "--parent", str(os.getpid()),
                "--max-requests", "1000000", "--per-second", "100",
                "--max-seconds", str(self.args.max_seconds),
            ], output)
        for n in range(1, self.args.pairs + 1):
            if self.stop.is_set():
                raise RuntimeError("startup interrupted")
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
                "--observe-host", self.host["remote"], "--observe-port", str(port_base + n),
            ], output)
            self.spawn(f"TCP forwarder port {port_base + n}", [
                sys.executable, str(ENDPOINT), "forward", "--bind", self.host["local"],
                "--port", str(port_base + n), "--client", self.host["remote"], "--target", address,
                "--parent", str(os.getpid()),
            ], output)

    def run_client(self, n: int, attempt: int, plan: Attempt | None = None) -> bool:
        container = f'{self.host["prefix"]}_{n}'
        version = "1.3" if n % 2 else "1.2"
        size = plan.reply if plan else SIZES[(attempt - 1) % len(SIZES)]
        method = "POST" if plan or attempt % 4 == 0 else "GET"
        port = 18200 + (plan.service or n) if plan else 18100 + n
        pid, container_curl = self.containers[n]
        cmd = curl_command(container, self.host["remote"], port, version, size, method,
                           self.ca_pem, pid, self.args.ca, container_curl,
                           plan.upload if plan else None,
                           bool(plan and plan.behaviour == "cipher-change"),
                           plan.ciphers if plan else "")
        command_name = "docker exec curl" if container_curl else "namespace host curl"
        started = now()
        try:
            process = subprocess.Popen(guarded(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
        except OSError as exc:
            self.command(command_name, started, type(exc).__name__)
            self.record("client_error", container=container, error=type(exc).__name__)
            if plan:
                self.record_attempt(container, plan, port, False, None, None, type(exc).__name__, started)
            return False
        if process.stdout is None or process.stderr is None:
            process.kill()
            process.wait(timeout=3)
            raise RuntimeError("client output pipes unavailable")
        with self.lock:
            self.client_processes.add(process)
        try:
            process.wait(timeout=40 if plan else 14)
            stdout = process.stdout.read()
            stderr = process.stderr.read()
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
            self.command(command_name, started, f"timeout after {40 if plan else 14} seconds")
            self.record("client_error", container=container, error="timeout")
            if plan:
                self.record_attempt(container, plan, port, False, None, None, "timeout", started)
            return False
        finally:
            if process.stdin:
                process.stdin.close()
            with self.lock:
                self.client_processes.discard(process)
        fields = stdout.split()
        uploaded = downloaded = None
        try:
            if len(fields) == 9:
                uploaded, downloaded = int(fields[2]), int(fields[3])
            success = (
                process.returncode == 0 and len(fields) == 9 and fields[0:2] == ["200", "0"]
                and uploaded == (plan.upload if plan else (1024 if method == "POST" else 0))
                and downloaded == size and fields[5] == self.host["subnet"] + str(n + 1)
                and fields[7:] == [self.host["remote"], str(port)]
            )
        except ValueError:
            success = False
        self.command(command_name, started, f"exit={process.returncode} success={success}")
        self.record("client_request", container=container, attempt=attempt, version=version,
                    method=method, expected_response=size, result=fields if success else None,
                    error=stderr.strip()[:300] if not success else None, success=success)
        if plan:
            self.record_attempt(container, plan, port, success, uploaded, downloaded,
                                stderr.strip()[:300] if not success else None, started)
        return success

    def probe_token(self) -> str:
        return f"ETA-PAIR-DNS-{self.args.seed}"

    def tracked_command(self, command: list[str], timeout: int) -> subprocess.CompletedProcess:
        process = subprocess.Popen(guarded(command), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True)
        with self.lock:
            self.client_processes.add(process)
        try:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        finally:
            with self.lock:
                self.client_processes.discard(process)

    def preflight(self) -> None:
        try:
            if self.stop.wait(max(0, self.start_monotonic - 45 - time.monotonic())):
                return
            for n in range(1, self.args.pairs + 1):
                pid, _ = self.containers[n]
                command = ["nsenter", "-t", str(pid), "-n", sys.executable, str(SCRIPT),
                           "_probe", self.host["remote"], str(18200 + n), self.probe_token()]
                result = self.tracked_command(command, timeout=8)
                if result.returncode:
                    raise RuntimeError(f"port 53 or {18200 + n} blocked or unavailable: "
                                       f"{result.stderr.strip()[:200]}")
            if time.monotonic() >= self.start_monotonic - 1:
                raise RuntimeError("preflight did not finish before the scheduled start")
            self.record("profile_preflight", result="success")
            self.preflight_passed = True
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            self.reason = f"preflight failed: {exc}"
            self.stop.set()
            self.record("supervisor_error", error=self.reason)
        finally:
            self.profile_ready.set()

    def run_dns(self, n: int, plan: Attempt) -> bool:
        container = f'{self.host["prefix"]}_{n}'
        pid, _ = self.containers[n]
        command = ["nsenter", "-t", str(pid), "-n", sys.executable, str(SCRIPT),
                   "_dns", self.host["remote"], plan.name]
        started = now()
        try:
            verify_dns(self.host["remote"], self.probe_token(), self.host["local"])
            result = self.tracked_command(command, timeout=8)
            self.command("namespace DNS query", started, f"exit={result.returncode}")
            if result.returncode:
                self.record_attempt(container, plan, 53, False, None, None, result.stderr.strip()[:300], started)
                return False
            sizes = json.loads(result.stdout)
            self.record_attempt(container, plan, 53, True, sizes["sent"], sizes["received"], started=started)
            return True
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
            self.command("namespace DNS query", started, type(exc).__name__)
            self.record_attempt(container, plan, 53, False, None, None, str(exc)[:300], started)
            return False

    def apply_result(self, success: bool) -> bool:
        with self.lock:
            should_stop = self.policy.record(success)
            if should_stop:
                self.reason = "failure threshold exceeded"
                self.stop.set()
        return should_stop

    def profile_worker(self, n: int, events: list[Attempt]) -> None:
        self.profile_ready.wait()
        for index, event in enumerate(events, 1):
            if self.stop.is_set() or self.stop.wait(
                    max(0, self.start_monotonic + event.offset - time.monotonic())):
                return
            elapsed = time.monotonic() - self.start_monotonic
            baseline, test = PROFILES[self.args.profile]
            if elapsed >= baseline + test or (event.phase == "baseline" and elapsed >= baseline):
                if self.args.profile in UNATTENDED:
                    self.record("event_skipped", pair=n, offset=event.offset)
                    continue
                self.reason = "scheduled event missed its phase"
                self.record("supervisor_error", error=self.reason)
                self.stop.set()
                return
            started = now()
            try:
                success = self.run_dns(n, event) if event.kind == "dns" else self.run_client(n, index, event)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                self.record_attempt(f'{self.host["prefix"]}_{n}', event,
                                    53 if event.kind == "dns" else 18200 + (event.service or n),
                                    False, None, None, f"{type(exc).__name__}: {exc}", started)
                success = False
            if self.stop.is_set() or self.apply_result(success):
                return

    def profile_task(self, n: int, events: list[Attempt]) -> None:
        try:
            self.profile_worker(n, events)
        except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
            self.reason = f"profile worker {n} failed: {type(exc).__name__}: {exc}"
            self.stop.set()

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
            should_stop = self.apply_result(success)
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
                    "profile": self.args.profile,
                    "preflight": ("passed" if self.preflight_passed else
                                  "failed" if self.profile_ready.is_set() else "pending")
                    if self.args.profile else None,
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
        deadline = time.monotonic() + 2
        for process in processes:
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
        deadline = time.monotonic() + 1
        for process in processes:
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                self.record("cleanup_error", pid=process.pid, error="process did not exit after kill")
            if process in self.child_commands:
                name, started = self.child_commands[process]
                self.command(name, started, f"exit={process.returncode}")

    def serve(self) -> None:
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)

        def interrupted(signum, _frame):
            self.reason = f"signal {signum}"
            self.stop.set()

        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGINT, interrupted)
        deadline = time.monotonic() + self.args.max_seconds - CLEANUP_SECONDS
        control_path = self.state / "control.sock"
        workers: list[threading.Thread] = []
        with (self.state / "services.log").open("a", encoding="utf-8") as output:
            try:
                self.start_services(output)
                if self.args.start_at <= time.time() + 1:
                    raise RuntimeError("scheduled start elapsed before services were ready")
                if self.args.profile:
                    document = labels(self.args.profile, self.args.role, self.args.pairs,
                                      self.args.seed, self.args.start_at)
                    (self.state / "labels.json").write_text(json.dumps(document, indent=2) + "\n",
                                                            encoding="utf-8")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(str(control_path))
                    os.chmod(control_path, 0o600)
                    listener.listen(4)
                    listener.settimeout(0.5)
                    if self.args.profile:
                        workers = [threading.Thread(target=self.preflight, daemon=True)]
                        for n in range(1, self.args.pairs + 1):
                            tls, dns = schedule(self.args.profile, self.args.seed, self.args.role, n)
                            workers.extend(threading.Thread(target=self.profile_task, args=(n, stream),
                                                            daemon=True) for stream in (tls, dns))
                    else:
                        workers = [threading.Thread(target=self.worker, args=(n,), daemon=True)
                                   for n in range(1, self.args.pairs + 1)]
                    for worker in workers:
                        worker.start()
                    self.record("supervisor_started", role=self.args.role, pairs=self.args.pairs)
                    while not self.stop.is_set() and time.monotonic() < deadline:
                        failed = next((child for child in self.children if child.poll() is not None), None)
                        if failed is not None:
                            name, _ = self.child_commands[failed]
                            self.reason = f"{name} exited unexpectedly; check services.log for busy port"
                            self.stop.set()
                            break
                        if self.args.profile and time.monotonic() >= self.start_monotonic + self.args.duration:
                            if all(not worker.is_alive() for worker in workers):
                                self.reason = "profile complete"
                                self.stop.set()
                                break
                            if time.monotonic() >= self.start_monotonic + self.args.duration + 40:
                                self.reason = "profile drain timeout"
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
                self.profile_ready.set()
                self.terminate_children()
                join_deadline = time.monotonic() + 1
                for worker in workers:
                    if worker.ident is not None:
                        worker.join(timeout=max(0, join_deadline - time.monotonic()))
                if control_path.exists():
                    control_path.unlink()
                status = self.status()
                (self.state / "status.json").write_text(json.dumps(status, sort_keys=True) + "\n",
                                                         encoding="utf-8")
                self.record("supervisor_stopped", **status)


def summarize(state: Path) -> dict:
    totals: dict[str, dict[str, dict[str, int]]] = {}
    labels_path = state / "labels.json"
    if labels_path.is_file():
        document = json.loads(labels_path.read_text(encoding="utf-8"))
        for label in document["labels"]:
            totals.setdefault(label["container"], {}).setdefault(
                label["phase"], {"attempted": 0, "succeeded": 0})
    if totals and not (state / "attempts.jsonl").exists():
        return totals
    with (state / "attempts.jsonl").open(encoding="utf-8") as source:
        for line in source:
            entry = json.loads(line)
            counts = totals.setdefault(entry["container"], {}).setdefault(
                entry["phase"], {"attempted": 0, "succeeded": 0})
            counts["attempted"] += 1
            counts["succeeded"] += int(entry["result"] == "success")
    return totals


def main() -> None:
    if len(sys.argv) >= 5 and sys.argv[1] == "_exec":
        parent_death_guard(int(sys.argv[2]))
        os.execvp(sys.argv[3], sys.argv[3:])
    if len(sys.argv) >= 4 and sys.argv[1] in ("_dns", "_probe"):
        try:
            if sys.argv[1] == "_dns" and len(sys.argv) == 4:
                sent, received = dns_exchange(sys.argv[2], sys.argv[3])
                print(json.dumps({"sent": sent, "received": received}))
            elif sys.argv[1] == "_probe" and len(sys.argv) == 5:
                probe(sys.argv[2], int(sys.argv[3]), sys.argv[4])
            else:
                raise ValueError("invalid internal command")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
            sys.exit(1)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    for option in ("dry-run", "start", "status", "stop", "summary", "supervise"):
        action.add_argument(f"--{option}", action="store_true")
    parser.add_argument("--state", required=True)
    parser.add_argument("--role", choices=tuple(HOSTS))
    parser.add_argument("--pairs", type=int, default=1)
    parser.add_argument("--duration", type=int, default=120)
    parser.add_argument("--max-seconds", type=int, default=600)
    parser.add_argument("--start-at", type=int, default=0)
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--profile", choices=tuple(PROFILES))
    parser.add_argument("--seed", type=int)
    parser.add_argument("--ca")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args()
    state = Path(args.state).resolve()
    if args.summary:
        try:
            print(json.dumps(summarize(state), sort_keys=True))
        except (OSError, ValueError, KeyError) as exc:
            parser.exit(1, f"summary failed: {exc}\n")
        return
    if args.status or args.stop:
        try:
            print(json.dumps(control(state, "STOP" if args.stop else "STATUS"), sort_keys=True))
        except (OSError, ValueError) as exc:
            if args.status and (state / "status.json").is_file():
                print((state / "status.json").read_text(encoding="utf-8"), end="")
            else:
                parser.exit(1, f"supervisor control failed: {exc}\n")
        return
    if args.profile:
        args.duration = sum(PROFILES[args.profile])
    limit = DAY_MAX_SECONDS if args.profile in UNATTENDED else MAX_SECONDS
    if (args.role is None or not 1 <= args.pairs <= 10 or not 1 <= args.duration <= limit
            or not CLEANUP_SECONDS < args.max_seconds <= limit
            or args.duration + CLEANUP_SECONDS > args.max_seconds
            or args.interval < 1 or args.count < 0 or not args.ca or not args.cert or not args.key):
        parser.error("invalid role, limits, cadence, or TLS files")
    if args.profile and (args.pairs != 10 or args.seed is None or args.count):
        parser.error("profiles require --pairs 10, --seed, and --count 0")
    if args.dry_run:
        print(json.dumps({"role": args.role, "pairs": args.pairs, "duration": args.duration,
                          "max_seconds": args.max_seconds, "interval": args.interval,
                          "start_at": args.start_at, "count": args.count,
                          "profile": args.profile, "seed": args.seed}, sort_keys=True))
        return
    if args.start:
        if args.start_at <= time.time():
            parser.error("--start-at must be a future Unix timestamp")
        if args.profile and args.start_at < time.time() + 60:
            parser.error("profile start must be at least 60 seconds in the future")
        drain = 40 if args.profile else 0
        if args.start_at + args.duration + drain > time.time() + args.max_seconds - CLEANUP_SECONDS:
            parser.error("scheduled traffic and cleanup must fit inside the supervisor time limit")
        try:
            validate_tls_files(args)
        except (OSError, ValueError, ssl.SSLError) as exc:
            parser.exit(1, f"invalid TLS files: {exc}\n")
        state.mkdir(mode=0o700, parents=True, exist_ok=False)
        command = [sys.executable, str(SCRIPT), "--supervise", "--state", str(state),
                   "--role", args.role, "--pairs", str(args.pairs), "--duration", str(args.duration),
                   "--max-seconds", str(args.max_seconds), "--start-at", str(args.start_at),
                   "--interval", str(args.interval), "--count", str(args.count),
                   "--ca", args.ca, "--cert", args.cert, "--key", args.key]
        if args.profile:
            command.extend(["--profile", args.profile, "--seed", str(args.seed)])
        with (state / "supervisor.log").open("a", encoding="utf-8") as output:
            process = subprocess.Popen(["timeout", "--foreground", "--signal=TERM", "--kill-after=5s",
                                        f"{args.max_seconds - CLEANUP_SECONDS}s", *command],
                                       stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                                       start_new_session=True, close_fds=True)
        print(json.dumps({"pid": process.pid, "state": str(state)}))
        return
    Supervisor(args).serve()


if __name__ == "__main__":
    main()
