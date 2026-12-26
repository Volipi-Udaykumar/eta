"""Database-scoped processor ownership and read-only process diagnostics."""

import argparse
import errno
import fcntl
import json
import os
import re
import subprocess
from pathlib import Path
from uuid import uuid4


PROJECT_ROOT = Path(__file__).resolve().parent


def database_path() -> Path:
    return Path(os.environ.get("ETA_DB_PATH", str(PROJECT_ROOT / "data/eta.sqlite3"))).expanduser().resolve()


def same_database(first, second) -> bool:
    first, second = Path(first).expanduser().resolve(), Path(second).expanduser().resolve()
    if first.exists() and second.exists():
        return first.samefile(second)
    return first == second


class ProcessorAlreadyRunning(OSError):
    pass


class ProcessorLock:
    def __init__(self, database):
        self.database = Path(database).expanduser().resolve()
        self.path = self.database.with_name(self.database.name + ".processor.lock")
        self.instance_id = str(uuid4())
        self.pid = os.getpid()
        self.fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(self.fd)
            self.fd = None
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                raise ProcessorAlreadyRunning("Processor already running for this database.") from None
            raise
        try:
            os.ftruncate(self.fd, 0)
            os.write(self.fd, json.dumps({"instance_id": self.instance_id, "pid": self.pid}).encode())
            os.fsync(self.fd)
        except OSError:
            self.__exit__()
            raise
        return self

    def verify(self, database):
        if self.fd is None or self.pid != os.getpid() or not same_database(self.database, database):
            raise ProcessorAlreadyRunning("Processor health update requires the database lock owner.")
        if os.fstat(self.fd).st_ino != self.path.stat().st_ino:
            raise ProcessorAlreadyRunning("Processor lock file changed; refusing health update.")

    def __exit__(self, *args):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def lock_held(database) -> bool:
    path = Path(database).resolve()
    path = path.with_name(path.name + ".processor.lock")
    if not path.exists():
        return False
    fd = os.open(path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                return True
            raise
        return False
    finally:
        os.close(fd)


def lock_owner(database) -> dict | None:
    if not lock_held(database):
        return None
    path = Path(database).resolve()
    path = path.with_name(path.name + ".processor.lock")
    try:
        value = json.loads(path.read_text())
    except (ValueError, OSError):
        return None
    return value if isinstance(value, dict) else None


def process_directory(pid: int) -> Path | None:
    proc = Path(f"/proc/{pid}/cwd")
    if proc.exists():
        return proc.resolve()
    result = subprocess.run(["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                            capture_output=True, text=True, check=False)
    for line in result.stdout.splitlines():
        if line.startswith("n"):
            return Path(line[1:]).resolve()
    return None


def process_database(pid: int, cwd: Path) -> Path | None:
    environ = Path(f"/proc/{pid}/environ")
    if environ.exists():
        values = environ.read_bytes().split(b"\0")
        value = next((item[len(b"ETA_DB_PATH="):].decode()
                      for item in values if item.startswith(b"ETA_DB_PATH=")), None)
    else:
        result = subprocess.run(["ps", "eww", "-p", str(pid), "-o", "command="],
                                capture_output=True, text=True, check=False)
        if result.returncode or not result.stdout.strip():
            return None
        match = re.search(r"(?:^|\s)ETA_DB_PATH=(.*?)(?=\s[A-Za-z_][A-Za-z0-9_]*=|$)",
                          result.stdout.strip())
        value = match.group(1) if match else None
    path = Path(value).expanduser() if value else cwd / "data/eta.sqlite3"
    return (path if path.is_absolute() else cwd / path).resolve()


def processor_command(command: str, root: Path, cwd: Path) -> bool:
    command = command.strip()
    for boundary in re.finditer(r"\s+", command):
        executable = command[:boundary.start()]
        argument = command[boundary.end():]
        if argument.startswith("-u "):
            argument = argument[3:]
        marker = "amx_processor.py"
        end = argument.find(marker)
        if end < 0:
            continue
        end += len(marker)
        if len(argument) > end and not argument[end].isspace():
            continue
        if not re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", Path(executable).name):
            continue
        script = Path(argument[:end])
        script = script if script.is_absolute() else cwd / script
        try:
            if script.samefile(root / marker):
                return True
        except FileNotFoundError:
            continue
    return False


def project_processors(root: Path, database: Path) -> list[dict]:
    owner = lock_owner(database)
    output = subprocess.check_output(["ps", "-ww", "-axo", "pid=,command="], text=True)
    result = []
    for line in output.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit() or "amx_processor.py" not in parts[1]:
            continue
        pid = int(parts[0])
        try:
            cwd = process_directory(pid)
            if cwd is None or not processor_command(parts[1], root, cwd):
                continue
            if owner is None or owner.get("pid") != pid:
                candidate_database = process_database(pid, cwd)
                if candidate_database is None:
                    raise OSError("Cannot verify candidate processor database.")
                if not same_database(candidate_database, database):
                    continue
        except ProcessLookupError:
            continue
        result.append({"pid": pid, "command": "python [-u] amx_processor.py [arguments redacted]"})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "check"))
    args = parser.parse_args()
    database = database_path()
    try:
        workers = project_processors(PROJECT_ROOT, database)
        held = lock_held(database)
    except (OSError, subprocess.SubprocessError):
        print("Cannot verify processor ownership; refusing another start.")
        return 2
    if args.action == "check":
        return 0 if workers or held else 1
    print(f"Processor database: {database}")
    print(f"Processor lock: {'held' if held else 'not held (legacy workers may be unprotected)'}")
    for worker in workers:
        print(f"Verified processor PID {worker['pid']}: {worker['command']}")
    if len(workers) > 1:
        print("WARNING: multiple verified processors; owner-verified cleanup required. No processes stopped.")
    elif not workers:
        print("No verified project/database processor found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
