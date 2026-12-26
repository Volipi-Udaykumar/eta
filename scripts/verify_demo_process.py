"""Verify a managed command without exposing its arguments."""

import os
import sys
import ctypes
import ctypes.util
from pathlib import Path


def matches_command(command: str, name: str, expected_python: str, port: str) -> bool:
    if name == "api":
        suffix = f" -m uvicorn main:app --host 127.0.0.1 --port {port}"
        if not command.endswith(suffix):
            return False
        executable = command[:-len(suffix)]
    elif name == "processor":
        marker = " -u amx_processor.py "
        if marker not in command:
            return False
        executable, arguments = command.split(marker, 1)
        if not arguments:
            return False
    else:
        return False
    try:
        return (os.path.samefile(executable, expected_python)
                and os.path.samefile(Path(executable).parent, Path(expected_python).parent))
    except OSError:
        return False


def kernel_executable(pid: int) -> str:
    if sys.platform != "darwin":
        raise OSError("Kernel process executable lookup is unavailable.")
    library = ctypes.util.find_library("proc")
    if library is None:
        raise OSError("Process inspection library is unavailable.")
    proc = ctypes.CDLL(library, use_errno=True)
    proc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    proc.proc_pidpath.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(4096)
    if proc.proc_pidpath(pid, buffer, len(buffer)) <= 0:
        raise OSError("Kernel process executable lookup failed.")
    return os.fsdecode(buffer.value)


def verify_process(command: str, name: str, expected_python: str, port: str, pid: int,
                   expected_start: str, actual_start: str,
                   *, lookup=kernel_executable) -> str:
    if not expected_start or expected_start != actual_start:
        return "start time mismatch"
    if not matches_command(command, name, expected_python, port):
        return "command or argument executable mismatch"
    try:
        actual = os.path.realpath(lookup(pid))
        expected = os.path.realpath(expected_python)
        if not os.path.samefile(actual, expected):
            return "kernel executable mismatch"
    except (OSError, ValueError):
        return "kernel executable unavailable"
    return "verified"


if __name__ == "__main__":
    name, python, port, pid, expected_start, actual_start = sys.argv[1:]
    result = verify_process(sys.stdin.read(), name, python, port, int(pid), expected_start, actual_start)
    print(result)
    sys.exit(0 if result == "verified" else 1)
