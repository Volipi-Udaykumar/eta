import os
import shutil
import subprocess
from pathlib import Path

from scripts.verify_demo_process import matches_command, verify_process


def test_main_store_cutoff_preserves_projection_profile(tmp_path):
    root = tmp_path / "workspace"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy(Path(__file__).resolve().parents[1] / "scripts/eta-demo.sh", scripts)
    state = root / ".run" / "eta-demo"
    state.mkdir(parents=True)
    (state / "fresh-since").write_text("2026-12-26T10:13:19Z\n")
    (state / "main-since").write_text("2026-12-26T10:23:00Z\n")
    python = root / ".venv" / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text('#!/bin/bash\n'
                      'if [[ "$1" == *eta_processor_runtime.py && "$2" == check ]]; then exit 1; fi\n'
                      'printf "db=%s\\nprojection=%s\\ncutoff=%s\\nsimulated=%s\\n" "$ETA_DB_PATH" "$ETA_PURE_LIVE_DB" "$ETA_LIVE_AFTER_UTC" "$HACKATHON_DEMO_MODE"\n')
    python.chmod(0o755)
    env = {key: value for key, value in os.environ.items() if not key.startswith("ETA_")}
    env["HACKATHON_DEMO_MODE"] = "true"
    result = subprocess.run(["/bin/bash", str(scripts / "eta-demo.sh"), "status"],
                            cwd=root, env=env, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    assert f"db={root}/data/eta-fresh-20261226102300.sqlite3" in result.stdout
    assert f"projection={root}/data/pure-live-fresh-20261226101319.sqlite3" in result.stdout
    assert "cutoff=2026-12-26T10:23:00Z" in result.stdout
    assert "simulated=false" in result.stdout

    (state / "main-since").write_text("2026-12-26T10:12:00Z\n")
    result = subprocess.run(["/bin/bash", str(scripts / "eta-demo.sh"), "status"],
                            cwd=root, env=env, text=True, capture_output=True, check=False)
    assert result.returncode != 0
    assert "Invalid main-store cutoff" in result.stderr


def test_status_is_read_only_when_pid_cannot_be_inspected(tmp_path):
    root = tmp_path / "workspace"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy(Path(__file__).resolve().parents[1] / "scripts/eta-demo.sh", scripts)
    state = root / ".run" / "eta-demo"
    state.mkdir(parents=True)
    pid_file = state / "api.pid"
    pid_file.write_text("12345\nsaved start\n")
    (state / "lock").mkdir()

    python = root / ".venv" / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text("#!/bin/bash\nexit 0\n")
    python.chmod(0o755)
    commands = tmp_path / "commands"
    commands.mkdir()
    for name, body in (("ps", "exit 1"), ("curl", "exit 0")):
        command = commands / name
        command.write_text(f"#!/bin/bash\n{body}\n")
        command.chmod(0o755)
    shell_env = tmp_path / "shell-env"
    shell_env.write_text('kill() { echo "unexpected kill" >&2; return 7; }\n')
    env = {**os.environ, "PATH": f"{commands}:{os.environ['PATH']}", "BASH_ENV": str(shell_env)}

    result = subprocess.run(
        ["/bin/bash", str(scripts / "eta-demo.sh"), "status"],
        cwd=root, env=env, text=True, capture_output=True, check=False,
    )
    assert result.returncode == 0
    assert "process status unavailable" in result.stderr
    assert "ownership unverified" in result.stdout
    assert "unexpected kill" not in result.stderr
    assert pid_file.read_text() == "12345\nsaved start\n"
    assert (state / "lock").is_dir()


def test_owned_process_with_equivalent_workspace_path(tmp_path):
    root = tmp_path / "workspace"
    bin_dir = root / ".venv" / "bin"
    bin_dir.mkdir(parents=True)
    python = bin_dir / "python"
    python.touch()
    alias = tmp_path / "alias"
    alias.symlink_to(root, target_is_directory=True)
    other_bin = tmp_path / "other" / ".venv" / "bin"
    other_bin.mkdir(parents=True)
    (other_bin / "python").symlink_to(python)

    api = f"{alias}/.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8001"
    processor = f"{alias}/.venv/bin/python -u amx_processor.py --spool test"
    assert matches_command(api, "api", str(python), "8001")
    assert matches_command(processor, "processor", str(python), "8001")
    assert not matches_command(api, "api", str(python), "8002")
    assert not matches_command(api + " --unexpected", "api", str(python), "8001")
    assert not matches_command(
        f"{other_bin}/python -u amx_processor.py --spool test", "processor", str(python), "8001"
    )
    assert not matches_command(f"{alias}/.venv/bin/python -u amx_processor.py ",
                               "processor", str(python), "8001")


def test_kernel_executable_must_match_even_when_command_matches(tmp_path):
    python = tmp_path / "python"
    python.touch()
    alias = tmp_path / "python-alias"
    alias.symlink_to(python)
    other = tmp_path / "other"
    other.touch()
    command = f"{python} -m uvicorn main:app --host 127.0.0.1 --port 8001"
    assert verify_process(command, "api", str(python), "8001", 42, "started", "started",
                          lookup=lambda _: str(alias)) == "verified"
    assert verify_process(command, "api", str(python), "8001", 42, "started", "reused",
                          lookup=lambda _: str(alias)) == "start time mismatch"
    assert verify_process(command, "api", str(python), "8001", 42, "started", "started",
                          lookup=lambda _: str(other)) == "kernel executable mismatch"
    assert verify_process(command, "api", str(python), "8001", 42, "started", "started",
                          lookup=lambda _: str(tmp_path / "missing")) == "kernel executable unavailable"
    assert verify_process(command, "api", str(python), "8002", 42, "started", "started",
                          lookup=lambda _: str(alias)) == "command or argument executable mismatch"
