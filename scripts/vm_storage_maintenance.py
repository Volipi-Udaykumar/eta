#!/usr/bin/env python3
"""Check VM storage and keep seven days of SQLite backup snapshots."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.sync_from_vm import backup_snapshot, open_existing  # noqa: E402


BACKUP_NAME = re.compile(r"eta-(main|pure)-(\d{8})\.sqlite3\Z")


def warn_disk(path: str | Path, minimum_mib: int = 4096) -> bool:
    if minimum_mib < 1:
        raise ValueError("Minimum free space must be positive")
    free = shutil.disk_usage(Path(path)).free
    low = free < minimum_mib * 1024 * 1024
    print(("WARNING: " if low else "OK: ") + "VM storage free={} MiB; warning threshold={} MiB".format(
        free // (1024 * 1024), minimum_mib), flush=True)
    return low


def backup_daily(main_db: str | Path, pure_db: str | Path, directory: str | Path,
                 *, now: datetime | None = None) -> list[str]:
    timestamp = now or datetime.now(timezone.utc)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Backup date must be timezone-aware")
    day = timestamp.astimezone(timezone.utc).date()
    root = Path(directory).expanduser().resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    sources = {"main": Path(main_db).expanduser().resolve(strict=True),
               "pure": Path(pure_db).expanduser().resolve(strict=True)}
    if sources["main"].samefile(sources["pure"]):
        raise ValueError("Main and projection databases must be separate")
    created = []
    with tempfile.TemporaryDirectory(prefix=".eta-backup-", dir=root) as temporary:
        pending = []
        for kind, source in sources.items():
            name = "eta-{}-{}.sqlite3".format(kind, day.strftime("%Y%m%d"))
            final = root / name
            if final.exists() or final.is_symlink():
                if final.is_symlink() or not final.is_file():
                    raise ValueError("Existing backup is not a regular file")
                with closing(open_existing(final, readonly=True)) as existing:
                    if existing.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise ValueError("Existing backup failed integrity check")
                continue
            staged = Path(temporary) / name
            backup_snapshot(source, staged)
            pending.append((staged, final))
        for staged, final in pending:
            os.link(staged, final)
            created.append(final.name)
    cutoff = day - timedelta(days=6)
    for item in root.iterdir():
        match = BACKUP_NAME.fullmatch(item.name)
        if not match or item.is_symlink() or not item.is_file():
            continue
        try:
            backup_day = datetime.strptime(match.group(2), "%Y%m%d").date()
        except ValueError:
            continue
        if backup_day < cutoff:
            item.unlink()
    return created


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "backup"))
    parser.add_argument("--path", default="/var/lib/eta-processor")
    parser.add_argument("--minimum-free-mib", type=int, default=4096)
    parser.add_argument("--main-db", default="/var/lib/eta-processor/eta.sqlite3")
    parser.add_argument("--pure-db", default="/var/lib/eta-processor/pure-live.sqlite3")
    parser.add_argument("--backup-dir", default="/var/lib/eta-processor/backups")
    args = parser.parse_args(argv)
    warn_disk(args.path, args.minimum_free_mib)
    if args.action == "backup":
        print("Created backups: " + ", ".join(backup_daily(args.main_db, args.pure_db, args.backup_dir)), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, sqlite3.Error, ValueError) as exc:
        print("VM storage maintenance failed: " + str(exc), file=sys.stderr)
        raise SystemExit(1)