import sqlite3
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from eta_engine import Store
from eta_live_store import PureLiveStore
from eta_processor_runtime import ProcessorAlreadyRunning, ProcessorLock
from scripts.sync_from_vm import (apply_delta, backup_snapshot, build_bundle, build_manifest, compare_manifest,
                                  merge_main, plan_delta, read_bundle, ssh_command, sync_cycle, update_pure_live)
from scripts.vm_storage_maintenance import backup_daily, warn_disk
from ui.main import app, live_health, sync_status


class MainSyncTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "vm.sqlite3"
        self.destination = self.root / "laptop.sqlite3"
        Store(str(self.source))
        Store(str(self.destination))

    def insert(self, path, evidence, received="2026-01-01T00:00:00+00:00", payload="{}", trusted=False):
        with sqlite3.connect(path) as db:
            db.execute("INSERT INTO metadata VALUES (?,?,?,?,?,?,?,?)",
                       (evidence, "exporter", "live", "192.0.2.1", received,
                        received, payload, len(payload.encode())))
            db.execute("INSERT INTO metadata_sessions VALUES (?,?,?)", (evidence, "key-" + evidence, "generation"))
            if trusted:
                db.execute("INSERT INTO trusted_amx_records VALUES (?)", (evidence,))

    def scalar(self, query, values=()):
        with sqlite3.connect(self.destination) as db:
            return db.execute(query, values).fetchone()[0]

    def test_first_and_repeated_sync_preserve_linked_reports(self):
        self.insert(self.source, "flow", payload='{"version":2}', trusted=True)
        self.insert(self.destination, "flow", payload='{"version":1}', trusted=True)
        with sqlite3.connect(self.destination) as db:
            db.execute("INSERT INTO hunt_processed VALUES (?)", ("flow",))
            db.execute("INSERT INTO investigations VALUES (?,?,?,?,?)", ("report", "now", "192.0.2.1", "live", "{}"))
        self.assertEqual(merge_main(self.source, self.destination)["metadata"], 1)
        merge_main(self.source, self.destination)
        self.assertEqual(self.scalar("SELECT record_json FROM metadata WHERE evidence_id='flow'"), '{"version":2}')
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata_sessions"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM hunt_processed"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM investigations"), 1)

    def test_late_trust_flag_and_remote_revocation_are_reconciled(self):
        self.insert(self.source, "old")
        self.insert(self.destination, "local-only", trusted=True)
        merge_main(self.source, self.destination)
        with sqlite3.connect(self.source) as db:
            db.execute("INSERT INTO trusted_amx_records VALUES (?)", ("old",))
        merge_main(self.source, self.destination)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records WHERE evidence_id='old'"), 1)
        with sqlite3.connect(self.source) as db:
            db.execute("DELETE FROM trusted_amx_records WHERE evidence_id='old'")
        merge_main(self.source, self.destination)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records WHERE evidence_id='old'"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records WHERE evidence_id='local-only'"), 1)

    def test_outage_and_updated_row_are_caught_up(self):
        self.insert(self.source, "early", received="2026-01-01T00:00:00+00:00")
        merge_main(self.source, self.destination)
        self.insert(self.source, "late", received="2026-01-01T12:00:00+00:00")
        with sqlite3.connect(self.source) as db:
            db.execute("UPDATE metadata SET record_json=? WHERE evidence_id='early'", ('{"updated":true}',))
        merge_main(self.source, self.destination)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata"), 2)
        self.assertEqual(self.scalar("SELECT record_json FROM metadata WHERE evidence_id='early'"), '{"updated":true}')

    def test_interrupted_sync_leaves_main_database_unchanged(self):
        self.insert(self.source, "flow", trusted=True)
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            merge_main(self.source, self.destination, before_commit=lambda: (_ for _ in ()).throw(RuntimeError("interrupted")))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata_sessions"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records"), 0)

    def test_existing_processor_lock_blocks_sync(self):
        with ProcessorLock(self.destination):
            with self.assertRaises(ProcessorAlreadyRunning):
                merge_main(self.source, self.destination)

    def test_same_source_and_destination_are_rejected(self):
        with self.assertRaises(ValueError):
            merge_main(self.destination, self.destination)

    def test_delta_detects_old_updates_and_late_trust_with_one_hour_overlap(self):
        self.insert(self.source, "old", received="2026-01-01T00:00:00+00:00")
        self.insert(self.source, "recent", received="2026-01-01T11:30:00+00:00")
        merge_main(self.source, self.destination)
        manifest = build_manifest(self.destination)
        watermark = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        unchanged = plan_delta(self.source, manifest, since=watermark)
        self.assertEqual([row["metadata"]["evidence_id"] for row in unchanged["entities"]], ["recent"])
        with sqlite3.connect(self.source) as db:
            db.execute("INSERT INTO trusted_amx_records VALUES (?)", ("old",))
        changed = plan_delta(self.source, manifest, since=watermark)
        self.assertEqual({row["metadata"]["evidence_id"] for row in changed["entities"]}, {"old", "recent"})
        self.assertEqual(changed["different_before"], 1)

    def test_unknown_vm_columns_fail_closed_instead_of_silent_data_loss(self):
        with sqlite3.connect(self.source) as db:
            db.execute("ALTER TABLE metadata ADD COLUMN new_vm_field TEXT")
        with self.assertRaisesRegex(ValueError, "Incompatible VM schema"):
            plan_delta(self.source, {})

    def test_delta_catches_all_rows_after_twelve_hour_outage(self):
        self.insert(self.source, "before", received="2026-01-01T00:00:00+00:00")
        merge_main(self.source, self.destination)
        manifest = build_manifest(self.destination)
        self.insert(self.source, "during", received="2026-01-01T06:00:00+00:00")
        self.insert(self.source, "after", received="2026-01-01T12:00:00+00:00")
        result = plan_delta(self.source, manifest, since=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc))
        self.assertEqual({row["metadata"]["evidence_id"] for row in result["entities"]}, {"before", "during", "after"})
        self.assertEqual(result["missing_before"], 2)

    def test_apply_delta_updates_existing_rows_and_preserves_reports(self):
        self.insert(self.source, "flow", payload='{"version":2}', trusted=True)
        self.insert(self.destination, "flow", payload='{"version":1}')
        with sqlite3.connect(self.destination) as db:
            db.execute("INSERT INTO hunt_processed VALUES (?)", ("flow",))
            db.execute("INSERT INTO investigations VALUES (?,?,?,?,?)", ("report", "now", "192.0.2.1", "live", "{}"))
        delta = plan_delta(self.source, build_manifest(self.destination))
        stats = apply_delta(self.destination, delta)
        self.assertEqual(stats["different_before"], 1)
        self.assertEqual(self.scalar("SELECT record_json FROM metadata WHERE evidence_id='flow'"), '{"version":2}')
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM hunt_processed"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM investigations"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM vm_sync_state"), 1)

    def test_interrupted_delta_rolls_back_metadata_and_status(self):
        self.insert(self.source, "flow", trusted=True)
        delta = plan_delta(self.source, build_manifest(self.destination))
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            apply_delta(self.destination, delta, before_commit=lambda: (_ for _ in ()).throw(RuntimeError("interrupted")))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata_sessions"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='vm_sync_state'"), 0)

    def test_incomplete_delta_is_rejected_without_writing(self):
        self.insert(self.source, "flow")
        delta = plan_delta(self.source, build_manifest(self.destination))
        delta["entities"] = []
        with self.assertRaisesRegex(ValueError, "did not reconcile"):
            apply_delta(self.destination, delta)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata"), 0)

    def test_dashboard_sync_status_changes_to_stale_after_five_minutes(self):
        with Store(str(self.destination)).connect() as db:
            self.assertEqual(sync_status(db, datetime(2026, 1, 1, tzinfo=timezone.utc))["status"], "not_configured")
        apply_delta(self.destination, plan_delta(self.source, build_manifest(self.destination)))
        with Store(str(self.destination)).connect() as db:
            db.execute("UPDATE vm_sync_state SET last_success_at=?", ("2026-01-01T00:00:00+00:00",))
            current = sync_status(db, datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc))
            stale = sync_status(db, datetime(2026, 1, 1, 0, 5, 1, tzinfo=timezone.utc))
            self.assertEqual((current["status"], current["lag_seconds"]), ("current", 300))
            self.assertEqual((stale["status"], stale["lag_seconds"]), ("stale", 301))

    def test_sync_status_endpoint_is_loopback_read_only(self):
        apply_delta(self.destination, plan_delta(self.source, build_manifest(self.destination)))
        client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234))
        with patch("ui.main.get_service", return_value=SimpleNamespace(store=Store(str(self.destination)))):
            response = client.get("/api/local/sync-status")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(response.json()["status"], "current")
            self.assertEqual(client.get("/api/local/sync-status", headers={"origin": "https://example.com"}).status_code, 403)

    def test_remote_health_does_not_claim_vm_pid_is_a_local_processor(self):
        self.insert(self.source, "flow")
        Store(str(self.source)).record_processor_health(True, 10, "ssh")
        apply_delta(self.destination, plan_delta(self.source, build_manifest(self.destination)))
        with Store(str(self.destination)).connect() as db, \
                patch.dict("os.environ", {"ETA_REMOTE_SYNC_MODE": "1"}), \
                patch("ui.main.lock_owner", side_effect=AssertionError("local lock must not prove remote ownership")):
            checked = datetime.fromisoformat(db.execute("SELECT checked_at FROM processor_health").fetchone()[0])
            _, poller = live_health(db, checked)
        self.assertEqual(poller["processor"]["status"], "remote_unverified")

    def test_remote_mode_refuses_local_processor_launcher(self):
        script = Path(__file__).resolve().parents[1] / "deploy/run_local_demo.sh"
        result = subprocess.run(["bash", str(script), "processor"],
                                env={**os.environ, "ETA_REMOTE_SYNC_MODE": "1"},
                                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("forbids a laptop processor", result.stderr)

    def test_remote_mode_refuses_other_projection_writers(self):
        projection = self.root / "projection.sqlite3"
        with patch.dict("os.environ", {"ETA_REMOTE_SYNC_MODE": "1"}):
            with self.assertRaises(PermissionError):
                PureLiveStore(projection)
        self.assertFalse(projection.exists())

    def test_remote_mode_refuses_processor_main_before_opening_database(self):
        from amx_processor import main
        with patch.dict("os.environ", {"ETA_REMOTE_SYNC_MODE": "1", "ETA_DB_PATH": str(self.destination)}), \
                patch.object(sys, "argv", ["amx_processor.py", "--spool", str(self.root / "unused.sqlite3")]):
            self.assertEqual(main(), 1)
        self.assertFalse((self.root / "unused.sqlite3").exists())

    def test_delta_reconciles_revoked_trust_on_old_row(self):
        self.insert(self.source, "flow")
        self.insert(self.destination, "flow", trusted=True)
        delta = plan_delta(self.source, build_manifest(self.destination))
        apply_delta(self.destination, delta)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records"), 0)

    def test_backup_snapshot_does_not_replace_existing_files(self):
        self.insert(self.source, "flow")
        snapshot = self.root / "snapshot.sqlite3"
        backup_snapshot(self.source, snapshot)
        with sqlite3.connect(snapshot) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM metadata").fetchone()[0], 1)
        with self.assertRaises(FileExistsError):
            backup_snapshot(self.source, snapshot)

    def test_pure_live_backup_updates_existing_projection(self):
        source = self.root / "vm-projection.sqlite3"
        destination = self.root / "laptop-projection.sqlite3"
        PureLiveStore(source)
        PureLiveStore(destination)
        with sqlite3.connect(source) as db:
            db.execute("INSERT INTO projection_health VALUES (1,?,?,?,?)", ("2026-01-01T00:00:00+00:00", 3, 0, None))
        inode = destination.stat().st_ino
        update_pure_live(source, destination)
        with sqlite3.connect(destination) as db:
            self.assertEqual(db.execute("SELECT accepted FROM projection_health").fetchone()[0], 3)
        self.assertEqual(destination.stat().st_ino, inode)

    def test_pure_live_rejects_non_projection_database(self):
        destination = self.root / "projection.sqlite3"
        PureLiveStore(destination)
        with self.assertRaises(ValueError):
            update_pure_live(self.source, destination)

    def test_pure_live_rejects_unexpected_projection_columns(self):
        source = self.root / "vm-projection.sqlite3"
        destination = self.root / "laptop-projection.sqlite3"
        PureLiveStore(source)
        PureLiveStore(destination)
        with sqlite3.connect(source) as db:
            db.execute("ALTER TABLE live_flows ADD COLUMN unexpected TEXT")
        with self.assertRaisesRegex(ValueError, "Incompatible projection schema"):
            update_pure_live(source, destination)
        with sqlite3.connect(destination) as db:
            self.assertNotIn("unexpected", {row[1] for row in db.execute("PRAGMA table_info(live_flows)")})

    def test_manifest_comparison_reports_missing_and_different(self):
        self.assertEqual(compare_manifest({"same": "a", "changed": "b", "missing": "c"},
                                          {"same": "a", "changed": "x", "local-only": "z"}), (1, 1))

    def test_bundle_contains_only_changed_main_rows_and_projection_backup(self):
        self.insert(self.source, "old", received="2026-01-01T00:00:00+00:00")
        self.insert(self.source, "recent", received="2026-01-01T11:30:00+00:00")
        merge_main(self.source, self.destination)
        projection = self.root / "projection.sqlite3"
        PureLiveStore(projection)
        bundle = self.root / "bundle.tar.gz"
        stats = build_bundle(self.source, projection, build_manifest(self.destination), bundle,
                             since=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(stats["transferred_rows"], 1)
        unpacked = self.root / "unpacked"
        unpacked.mkdir()
        delta, projection_copy = read_bundle(bundle, unpacked)
        self.assertEqual([row["metadata"]["evidence_id"] for row in delta["entities"]], ["recent"])
        self.assertEqual(delta["vm_rows"], 2)
        with sqlite3.connect(projection_copy) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_bundle_rejects_unexpected_archive_paths(self):
        bundle = self.root / "unsafe.tar.gz"
        with tarfile.open(bundle, "w:gz") as archive:
            for name in ("delta.json", "../pure.sqlite3"):
                entry = tarfile.TarInfo(name)
                entry.size = 2
                archive.addfile(entry, io.BytesIO(b"{}"))
        unpacked = self.root / "unpacked"
        unpacked.mkdir()
        with self.assertRaises(ValueError):
            read_bundle(bundle, unpacked)

    def test_complete_cycle_catches_up_and_updates_existing_projection(self):
        source_projection = self.root / "vm-projection.sqlite3"
        target_projection = self.root / "laptop-projection.sqlite3"
        PureLiveStore(source_projection)
        PureLiveStore(target_projection)
        self.insert(self.source, "first", received="2026-01-01T00:00:00+00:00")
        with sqlite3.connect(source_projection) as db:
            db.execute("INSERT INTO projection_health VALUES (1,?,?,?,?)", ("2026-01-01T00:00:00+00:00", 1, 0, None))

        def fetch(manifest, since, output):
            build_bundle(self.source, source_projection, manifest, output, since=since)

        initial = sync_cycle(self.destination, target_projection, fetch)
        self.assertEqual((initial["vm_rows"], initial["laptop_rows"], initial["missing"], initial["different"]),
                         (1, 1, 0, 0))
        self.assertEqual(initial["projection_commit"], "independent")
        self.insert(self.source, "after-outage", received="2026-01-01T12:00:00+00:00", trusted=True)
        with sqlite3.connect(self.source) as db:
            db.execute("UPDATE metadata SET record_json=? WHERE evidence_id='first'", ('{"updated":true}',))
        repeated = sync_cycle(self.destination, target_projection, fetch)
        self.assertEqual((repeated["vm_rows"], repeated["laptop_rows"], repeated["missing"], repeated["different"]),
                         (2, 2, 0, 0))
        self.assertEqual(self.scalar("SELECT record_json FROM metadata WHERE evidence_id='first'"), '{"updated":true}')
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM trusted_amx_records"), 1)
        with sqlite3.connect(target_projection) as db:
            self.assertEqual(db.execute("SELECT accepted FROM projection_health").fetchone()[0], 1)

    def test_interrupted_cycle_keeps_main_unchanged_projection_independent(self):
        source_projection = self.root / "vm-projection.sqlite3"
        target_projection = self.root / "laptop-projection.sqlite3"
        PureLiveStore(source_projection)
        PureLiveStore(target_projection)
        self.insert(self.source, "flow")
        with sqlite3.connect(source_projection) as db:
            db.execute("INSERT INTO projection_health VALUES (1,?,?,?,?)", ("2026-01-01T00:00:00+00:00", 7, 0, None))

        def fetch(manifest, since, output):
            build_bundle(self.source, source_projection, manifest, output, since=since)

        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            sync_cycle(self.destination, target_projection, fetch,
                       before_main_commit=lambda: (_ for _ in ()).throw(RuntimeError("interrupted")))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='vm_sync_state'"), 0)
        with sqlite3.connect(target_projection) as db:
            self.assertEqual(db.execute("SELECT accepted FROM projection_health").fetchone()[0], 7)

    def test_incomplete_delta_does_not_update_either_database(self):
        source_projection = self.root / "vm-projection.sqlite3"
        target_projection = self.root / "laptop-projection.sqlite3"
        PureLiveStore(source_projection)
        PureLiveStore(target_projection)
        self.insert(self.source, "flow")

        def fetch(manifest, since, output):
            delta = plan_delta(self.source, manifest, since=since)
            delta["entities"] = []
            payload = json.dumps(delta).encode()
            with tarfile.open(output, "w:gz") as archive:
                entry = tarfile.TarInfo("delta.json")
                entry.size = len(payload)
                archive.addfile(entry, io.BytesIO(payload))
                archive.add(source_projection, arcname="pure.sqlite3")

        with self.assertRaisesRegex(ValueError, "delta is incomplete"):
            sync_cycle(self.destination, target_projection, fetch)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM metadata"), 0)
        with sqlite3.connect(target_projection) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM projection_health").fetchone()[0], 0)

    def test_sync_lock_blocks_processor_for_entire_fetch(self):
        source_projection = self.root / "vm-projection.sqlite3"
        target_projection = self.root / "laptop-projection.sqlite3"
        PureLiveStore(source_projection)
        PureLiveStore(target_projection)

        def fetch(manifest, since, output):
            with self.assertRaises(ProcessorAlreadyRunning):
                with ProcessorLock(self.destination):
                    pass
            build_bundle(self.source, source_projection, manifest, output, since=since)

        sync_cycle(self.destination, target_projection, fetch)

    def test_ssh_command_requires_strict_host_keys_for_both_hops(self):
        identity = self.root / "identity"
        hosts = self.root / "known-hosts"
        identity.touch()
        hosts.touch()
        command = ssh_command("eta@vm.example", identity, hosts, "/opt/eta/scripts/sync_from_vm.py",
                              "/var/lib/eta/main.sqlite3", "/var/lib/eta/pure.sqlite3", jump="jump@example.org")
        self.assertIn("StrictHostKeyChecking=yes", command)
        proxy = next(item for item in command if item.startswith("ProxyCommand="))
        self.assertIn("StrictHostKeyChecking=yes", proxy)
        self.assertIn("UserKnownHostsFile=", proxy)
        with self.assertRaises(ValueError):
            ssh_command("eta@vm.example;touch", identity, hosts, "/opt/eta/scripts/sync_from_vm.py",
                        "/var/lib/eta/main.sqlite3", "/var/lib/eta/pure.sqlite3")

    def test_export_cli_writes_a_readable_snapshot_bundle(self):
        projection = self.root / "projection.sqlite3"
        PureLiveStore(projection)
        self.insert(self.source, "flow")
        bundle = self.root / "export.tar.gz"
        script = Path(__file__).resolve().parents[1] / "scripts/sync_from_vm.py"
        with bundle.open("wb") as output:
            result = subprocess.run([sys.executable, str(script), "--export", "--main-db", str(self.source),
                                     "--pure-db", str(projection)], input=json.dumps({"manifest": {}, "since": None}),
                                    text=True, stdout=output, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        unpacked = self.root / "unpacked"
        unpacked.mkdir()
        delta, _ = read_bundle(bundle, unpacked)
        self.assertEqual(delta["vm_rows"], 1)
        self.assertEqual(delta["entities"][0]["metadata"]["evidence_id"], "flow")

    def test_daily_backup_retains_seven_utc_days_and_unrelated_files(self):
        projection = self.root / "projection.sqlite3"
        PureLiveStore(projection)
        backups = self.root / "backups"
        backups.mkdir()
        unrelated = backups / "operator-notes.txt"
        unrelated.write_text("preserve")
        for day in range(1, 9):
            backup_daily(self.source, projection, backups, now=datetime(2026, 1, day, tzinfo=timezone.utc))
        files = sorted(path.name for path in backups.glob("*.sqlite3"))
        self.assertEqual(len(files), 14)
        self.assertNotIn("eta-main-20260101.sqlite3", files)
        self.assertIn("eta-main-20260102.sqlite3", files)
        self.assertIn("eta-pure-20260108.sqlite3", files)
        self.assertEqual(unrelated.read_text(), "preserve")
        self.assertEqual(backup_daily(self.source, projection, backups,
                                      now=datetime(2026, 1, 8, tzinfo=timezone.utc)), [])

    def test_disk_warning_reports_low_space_without_failing(self):
        output = io.StringIO()
        with patch("scripts.vm_storage_maintenance.shutil.disk_usage", return_value=SimpleNamespace(free=10)), \
                redirect_stdout(output):
            self.assertTrue(warn_disk(self.root, minimum_mib=1))
        self.assertIn("WARNING", output.getvalue())

    def test_vm_service_definitions_are_nonroot_bounded_and_scheduled(self):
        root = Path(__file__).resolve().parents[1]
        processor = (root / "deploy/eta-vm-processor.service").read_text()
        backup = (root / "deploy/eta-vm-backup.service").read_text()
        timer = (root / "deploy/eta-vm-backup.timer").read_text()
        rotation = (root / "deploy/eta-vm-processor.logrotate").read_text()
        for required in ("User=eta-processor", "Group=eta-processor", "--interval 10 --no-triage",
                         "Restart=always", "WantedBy=multi-user.target", "vm_storage_maintenance.py check",
                         "ExecStartPre=/opt/eta-processor/.venv/bin/python", "Nice=10", "CPUWeight=50",
                         "MemoryMax=900M", "OOMScoreAdjust=500", "StateDirectory=eta-processor",
                         "LogsDirectory=eta-processor"):
            self.assertIn(required, processor)
        self.assertNotIn("--ssh-jump", processor)
        self.assertNotIn("ETA_COLLECTOR_SSH_JUMP", processor)
        self.assertIn("User=eta-processor", backup)
        self.assertIn("StateDirectory=eta-processor", backup)
        self.assertIn("/var/lib/eta-processor/", backup)
        self.assertIn("vm_storage_maintenance.py backup", backup)
        self.assertIn("OnCalendar=daily", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("rotate 7", rotation)
        self.assertIn("/var/log/eta-processor/processor.log", rotation)
        self.assertIn("su eta-processor eta-processor", rotation)


if __name__ == "__main__":
    unittest.main()