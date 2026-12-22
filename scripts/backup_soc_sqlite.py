"""Create an integrity-checked, private, non-overwriting SQLite SOC backup.

Uses SQLite's online backup API (including WAL state) rather than copying the
database file. The output contains alert details and potentially user-entered
notes: treat it as sensitive. No external upload, network API or model call.

A local hash-chain check is NOT independent authentication of evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from backend.database.alerts import _database_path
from backend.database.soc_audit import AuditIntegrityError, verify


class BackupError(ValueError):
    pass


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_snapshot(path: Path) -> dict:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        check = conn.execute("PRAGMA quick_check").fetchall()
        if [row[0] for row in check] != ["ok"]:
            raise BackupError("SQLite snapshot failed integrity check")
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise BackupError("SQLite snapshot has foreign-key violations")
        tables = {
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not {"alerts", "alert_events"} <= tables:
            raise BackupError("Source is not a THE GUARD SOC database")
        count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        sealed = {"soc_alert_seals", "soc_audit_events"} <= tables
        partial = bool({"soc_alert_seals", "soc_audit_events"} & tables) and not sealed
        if partial:
            raise BackupError("SOC has incomplete evidence-seal schema")
        checked = 0
        if sealed:
            for item in conn.execute("SELECT id FROM alerts ORDER BY id"):
                try:
                    verify(conn, item["id"])
                except AuditIntegrityError as exc:
                    raise BackupError("SOC audit integrity check failed; backup aborted") from exc
                checked += 1
        return {
            "alerts": count,
            "audit_verified_alerts": checked,
            "audit_integrity_status": "locally_verified" if sealed else "legacy_unsealed",
            "sqlite_quick_check": "ok",
            "foreign_key_violations": 0,
        }


def backup_soc_database(destination: str | Path, *, source: str | Path | None = None) -> dict:
    source_path = (Path(source) if source is not None else _database_path()).expanduser().resolve()
    destination_path = Path(destination).expanduser().resolve(strict=False)
    if not source_path.is_file() or source_path.stat().st_size == 0:
        raise BackupError("SOC source database is missing or empty")
    if destination_path == source_path:
        raise BackupError("Backup destination must differ from the live SOC database")
    if destination_path == PROJECT_ROOT or PROJECT_ROOT in destination_path.parents:
        raise BackupError("Store private SOC backups outside the Git repository")
    if destination_path.exists():
        raise BackupError("Backup destination already exists; refusing to overwrite")
    if not destination_path.parent.is_dir():
        raise BackupError("Backup parent directory must already exist")
    if not destination_path.name.lower().endswith((".sqlite3", ".sqlite", ".db")):
        raise BackupError("Backup must have a SQLite database file extension")
    tmp_name = None
    try:
        handle, tmp_name = tempfile.mkstemp(
            prefix=".guard-backup-", suffix=".sqlite3", dir=str(destination_path.parent)
        )
        os.close(handle)  # tempfile creates restrictive 0600 mode on POSIX.
        with closing(sqlite3.connect(source_path.as_uri() + "?mode=ro", uri=True, timeout=10)) as source_db:
            source_db.execute("PRAGMA busy_timeout = 10000")
            with closing(sqlite3.connect(tmp_name, timeout=10)) as target:
                source_db.backup(target, pages=64, sleep=0.05)
        snapshot = _validate_snapshot(Path(tmp_name))
        # Create the final name only if absent: no overwrite races.
        # Hardlinks are supported by normal local Windows NTFS/Linux volumes.
        try:
            os.link(tmp_name, destination_path)
        except FileExistsError as exc:
            raise BackupError("Backup destination appeared while copying; refusing overwrite") from exc
        except OSError as exc:
            raise BackupError("Cannot atomically publish backup; use a local hardlink-capable filesystem") from exc
        return {
            "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "destination": str(destination_path),
            "size_bytes": destination_path.stat().st_size,
            "sha256": _file_sha256(destination_path),
            **snapshot,
            "privacy": "Contains SOC labels and analyst notes. Keep private, encrypted at rest if possible.",
            "note": "Local research backup. Hashes are unauthenticated; no external chain of custody.",
        }
    except (sqlite3.DatabaseError, OSError) as exc:
        if isinstance(exc, BackupError):
            raise
        raise BackupError("Unable to create a verified SQLite SOC snapshot") from exc
    finally:
        if tmp_name:
            try:
                Path(tmp_name).unlink(missing_ok=True)
            except OSError:
                pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verified private SOC SQLite backup; no model or network operations"
    )
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=None,
                        help="Defaults to GUARD_DB_PATH or instance/guard_alerts.sqlite3")
    args = parser.parse_args(argv)
    try:
        result = backup_soc_database(args.destination, source=args.source)
    except (BackupError, ValueError, OSError) as exc:
        parser.exit(2, "SOC BACKUP FAILED: " + str(exc) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
