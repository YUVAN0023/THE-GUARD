"""Phase 5B safe offline SOC SQLite backup tests with synthetic alerts."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from backend.database import alerts as store
from scripts.backup_soc_sqlite import BackupError, backup_soc_database, main

SHA = "c" * 64


def sample_detection():
    return {
        "alert": True,
        "predicted_class": "DDOS",
        "reported_label": "DDOS",
        "severity": "HIGH",
        "risk_score": 0.9,
        "risk_index": 92,
        "xgboost_attack_score": 0.92,
        "autoencoder_percentile": 0.3,
        "isolation_percentile": 0.2,
        "configuration_sha256": SHA,
    }


@pytest.fixture
def soc_files(tmp_path, monkeypatch):
    source = tmp_path / "private" / "alerts.sqlite3"
    monkeypatch.setenv("GUARD_DB_PATH", str(source))
    return source, tmp_path / "backup.sqlite3"


def test_consistent_verified_backup_and_no_overwrite(soc_files):
    source, destination = soc_files
    alert_id = store.save_alerts([sample_detection()])[0]
    assert store.update_alert(alert_id, status="INVESTIGATING", note="Synthetic research note")
    result = backup_soc_database(destination)
    assert result["alerts"] == 1
    assert result["audit_verified_alerts"] == 1
    assert result["audit_integrity_status"] == "locally_verified"
    assert result["sqlite_quick_check"] == "ok"
    assert result["foreign_key_violations"] == 0
    assert result["sha256"] == hashlib.sha256(destination.read_bytes()).hexdigest()
    with sqlite3.connect(destination) as conn:
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
        assert conn.execute("SELECT analyst_note FROM alerts").fetchone()[0] == "Synthetic research note"
        assert conn.execute("SELECT COUNT(*) FROM soc_audit_events").fetchone()[0] == 2
    with pytest.raises(BackupError, match="already exists"):
        backup_soc_database(destination)
    with pytest.raises(BackupError, match="must differ"):
        backup_soc_database(source)
    # Source remains active; the backup does not cause a model/config change.
    assert store.get_alert(alert_id)["status"] == "INVESTIGATING"


def test_corrupt_database_fails_without_leaving_output(tmp_path):
    source = tmp_path / "corrupted.sqlite3"
    source.write_bytes(b"not a SQLite file")
    destination = tmp_path / "no_backup.sqlite3"
    with pytest.raises(BackupError):
        backup_soc_database(destination, source=source)
    assert not destination.exists()
    assert not list(tmp_path.glob(".guard-backup-*.sqlite3"))


def test_modified_soc_event_fails_backup_integrity(soc_files):
    source, destination = soc_files
    identifier = store.save_alerts([sample_detection()])[0]
    store.update_alert(identifier, status="INVESTIGATING", note="original")
    with sqlite3.connect(source) as conn:
        conn.execute("UPDATE alert_events SET note='modified' WHERE alert_id=? AND action='STATUS_UPDATED'",
                     (identifier,))
    with pytest.raises(BackupError, match="audit integrity"):
        backup_soc_database(destination)
    assert not destination.exists()


def test_legacy_database_preserved_but_explicitly_unsealed(soc_files):
    source, destination = soc_files
    source.parent.mkdir(parents=True)
    with sqlite3.connect(source) as conn:
        conn.executescript(store.SCHEMA)
    summary = backup_soc_database(destination)
    assert summary["alerts"] == 0
    assert summary["audit_verified_alerts"] == 0
    assert summary["audit_integrity_status"] == "legacy_unsealed"
    with sqlite3.connect(destination) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='soc_audit_events'").fetchone() is None


def test_command_line_result_is_privacy_minimized(soc_files, capsys):
    source, destination = soc_files
    store.save_alerts([sample_detection()])
    status = main(["--source", str(source), "--destination", str(destination)])
    assert status == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["sha256"] == hashlib.sha256(destination.read_bytes()).hexdigest()
    assert "analyst_note" not in printed
    assert "configuration_sha256" not in printed
    assert "DDOS" not in printed
    assert printed["audit_integrity_status"] == "locally_verified"
