"""SQLite-backed alert history for offline, consented research analysis.

Save *only* model-derived alert summaries. Never store the uploaded 70-feature
matrix, credentials, packet contents, or independent test data. No automatic
retention/deletion policy: operators must manage their local SQLite database.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'NEW' CHECK(status IN ('NEW','INVESTIGATING','RESOLVED','FALSE_POSITIVE')),
    severity TEXT NOT NULL CHECK(severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    predicted_class TEXT NOT NULL,
    reported_label TEXT NOT NULL,
    risk_score REAL NOT NULL CHECK(risk_score BETWEEN 0 AND 1),
    risk_index REAL NOT NULL CHECK(risk_index BETWEEN 0 AND 100),
    xgboost_attack_score REAL NOT NULL,
    autoencoder_percentile REAL NOT NULL,
    isolation_percentile REAL NOT NULL,
    configuration_sha256 TEXT NOT NULL,
    analyst_note TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'offline_extracted_flow'
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE TABLE IF NOT EXISTS alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    occurred_at TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('DETECTED','STATUS_UPDATED','NOTE_UPDATED')),
    previous_status TEXT,
    new_status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alert_events_alert ON alert_events(alert_id, id);
"""


def _database_path() -> Path:
    configured = os.getenv("GUARD_DB_PATH", "").strip()
    if configured == ":memory:":
        raise ValueError("Use a persistent SQLite file path, not :memory:")
    path = Path(configured).expanduser() if configured else (
        Path(__file__).resolve().parents[2] / "instance" / "guard_alerts.sqlite3"
    )
    return path.resolve()


@contextmanager
def _db():
    path = _database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _validated_detection(row: dict) -> tuple:
    """Fail closed before inserting a malicious or incomplete model output."""
    if row.get("alert") is not True:
        raise ValueError("Expected a positive network detection")
    severity = row.get("severity")
    if severity not in SEVERITIES:
        raise ValueError("Invalid detection severity")
    labels = [row.get("predicted_class"), row.get("reported_label")]
    if any(not isinstance(value, str) or not 1 <= len(value) <= 100 for value in labels):
        raise ValueError("Invalid detection label")
    fields = ["risk_score", "risk_index", "xgboost_attack_score",
              "autoencoder_percentile", "isolation_percentile"]
    values = [row.get(name) for name in fields]
    if any(type(value) not in (int, float) or not math.isfinite(value) for value in values):
        raise ValueError("Invalid detection model evidence")
    risk, idx, xgb, ae, iso = values
    if not (0 <= risk <= 1 and 0 <= idx <= 100 and 0 <= xgb <= 1
            and 0 <= ae <= 1 and 0 <= iso <= 1):
        raise ValueError("Detection score outside permissible bounds")
    signature = row.get("configuration_sha256")
    if not isinstance(signature, str) or not HEX64.fullmatch(signature):
        raise ValueError("Missing evaluated model configuration fingerprint")
    return (severity, *labels, float(risk), float(idx), float(xgb), float(ae),
            float(iso), signature)


def save_alerts(detections: list[dict]) -> list[str | None]:
    """Atomically persist flagged rows; return IDs aligned with each prediction."""
    records = []
    ids: list[str | None] = [None] * len(detections)
    timestamp = _utc_now()
    for i, result in enumerate(detections):
        if not isinstance(result.get("alert"), bool):
            raise ValueError("Detection output has no binary alert decision")
        if not result["alert"]:
            continue
        fields = _validated_detection(result)
        alert_id = str(uuid.uuid4())
        ids[i] = alert_id
        records.append((alert_id, timestamp, timestamp, "NEW", *fields, "",
                        "offline_extracted_flow"))
    if not records:
        return ids
    with _db() as conn:
        conn.executemany(
            """INSERT INTO alerts
               (id, created_at, updated_at, status, severity, predicted_class,
                reported_label, risk_score, risk_index, xgboost_attack_score,
                autoencoder_percentile, isolation_percentile,
                configuration_sha256, analyst_note, source)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            records,
        )
        conn.executemany(
            """INSERT INTO alert_events
               (alert_id,occurred_at,action,previous_status,new_status,note)
               VALUES (?,?,'DETECTED',NULL,'NEW','')""",
            [(identifier, timestamp) for identifier in ids if identifier is not None],
        )
    return ids


def list_alerts(*, status: str | None = None, severity: str | None = None,
                search: str = "", limit: int = 25, offset: int = 0) -> dict:
    """SQL parameters + API-level enum constraints; newest alerts first."""
    conditions = []
    params: list = []
    if status is not None:
        if status not in STATUSES:
            raise ValueError("Unknown status")
        conditions.append("status = ?")
        params.append(status)
    if severity is not None:
        if severity not in SEVERITIES:
            raise ValueError("Unknown severity")
        conditions.append("severity = ?")
        params.append(severity)
    if search:
        # Treat search input as text, not SQL LIKE wildcard control characters.
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append("(reported_label LIKE ? ESCAPE '\\' OR predicted_class LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\')")
        params.extend([f"%{escaped}%"] * 3)
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    with _db() as conn:
        count = conn.execute("SELECT COUNT(*) AS count FROM alerts" + where, params).fetchone()["count"]
        rows = conn.execute(
            "SELECT * FROM alerts" + where +
            " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return {"items": [dict(row) for row in rows], "total": count,
            "limit": limit, "offset": offset}


def alert_stats() -> dict:
    with _db() as conn:
        status = {r["status"]: r["count"] for r in conn.execute(
            "SELECT status, COUNT(*) AS count FROM alerts GROUP BY status")}
        severity = {r["severity"]: r["count"] for r in conn.execute(
            "SELECT severity, COUNT(*) AS count FROM alerts GROUP BY severity")}
    return {
        "total": sum(status.values()),
        "by_status": {key: status.get(key, 0) for key in STATUSES},
        "by_severity": {key: severity.get(key, 0) for key in SEVERITIES},
        "source": "persisted_local_offline_alerts",
    }


def get_alert(alert_id: str) -> dict | None:
    with _db() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        events = conn.execute(
            "SELECT occurred_at,action,previous_status,new_status,note FROM alert_events "
            "WHERE alert_id=? ORDER BY id", (alert_id,)
        ).fetchall()
    return {**dict(row), "events": [dict(item) for item in events]}


def update_alert(alert_id: str, *, status: str, note: str = "") -> dict | None:
    if status not in STATUSES:
        raise ValueError("Invalid investigation status")
    if len(note) > 2000:
        raise ValueError("Note exceeds 2000 characters")
    now = _utc_now()
    with _db() as conn:
        old = conn.execute("SELECT status FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if old is None:
            return None
        action = "STATUS_UPDATED" if status != old["status"] else "NOTE_UPDATED"
        conn.execute(
            "UPDATE alerts SET status=?, analyst_note=?, updated_at=? WHERE id=?",
            (status, note, now, alert_id)
        )
        conn.execute(
            """INSERT INTO alert_events
               (alert_id,occurred_at,action,previous_status,new_status,note)
               VALUES (?,?,?,?,?,?)""",
            (alert_id, now, action, old["status"], status, note),
        )
    return get_alert(alert_id)
