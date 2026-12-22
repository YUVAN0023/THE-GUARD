"""SQLite-backed alert history for offline, consented research analysis.

Save *only* model-derived alert summaries. Never store the uploaded 70-feature
matrix, credentials, packet contents, or independent test data. No automatic
retention/deletion policy: operators must manage their local SQLite database.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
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
CREATE INDEX IF NOT EXISTS idx_alerts_updated ON alerts(updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_risk ON alerts(risk_index DESC, id DESC);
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
        from backend.database import soc_audit
        conn.executescript(soc_audit.SCHEMA)
        # Explicit transaction keeps legacy migration and all subsequent
        # SOC writes atomic. BEGIN IMMEDIATE serializes local writers.
        conn.execute("BEGIN IMMEDIATE")
        soc_audit.migrate_legacy(conn)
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
        from backend.database import soc_audit
        for identifier in (i for i in ids if i is not None):
            soc_audit.seal_model_summary(conn, identifier, origin="recorded")
            cursor = conn.execute(
                """INSERT INTO alert_events
                   (alert_id,occurred_at,action,previous_status,new_status,note)
                   VALUES (?,?,'DETECTED',NULL,'NEW','')""",
                (identifier, timestamp),
            )
            soc_audit.append(
                conn, identifier, occurred_at=timestamp, action="DETECTED",
                previous_status=None, new_status="NEW", source_event_id=cursor.lastrowid,
            )
    return ids


def list_alerts(*, status: str | None = None, severity: str | None = None,
                search: str = "", limit: int = 25, offset: int = 0,
                created_after: str | None = None, created_before: str | None = None,
                min_risk: float | None = None, max_risk: float | None = None,
                sort_by: str = "created_at", direction: str = "desc") -> dict:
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
    if created_after is not None:
        conditions.append("created_at >= ?")
        params.append(created_after)
    if created_before is not None:
        conditions.append("created_at <= ?")
        params.append(created_before)
    if (min_risk is not None and (not math.isfinite(min_risk) or not 0 <= min_risk <= 100)) or (
        max_risk is not None and (not math.isfinite(max_risk) or not 0 <= max_risk <= 100)
    ):
        raise ValueError("Invalid risk range")
    if min_risk is not None and max_risk is not None and min_risk > max_risk:
        raise ValueError("Minimum risk exceeds maximum risk")
    if created_after is not None and created_before is not None and created_after > created_before:
        raise ValueError("Start date is after end date")
    if min_risk is not None:
        conditions.append("risk_index >= ?")
        params.append(min_risk)
    if max_risk is not None:
        conditions.append("risk_index <= ?")
        params.append(max_risk)
    columns = {"created_at": "created_at", "updated_at": "updated_at",
               "risk_index": "risk_index", "severity": "CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END"}
    if sort_by not in columns or direction not in ("asc", "desc"):
        raise ValueError("Unsupported alert sort")
    if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
        raise ValueError("Invalid pagination")
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    order = " ORDER BY " + columns[sort_by] + " " + direction.upper() + ", created_at DESC, id DESC"
    with _db() as conn:
        count = conn.execute("SELECT COUNT(*) AS count FROM alerts" + where, params).fetchone()["count"]
        rows = conn.execute(
            "SELECT * FROM alerts" + where +
            order + " LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return {"items": [dict(row) for row in rows], "total": count,
            "limit": limit, "offset": offset, "sort_by": sort_by, "direction": direction}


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



def alert_analytics(*, days: int = 14, today: date | None = None) -> dict:
    """Read-only local SOC summary. Counts only SAVED positive model alerts.

    This is not live telemetry, IDS recall or observed network attack rate.
    No raw features, analyst notes or source IPs are returned.
    """
    if type(days) is not int or not 7 <= days <= 90:
        raise ValueError("Analytics days must be between 7 and 90")
    end_day = today if today is not None else datetime.now(timezone.utc).date()
    if not isinstance(end_day, date) or isinstance(end_day, datetime):
        raise ValueError("Expected a UTC date for analytics")
    first_day = end_day - timedelta(days=days - 1)
    after_day = end_day + timedelta(days=1)
    since = first_day.isoformat() + "T00:00:00"
    until = after_day.isoformat() + "T00:00:00"
    with _db() as conn:
        total = conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"]
        status = {row["status"]: row["n"] for row in conn.execute(
            "SELECT status,COUNT(*) AS n FROM alerts GROUP BY status"
        )}
        severity = {row["severity"]: row["n"] for row in conn.execute(
            "SELECT severity,COUNT(*) AS n FROM alerts GROUP BY severity"
        )}
        grouped = {row["day"]: row["n"] for row in conn.execute(
            """SELECT substr(created_at,1,10) AS day,COUNT(*) AS n
               FROM alerts WHERE created_at >= ? AND created_at < ?
               GROUP BY substr(created_at,1,10) ORDER BY day""",
            (since, until),
        )}
        recent = [dict(row) for row in conn.execute(
            """SELECT id,reported_label,severity,status,risk_index,created_at
               FROM alerts ORDER BY created_at DESC,id DESC LIMIT 5"""
        )]
        classes = [dict(row) for row in conn.execute(
            """SELECT reported_label AS label,COUNT(*) AS count
               FROM alerts GROUP BY reported_label
               ORDER BY count DESC,reported_label ASC LIMIT 5"""
        )]
    timeline = [
        {"date": (first_day + timedelta(days=i)).isoformat(),
         "count": grouped.get((first_day + timedelta(days=i)).isoformat(), 0)}
        for i in range(days)
    ]
    total_period = sum(day["count"] for day in timeline)
    open_count = status.get("NEW", 0) + status.get("INVESTIGATING", 0)
    return {
        "source": "persisted_local_model_positive_alerts_only",
        "live_monitoring": False,
        "frozen_model_modified": False,
        "period_days": days,
        "period_start_utc": first_day.isoformat(),
        "period_end_utc": end_day.isoformat(),
        "total_saved": total,
        "total_in_period": total_period,
        "open_cases": open_count,
        "high_critical": severity.get("HIGH", 0) + severity.get("CRITICAL", 0),
        "by_status": {key: status.get(key, 0) for key in STATUSES},
        "by_severity": {key: severity.get(key, 0) for key in SEVERITIES},
        "timeline": timeline,
        "top_classes": classes,
        "recent_alerts": recent,
        "notice": "Only alerts saved locally after manual model inference; not live traffic or a measure of all threats.",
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
        from backend.database import soc_audit
        integrity = soc_audit.verify(conn, alert_id)
        ledger = soc_audit.sanitized_events(conn, alert_id)
    return {**dict(row), "events": [dict(item) for item in events],
            "audit_integrity": integrity, "audit_events": ledger}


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
        cursor = conn.execute(
            """INSERT INTO alert_events
               (alert_id,occurred_at,action,previous_status,new_status,note)
               VALUES (?,?,?,?,?,?)""",
            (alert_id, now, action, old["status"], status, note),
        )
        from backend.database import soc_audit
        soc_audit.append(
            conn, alert_id, occurred_at=now, action=action,
            previous_status=old["status"], new_status=status,
            note=note, source_event_id=cursor.lastrowid,
        )
    return get_alert(alert_id)


def record_action(alert_id: str, action: str, *, detail: str = "") -> dict | None:
    """Record a local draft or export operation without storing document bytes."""
    if action not in ("DRAFT_CREATED", "EVIDENCE_EXPORTED"):
        raise ValueError("Unsupported auditable action")
    if len(detail) > 120:
        raise ValueError("Action descriptor too long")
    with _db() as conn:
        row = conn.execute("SELECT status FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        from backend.database import soc_audit
        soc_audit.append(
            conn, alert_id, occurred_at=_utc_now(), action=action,
            previous_status=row["status"], new_status=row["status"],
            note=detail,
        )
        return soc_audit.verify(conn, alert_id)


def evidence_snapshot(alert_id: str, *, include_notes: bool = False) -> dict | None:
    """Create one local evidence snapshot; log export before taking its hash.

    Default is redacted: no note bodies, flow feature vectors, IPs, PCAP,
    payment information, credentials or API keys. The digest is unauthenticated
    and serves only as a local integrity checksum.
    """
    with _db() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        from backend.database import soc_audit
        soc_audit.verify(conn, alert_id)
        soc_audit.append(
            conn, alert_id, occurred_at=_utc_now(), action="EVIDENCE_EXPORTED",
            previous_status=row["status"], new_status=row["status"],
            note="json;include_notes=" + str(bool(include_notes)).lower(),
        )
        # Safelist fields explicitly; don't export future DB columns accidentally.
        allowed = (
            "id", "created_at", "updated_at", "status", "severity",
            "predicted_class", "reported_label", "risk_score", "risk_index",
            "xgboost_attack_score", "autoencoder_percentile",
            "isolation_percentile", "configuration_sha256", "source",
        )
        selected = {field: row[field] for field in allowed}
        history = []
        for item in conn.execute(
            "SELECT occurred_at,action,previous_status,new_status,note "
            "FROM alert_events WHERE alert_id=? ORDER BY id", (alert_id,)
        ):
            event = {
                "occurred_at": item["occurred_at"],
                "action": item["action"],
                "previous_status": item["previous_status"],
                "new_status": item["new_status"],
                "note_sha256": soc_audit.note_digest(item["note"]),
            }
            if include_notes:
                event["note"] = item["note"]
            history.append(event)
        if include_notes:
            selected["analyst_note"] = row["analyst_note"]
        return {
            "schema_version": 1,
            "alert": selected,
            "history": history,
            "audit_integrity": soc_audit.verify(conn, alert_id),
            "audit_events": soc_audit.sanitized_events(conn, alert_id),
            "safeguard": "Local research-only evidence; not a validated incident or chain of custody.",
        }


CSV_FIELDS = (
    "id", "created_at", "updated_at", "status", "severity",
    "reported_label", "predicted_class", "risk_score", "risk_index",
    "configuration_sha256", "source", "audit_head_sha256", "audit_event_count",
)


def _safe_spreadsheet(value: object) -> str:
    """Prevent spreadsheet formula interpretation after opening research CSV."""
    result = str(value)
    # Excel/other spreadsheet apps may treat leading =,+,-,@ or control
    # whitespace as formulas. Prefix an apostrophe, no formulas emitted.
    if result.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")) or (
        result and result[0] in "\t\r\n"
    ):
        return "'" + result
    return result


def export_csv(*, status: str | None = None, severity: str | None = None,
               search: str = "", created_after: str | None = None,
               created_before: str | None = None,
               min_risk: float | None = None, max_risk: float | None = None,
               sort_by: str = "created_at", direction: str = "desc",
               limit: int = 100) -> dict:
    """Explicit bounded research CSV export; log each included alert.

    No notes, raw flow features, credentials or packet captures in CSV.
    """
    matches = list_alerts(
        status=status, severity=severity, search=search, limit=limit,
        created_after=created_after, created_before=created_before,
        min_risk=min_risk, max_risk=max_risk, sort_by=sort_by, direction=direction,
    )
    selected = matches["items"]
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(CSV_FIELDS)
    with _db() as conn:
        from backend.database import soc_audit
        for previously_read in selected:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id=?", (previously_read["id"],)
            ).fetchone()
            if row is None or row["updated_at"] != previously_read["updated_at"]:
                raise ValueError("Alert changed during export; retry with current filters")
            soc_audit.verify(conn, row["id"])
            soc_audit.append(
                conn, row["id"], occurred_at=_utc_now(), action="EVIDENCE_EXPORTED",
                previous_status=row["status"], new_status=row["status"],
                note="csv_summary_redacted",
            )
            verified = soc_audit.verify(conn, row["id"])
            writer.writerow(
                [_safe_spreadsheet(row[key]) for key in CSV_FIELDS[:-2]] +
                [verified["head_sha256"], verified["event_count"]]
            )
    content = buf.getvalue()
    return {
        "content": content,
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "exported_count": len(selected),
        "matching_total": matches["total"],
        "truncated": matches["total"] > len(selected),
        "fields": list(CSV_FIELDS),
        "audit_recorded": bool(selected),
    }
