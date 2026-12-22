"""Append-only, locally verifiable SOC audit ledger.

A SHA-256 hash chain makes accidental modifications detectable in the local
SQLite research DB; it is NOT a cryptographic signature, trusted timestamp,
external immutable log, actor identity or regulatory chain of custody.
Legacy Phase 3B rows are marked as imported; their original history cannot
be retroactively authenticated.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS soc_audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE RESTRICT,
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    occurred_at TEXT NOT NULL,
    action TEXT NOT NULL,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    note_sha256 TEXT NOT NULL,
    origin TEXT NOT NULL CHECK(origin IN ('recorded','legacy_import')),
    source_event_id INTEGER UNIQUE REFERENCES alert_events(id) ON DELETE RESTRICT,
    previous_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    UNIQUE(alert_id, sequence)
);
CREATE INDEX IF NOT EXISTS idx_soc_audit_alert ON soc_audit_events(alert_id, sequence);
CREATE TRIGGER IF NOT EXISTS soc_audit_no_update
BEFORE UPDATE ON soc_audit_events
BEGIN SELECT RAISE(ABORT, 'SOC audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS soc_audit_no_delete
BEFORE DELETE ON soc_audit_events
BEGIN SELECT RAISE(ABORT, 'SOC audit events are append-only'); END;
CREATE TABLE IF NOT EXISTS soc_alert_seals (
    alert_id TEXT PRIMARY KEY REFERENCES alerts(id) ON DELETE RESTRICT,
    sealed_at TEXT NOT NULL,
    model_evidence_sha256 TEXT NOT NULL,
    origin TEXT NOT NULL CHECK(origin IN ('recorded','legacy_import'))
);
CREATE TRIGGER IF NOT EXISTS soc_seals_no_update
BEFORE UPDATE ON soc_alert_seals
BEGIN SELECT RAISE(ABORT, 'SOC model seals are append-only'); END;
CREATE TRIGGER IF NOT EXISTS soc_seals_no_delete
BEFORE DELETE ON soc_alert_seals
BEGIN SELECT RAISE(ABORT, 'SOC model seals are append-only'); END;
"""
GENESIS = "0" * 64

MODEL_FIELDS = (
    "id", "created_at", "severity", "predicted_class", "reported_label",
    "risk_score", "risk_index", "xgboost_attack_score",
    "autoencoder_percentile", "isolation_percentile", "configuration_sha256",
    "source",
)


def model_evidence_digest(record: dict | sqlite3.Row) -> str:
    """Stable stored model summary; excludes intentionally mutable status/notes."""
    return hashlib.sha256(_canonical({
        key: record[key] for key in MODEL_FIELDS
    })).hexdigest()


def seal_model_summary(conn: sqlite3.Connection, alert_id: str, *,
                       origin: str = "recorded") -> None:
    if origin not in ("recorded", "legacy_import"):
        raise ValueError("Invalid seal provenance")
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if row is None:
        raise AuditIntegrityError("Cannot seal missing alert")
    conn.execute(
        """INSERT INTO soc_alert_seals
           (alert_id,sealed_at,model_evidence_sha256,origin)
           VALUES (?,?,?,?)""",
        (alert_id, datetime.now(timezone.utc).isoformat(timespec="microseconds"),
         model_evidence_digest(row), origin),
    )


def _backfill_seals(conn: sqlite3.Connection) -> None:
    # Existing records are *not* claimed to have been historically sealed.
    # Only seal rows with no existing seal; never replace a changed digest.
    for row in conn.execute(
        """SELECT a.id FROM alerts a
           LEFT JOIN soc_alert_seals s ON s.alert_id = a.id
           WHERE s.alert_id IS NULL ORDER BY a.created_at, a.id"""
    ).fetchall():
        seal_model_summary(conn, row["id"], origin="legacy_import")




class AuditIntegrityError(ValueError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def note_digest(note: str) -> str:
    return hashlib.sha256(note.encode("utf-8")).hexdigest()


def _payload(row: dict) -> dict:
    return {
        k: row[k] for k in (
            "alert_id", "sequence", "occurred_at", "action",
            "previous_status", "new_status", "note_sha256", "origin",
            "source_event_id", "previous_hash",
        )
    }


def _hash_entry(row: dict) -> str:
    return hashlib.sha256(_canonical(_payload(row))).hexdigest()


def _audit_rows(conn: sqlite3.Connection, alert_id: str) -> list[dict]:
    return [dict(r) for r in conn.execute(
        """SELECT alert_id,sequence,occurred_at,action,previous_status,new_status,
                  note_sha256,origin,source_event_id,previous_hash,entry_hash
           FROM soc_audit_events WHERE alert_id=? ORDER BY sequence""", (alert_id,)
    ).fetchall()]


def verify(conn: sqlite3.Connection, alert_id: str, *, allow_pending_source: bool = False, check_current_status: bool = True) -> dict:
    records = _audit_rows(conn, alert_id)
    source_rows = [dict(r) for r in conn.execute(
        """SELECT id,occurred_at,action,previous_status,new_status,note
           FROM alert_events WHERE alert_id=? ORDER BY id""", (alert_id,)
    ).fetchall()]
    if source_rows and not records and not allow_pending_source:
        raise AuditIntegrityError("Missing SOC audit history")
    model = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if model is not None and not source_rows:
        raise AuditIntegrityError("Saved alert lacks original detection event")
    if source_rows and (
        source_rows[0]["action"] != "DETECTED"
        or source_rows[0]["previous_status"] is not None
        or source_rows[0]["new_status"] != "NEW"
    ):
        raise AuditIntegrityError("Invalid initial detection event")
    seal = conn.execute(
        "SELECT model_evidence_sha256,origin FROM soc_alert_seals WHERE alert_id=?", (alert_id,)
    ).fetchone()
    if model is not None and (
        seal is None or seal["model_evidence_sha256"] != model_evidence_digest(model)
    ):
        raise AuditIntegrityError("Stored model evidence does not match locally sealed summary")
    indexed = {row["id"]: row for row in source_rows}
    observed_sources = set()
    previous_hash = GENESIS
    expected_seq = 1
    for item in records:
        if (item["sequence"] != expected_seq or item["previous_hash"] != previous_hash
                or item["entry_hash"] != _hash_entry(item)):
            raise AuditIntegrityError("SOC audit chain mismatch")
        if item["source_event_id"] is not None:
            source_id = item["source_event_id"]
            source = indexed.get(source_id)
            if source is None or source_id in observed_sources:
                raise AuditIntegrityError("SOC activity/audit linkage changed")
            observed_sources.add(source_id)
            if (item["occurred_at"] != source["occurred_at"]
                    or item["action"] != source["action"]
                    or item["previous_status"] != source["previous_status"]
                    or item["new_status"] != source["new_status"]
                    or item["note_sha256"] != note_digest(source["note"])):
                raise AuditIntegrityError("SOC activity history differs from sealed digest")
        previous_hash = item["entry_hash"]
        expected_seq += 1
    if not allow_pending_source and observed_sources != set(indexed):
        raise AuditIntegrityError("SOC event missing from audit chain")
    alert = conn.execute("SELECT status,analyst_note FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if check_current_status and alert and records and records[-1]["new_status"] != alert["status"]:
        raise AuditIntegrityError("Alert status differs from last recorded audit state")
    if check_current_status and alert and source_rows and alert["analyst_note"] != source_rows[-1]["note"]:
        raise AuditIntegrityError("Current analyst note differs from last recorded activity")
    return {
        "verified": True,
        "event_count": len(records),
        "head_sha256": previous_hash,
        "legacy_events": sum(x["origin"] == "legacy_import" for x in records),
        "verification_scope": "local_database_hash_chain_not_external_attestation",
        "model_evidence_seal_sha256": seal["model_evidence_sha256"] if seal else None,
        "model_evidence_seal_origin": seal["origin"] if seal else None,
    }


def append(conn: sqlite3.Connection, alert_id: str, *, occurred_at: str,
           action: str, previous_status: str | None, new_status: str,
           note: str = "", origin: str = "recorded",
           source_event_id: int | None = None) -> dict:
    # On every append, verify all prior entries first. This fails closed
    # instead of extending a chain after an accidental database modification.
    state = verify(conn, alert_id, allow_pending_source=True, check_current_status=False)
    last = conn.execute(
        "SELECT new_status FROM soc_audit_events WHERE alert_id=? ORDER BY sequence DESC LIMIT 1",
        (alert_id,),
    ).fetchone()
    if last and previous_status != last["new_status"]:
        raise AuditIntegrityError("Audit status transition does not follow last known state")
    row = {
        "alert_id": alert_id,
        "sequence": state["event_count"] + 1,
        "occurred_at": occurred_at,
        "action": action,
        "previous_status": previous_status,
        "new_status": new_status,
        "note_sha256": note_digest(note),
        "origin": origin,
        "source_event_id": source_event_id,
        "previous_hash": state["head_sha256"],
    }
    row["entry_hash"] = _hash_entry(row)
    conn.execute(
        """INSERT INTO soc_audit_events
           (alert_id,sequence,occurred_at,action,previous_status,new_status,
            note_sha256,origin,source_event_id,previous_hash,entry_hash)
           VALUES (:alert_id,:sequence,:occurred_at,:action,:previous_status,:new_status,
                   :note_sha256,:origin,:source_event_id,:previous_hash,:entry_hash)""",
        row,
    )
    return row


def migrate_legacy(conn: sqlite3.Connection) -> int:
    """Idempotently seal old alert_events on first access after upgrade.

    Old events are explicitly tagged legacy_import, NOT claimed as
    independently authenticated historical evidence. If a previously sealed
    row is modified, verify fails and migration will not rewrite its hash.
    """
    _backfill_seals(conn)
    rows = conn.execute(
        """SELECT e.id,e.alert_id,e.occurred_at,e.action,e.previous_status,
                  e.new_status,e.note
           FROM alert_events e
           LEFT JOIN soc_audit_events a ON a.source_event_id=e.id
           WHERE a.id IS NULL ORDER BY e.id"""
    ).fetchall()
    for event in rows:
        # Batch migration might find new source records after older recorded
        # exports; it still marks them honestly as imported.
        append(
            conn, event["alert_id"],
            occurred_at=event["occurred_at"],
            action=event["action"], previous_status=event["previous_status"],
            new_status=event["new_status"], note=event["note"],
            origin="legacy_import", source_event_id=event["id"],
        )
    return len(rows)


def sanitized_events(conn: sqlite3.Connection, alert_id: str) -> list[dict]:
    verify(conn, alert_id)
    return [
        {
            "alert_id": row["alert_id"],
            "sequence": row["sequence"],
            "occurred_at": row["occurred_at"],
            "action": row["action"],
            "previous_status": row["previous_status"],
            "new_status": row["new_status"],
            "note_sha256": row["note_sha256"],
            "origin": row["origin"],
            "source_event_id": row["source_event_id"],
            "previous_hash": row["previous_hash"],
            "entry_hash": row["entry_hash"],
        }
        for row in _audit_rows(conn, alert_id)
    ]
