"""Phase 5A: searchable, exported, locally audited SOC evidence.

Synthetic alerts only; no trained artifact, raw packets, private traffic,
phase 2G test partition, or production authentication claims.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta

import pytest
from fastapi.testclient import TestClient

from backend.database import alerts as store
from backend.main import app

KEY = "phase5a-only-high-entropy-demo-key"
SHA = "b" * 64
BASE = "/api/v1/soc"


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "persisted" / "soc.sqlite3"))
    return TestClient(app), tmp_path / "persisted" / "soc.sqlite3"


def headers():
    return {"X-Guard-Demo-Key": KEY}


def seed(count=1, *, label="DDOS", severity="HIGH"):
    return [item for item in store.save_alerts([
        {
            "alert": True,
            "predicted_class": label,
            "reported_label": label,
            "severity": severity,
            "risk_score": 0.88,
            "risk_index": float(70 + index),
            "xgboost_attack_score": 0.91,
            "autoencoder_percentile": 0.28,
            "isolation_percentile": 0.39,
            "configuration_sha256": SHA,
        }
        for index in range(count)
    ]) if item is not None]


def test_new_detection_has_verifiable_local_ledger_and_no_private_input(env):
    client, path = env
    alert_id = seed()[0]
    detail = client.get(BASE + "/alerts/" + alert_id, headers=headers())
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["audit_integrity"]["verified"] is True
    assert body["audit_integrity"]["legacy_events"] == 0
    assert body["audit_integrity"]["event_count"] == 1
    assert len(body["audit_integrity"]["head_sha256"]) == 64
    assert body["audit_events"][0]["origin"] == "recorded"
    assert body["audit_events"][0]["action"] == "DETECTED"
    audit = client.get(BASE + "/alerts/" + alert_id + "/audit", headers=headers())
    assert audit.status_code == 200
    assert audit.json()["integrity"] == body["audit_integrity"]
    assert "not a digital signature" in audit.json()["warning"]
    with sqlite3.connect(path) as conn:
        fields = {x[1] for x in conn.execute("PRAGMA table_info(soc_audit_events)")}
    assert {"entry_hash", "previous_hash", "note_sha256", "origin"} <= fields
    assert "flows" not in fields and "pcap" not in fields


def test_status_updates_and_drafts_are_audited_without_double_write(env):
    client, _ = env
    alert_id = seed()[0]
    r = client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                     json={"status": "INVESTIGATING", "note": "Lab-only follow-up"})
    assert r.status_code == 200, r.text
    detail = r.json()
    assert len(detail["events"]) == 2
    assert detail["audit_integrity"]["event_count"] == 2
    assert [e["action"] for e in detail["audit_events"]] == ["DETECTED", "STATUS_UPDATED"]
    assert "Lab-only follow-up" not in json.dumps(detail["audit_events"])
    assert client.post(BASE + "/alerts/" + alert_id + "/draft",
                       headers=headers()).status_code == 200
    integrity = client.get(BASE + "/alerts/" + alert_id + "/audit", headers=headers()).json()
    assert integrity["integrity"]["event_count"] == 3
    assert integrity["entries"][-1]["action"] == "DRAFT_CREATED"
    assert all(not x.get("note") for x in integrity["entries"])


def test_legacy_phase3b_database_migrates_idempotently_with_honest_origin(env):
    client, path = env
    path.parent.mkdir(parents=True, exist_ok=True)
    identifier = str(uuid.uuid4())
    created = "2026-12-16T12:00:00.000000+00:00"
    with sqlite3.connect(path) as conn:
        conn.executescript(store.SCHEMA)
        conn.execute(
            """INSERT INTO alerts
               (id,created_at,updated_at,status,severity,predicted_class,
                reported_label,risk_score,risk_index,xgboost_attack_score,
                autoencoder_percentile,isolation_percentile,
                configuration_sha256,analyst_note,source)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (identifier, created, created, "INVESTIGATING", "HIGH",
             "DDOS", "DDOS", 0.8, 80, 0.88, 0.7, 0.2, SHA,
             "historical note", "offline_extracted_flow"),
        )
        conn.execute(
            """INSERT INTO alert_events
               (alert_id,occurred_at,action,previous_status,new_status,note)
               VALUES (?,?,'DETECTED',NULL,'NEW','')""", (identifier, created)
        )
        conn.execute(
            """INSERT INTO alert_events
               (alert_id,occurred_at,action,previous_status,new_status,note)
               VALUES (?,?,'STATUS_UPDATED','NEW','INVESTIGATING',?)""",
            (identifier, created, "historical note"),
        )
    first = client.get(BASE + "/alerts/" + identifier, headers=headers())
    assert first.status_code == 200, first.text
    assert first.json()["audit_integrity"]["legacy_events"] == 2
    second = client.get(BASE + "/alerts/" + identifier, headers=headers())
    assert second.status_code == 200
    assert second.json()["audit_integrity"]["event_count"] == 2
    assert second.json()["audit_events"][0]["origin"] == "legacy_import"
    assert "historical note" not in json.dumps(second.json()["audit_events"])


def test_tamper_detects_modified_status_note_or_hash_and_rolls_back_update(env):
    client, path = env
    alert_id = seed()[0]
    assert client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                        json={"status": "INVESTIGATING", "note": "original"}).status_code == 200
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE alert_events SET note=? WHERE alert_id=? AND action='STATUS_UPDATED'",
                     ("tampered", alert_id))
    assert client.get(BASE + "/alerts/" + alert_id, headers=headers()).status_code == 503
    assert client.post(BASE + "/alerts/" + alert_id + "/evidence", headers=headers(),
                       json={}).status_code == 503
    assert client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                        json={"status": "RESOLVED", "note": "another"}).status_code == 503
    with sqlite3.connect(path) as conn:
        row = conn.execute("SELECT status FROM alerts WHERE id=?", (alert_id,)).fetchone()
        assert row[0] == "INVESTIGATING"
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE soc_audit_events SET note_sha256='forged' WHERE alert_id=?", (alert_id,))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM soc_audit_events WHERE alert_id=?", (alert_id,))


def test_search_advanced_filters_pagination_sort_and_validation(env):
    client, path = env
    ids = seed(4)
    for index, identifier in enumerate(ids):
        status = "RESOLVED" if index == 0 else "INVESTIGATING"
        assert client.patch(BASE + "/alerts/" + identifier, headers=headers(),
                            json={"status": status, "note": "review"}).status_code == 200
    # Simulate archival record timestamps, not audit event chronology.
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE alerts SET created_at=? WHERE id=?", ("2026-01-01T00:00:00.000000+00:00", ids[0]))
        conn.execute("UPDATE alerts SET created_at=? WHERE id=?", ("2026-06-01T00:00:00.000000+00:00", ids[1]))
    uri = BASE + "/alerts"
    response = client.get(uri, headers=headers(), params={
        "status": "INVESTIGATING", "severity": "HIGH", "q": "DDOS",
        "min_risk": 71, "max_risk": 73, "sort_by": "risk_index",
        "direction": "desc", "limit": 2, "offset": 0,
    })
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == 3 and len(data["items"]) == 2
    assert [r["risk_index"] for r in data["items"]] == [73, 72]
    later = client.get(uri, headers=headers(), params={
        "created_after": "2026-05-01T00:00:00+00:00", "created_before": "2027-01-01T00:00:00Z",
    })
    assert later.status_code == 200
    assert later.json()["total"] == 3
    assert client.get(uri, headers=headers(), params={"q": "' OR 1=1--"}).json()["total"] == 0
    for invalid in (
        {"min_risk": 101}, {"max_risk": -1}, {"min_risk": 90, "max_risk": 10},
        {"sort_by": "id;DROP TABLE alerts"}, {"direction": "SIDEWAYS"},
        {"created_after": "2027-01-01T00:00:00Z", "created_before": "2026-01-01T00:00:00Z"},
        {"created_after": "2026-01-01T00:00:00"}, {"offset": 100001},
    ):
        assert client.get(uri, headers=headers(), params=invalid).status_code == 422


def test_json_export_redacts_notes_and_has_reproducible_sha(env):
    client, _ = env
    alert_id = seed()[0]
    secret_note = "internal analyst demo text DON'T EXPORT DEFAULT"
    assert client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                        json={"status": "INVESTIGATING", "note": secret_note}).status_code == 200
    endpoint = BASE + "/alerts/" + alert_id + "/evidence"
    r = client.post(endpoint, headers=headers(), json={})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["notes_included"] is False
    assert data["payload"]["alert"]["configuration_sha256"] == SHA
    serialized = json.dumps(data["payload"], sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False, allow_nan=False).encode()
    assert hashlib.sha256(serialized).hexdigest() == data["payload_sha256"]
    assert secret_note not in json.dumps(data["payload"])
    assert "analyst_note" not in data["payload"]["alert"]
    assert data["payload"]["audit_events"][-1]["action"] == "EVIDENCE_EXPORTED"
    assert data["payload"]["audit_integrity"]["verified"] is True
    include = client.post(endpoint, headers=headers(), json={"include_notes": True})
    assert include.status_code == 200
    assert include.json()["payload"]["alert"]["analyst_note"] == secret_note
    assert include.json()["payload"]["audit_integrity"]["event_count"] == 4


def test_bounded_csv_export_formula_sanitization_and_audit(env):
    client, _ = env
    alert_id = seed(label="=SUM(1,1)")[0]
    assert client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                        json={"status": "INVESTIGATING", "note": "secret note"}).status_code == 200
    r = client.post(BASE + "/alerts/export/csv", headers=headers(), json={
        "limit": 100, "status": "INVESTIGATING",
    })
    assert r.status_code == 200, r.text
    payload = r.json()
    assert payload["exported_count"] == 1
    assert payload["matching_total"] == 1
    assert payload["truncated"] is False
    assert hashlib.sha256(payload["content"].encode()).hexdigest() == payload["sha256"]
    assert "secret note" not in payload["content"]
    parsed = list(csv.DictReader(io.StringIO(payload["content"])))
    assert parsed[0]["reported_label"].startswith("'=")
    assert parsed[0]["id"] == alert_id
    assert len(parsed[0]["audit_head_sha256"]) == 64
    assert int(parsed[0]["audit_event_count"]) == 3
    assert "analyst_note" not in parsed[0]
    audit = client.get(BASE + "/alerts/" + alert_id + "/audit", headers=headers()).json()
    assert audit["entries"][-1]["action"] == "EVIDENCE_EXPORTED"
    assert audit["integrity"]["verified"] is True


def test_export_auth_and_invalid_inputs_fail_without_audit_events(env):
    client, _ = env
    alert_id = seed()[0]
    endpoint = BASE + "/alerts/" + alert_id
    assert client.post(endpoint + "/evidence", json={}).status_code == 401
    assert client.get(endpoint + "/audit").status_code == 401
    assert client.post(BASE + "/alerts/export/csv", json={}).status_code == 401
    assert client.post(BASE + "/alerts/export/csv", json={"limit": 101},
                       headers=headers()).status_code == 422
    assert client.post(endpoint + "/evidence", json={"include_notes": "invalid"},
                       headers=headers()).status_code == 422
    assert client.post(BASE + "/alerts/export/csv", json={"min_risk": 99, "max_risk": 1},
                       headers=headers()).status_code == 422
    assert client.post(BASE + "/alerts/export/csv", json={"created_after": "2026-01-01"},
                       headers=headers()).status_code == 422
    assert client.get(endpoint + "/audit", headers=headers()).json()["integrity"]["event_count"] == 1


def test_editing_current_note_without_an_event_is_detected(env):
    client, path = env
    alert_id = seed()[0]
    assert client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                        json={"status": "INVESTIGATING", "note": "sealed"}).status_code == 200
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE alerts SET analyst_note='unrecorded change' WHERE id=?", (alert_id,))
    assert client.get(BASE + "/alerts/" + alert_id, headers=headers()).status_code == 503
    assert client.post(BASE + "/alerts/" + alert_id + "/evidence",
                       headers=headers(), json={}).status_code == 503


def test_downloaded_case_checksum_and_hash_chain_verify_offline(env, tmp_path):
    from scripts.verify_soc_evidence import verify_file, verify_evidence_export, EvidenceVerificationError

    client, _ = env
    alert_id = seed()[0]
    assert client.patch(BASE + "/alerts/" + alert_id, headers=headers(),
                        json={"status": "INVESTIGATING", "note": "local-only synthetic evidence"}).status_code == 200
    envelope = client.post(BASE + "/alerts/" + alert_id + "/evidence",
                           headers=headers(), json={"include_notes": True}).json()
    saved = tmp_path / "offline_evidence.json"
    saved.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    report = verify_file(saved)
    assert report["local_checksum_verified"] is True
    assert report["local_audit_chain_verified"] is True
    assert report["authenticated"] is False
    assert report["entries"] == 3
    assert report["head_sha256"] == envelope["payload"]["audit_integrity"]["head_sha256"]
    tampered = json.loads(saved.read_text())
    tampered["payload"]["audit_events"][0]["new_status"] = "RESOLVED"
    # A changed payload with its old checksum fails at outer digest.
    with pytest.raises(EvidenceVerificationError, match="payload SHA-256"):
        verify_evidence_export(tampered)
    # Recomputing the envelope checksum still leaves the event hash chain broken.
    canonical = json.dumps(tampered["payload"], sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode()
    tampered["payload_sha256"] = hashlib.sha256(canonical).hexdigest()
    with pytest.raises(EvidenceVerificationError, match="Audit chain mismatch"):
        verify_evidence_export(tampered)
    saved.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(EvidenceVerificationError, match="Audit chain mismatch"):
        verify_file(saved)


def test_redacted_case_verifies_offline_and_note_digest_is_checked(env):
    from scripts.verify_soc_evidence import verify_evidence_export, EvidenceVerificationError

    client, _ = env
    identifier = seed()[0]
    assert client.patch(BASE + "/alerts/" + identifier, headers=headers(),
                        json={"status": "INVESTIGATING", "note": "REDACT THIS"}).status_code == 200
    clean = client.post(BASE + "/alerts/" + identifier + "/evidence", headers=headers(),
                        json={"include_notes": False}).json()
    assert verify_evidence_export(clean)["local_checksum_verified"]
    assert "REDACT THIS" not in json.dumps(clean)
    included = client.post(BASE + "/alerts/" + identifier + "/evidence",
                           headers=headers(), json={"include_notes": True}).json()
    included["payload"]["history"][-1]["note"] = "altered"
    included["payload_sha256"] = hashlib.sha256(
        json.dumps(included["payload"], sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False, allow_nan=False).encode()
    ).hexdigest()
    with pytest.raises(EvidenceVerificationError, match="Analyst note"):
        verify_evidence_export(included)


def test_model_score_change_detected_against_sealed_summary(env):
    client, path = env
    alert_id = seed()[0]
    first = client.get(BASE + "/alerts/" + alert_id, headers=headers())
    assert first.status_code == 200
    assert first.json()["audit_integrity"]["model_evidence_seal_origin"] == "recorded"
    assert len(first.json()["audit_integrity"]["model_evidence_seal_sha256"]) == 64
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE alerts SET risk_index=7.7 WHERE id=?", (alert_id,))
    assert client.get(BASE + "/alerts/" + alert_id, headers=headers()).status_code == 503
    assert client.post(BASE + "/alerts/" + alert_id + "/evidence",
                       headers=headers(), json={}).status_code == 503
    with sqlite3.connect(path) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE soc_alert_seals SET model_evidence_sha256=? WHERE alert_id=?",
                         ("f" * 64, alert_id))


def test_offline_verifier_rejects_tampered_model_score_after_checksum_recalculation(env):
    from scripts.verify_soc_evidence import verify_evidence_export, EvidenceVerificationError

    client, _ = env
    alert_id = seed()[0]
    envelope = client.post(BASE + "/alerts/" + alert_id + "/evidence",
                           headers=headers(), json={}).json()
    envelope["payload"]["alert"]["risk_index"] = 0.1
    envelope["payload_sha256"] = hashlib.sha256(
        json.dumps(envelope["payload"], sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False, allow_nan=False).encode()
    ).hexdigest()
    with pytest.raises(EvidenceVerificationError, match="Original model evidence"):
        verify_evidence_export(envelope)


def test_missing_detection_activity_is_not_silently_accepted(env):
    client, path = env
    alert_id = seed()[0]
    with sqlite3.connect(path) as conn:
        # Direct uncontrolled SQLite modification, bypassing the app.
        conn.execute("DELETE FROM alert_events WHERE alert_id=?", (alert_id,))
    assert client.get(BASE + "/alerts/" + alert_id, headers=headers()).status_code == 503
    assert client.post(BASE + "/alerts/" + alert_id + "/evidence",
                       headers=headers(), json={}).status_code == 503


def test_empty_filtered_csv_is_header_only_and_does_not_create_audit(env):
    client, _ = env
    alert_id = seed()[0]
    r = client.post(BASE + "/alerts/export/csv", headers=headers(), json={
        "status": "FALSE_POSITIVE", "limit": 10,
    })
    assert r.status_code == 200
    body = r.json()
    assert body["exported_count"] == 0
    assert body["matching_total"] == 0
    assert body["audit_recorded"] is False
    assert len(list(csv.reader(io.StringIO(body["content"])))) == 1
    assert client.get(BASE + "/alerts/" + alert_id + "/audit",
                      headers=headers()).json()["integrity"]["event_count"] == 1
