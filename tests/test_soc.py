"""SOC integration tests: local SQLite persistence and human-in-the-loop workflows.

All model predictions are synthetic. No Colab artifacts, test partition,
customer data or live traffic are used.
"""
from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.database import alerts as store
from backend.main import app
from backend.services import network_service

KEY = "test-only-high-entropy-development-key"
SHA = "a" * 64
URL = "/api/v1"


@pytest.fixture
def environment(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "data" / "research.sqlite3"))

    class Frozen:
        config_sha256 = SHA

    class Engine:
        feature_names = ["fwd", "back"]
        frozen_fusion = Frozen()

        def analyze(self, matrix):
            detections = []
            for row in matrix:
                positive = bool(row[0] >= 1)
                detections.append({
                    "alert": positive,
                    "predicted_class": "DDOS" if positive else "BENIGN",
                    "reported_label": "DDOS" if positive else "NO_ALERT",
                    "severity": "HIGH" if positive else "LOW",
                    "risk_score": 0.88 if positive else 0.01,
                    "risk_index": 91.0 if positive else 3.0,
                    "xgboost_attack_score": 0.91 if positive else 0.001,
                    "autoencoder_percentile": 0.28 if positive else 0.01,
                    "isolation_percentile": 0.39 if positive else 0.03,
                    "configuration_sha256": SHA,
                })
            return detections

    monkeypatch.setattr(network_service, "_ensemble_for", lambda _: Engine())
    return TestClient(app), tmp_path / "data" / "research.sqlite3"


def headers():
    return {"X-Guard-Demo-Key": KEY}


def analyze(client, values):
    return client.post(URL + "/network/analyze", headers=headers(),
                       json={"flows": [{"fwd": value, "back": 5} for value in values]})


def test_alert_persistence_and_empty_first_run(environment):
    client, path = environment
    empty = client.get(URL + "/soc/alerts", headers=headers())
    assert empty.status_code == 200
    assert empty.json()["total"] == 0
    assert path.is_file()

    response = analyze(client, [10, 0])
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["saved_alert_count"] == 1
    assert data["saved_alert_ids"][1] is None
    stored_id = data["saved_alert_ids"][0]
    assert str(uuid.UUID(stored_id)) == stored_id
    assert client.get(URL + "/soc/stats", headers=headers()).json()["by_status"]["NEW"] == 1

    # A newly-created SQLite connection sees the same durable record.
    history = store.list_alerts()
    assert history["total"] == 1
    assert history["items"][0]["id"] == stored_id
    assert history["items"][0]["source"] == "offline_extracted_flow"
    assert history["items"][0]["configuration_sha256"] == SHA
    detail = client.get(URL + "/soc/alerts/" + stored_id, headers=headers())
    assert detail.status_code == 200
    assert detail.json()["events"][0]["action"] == "DETECTED"

    # The raw 70-feature upload must NOT be stored.
    with sqlite3.connect(path) as conn:
        columns = [row[1] for row in conn.execute("PRAGMA table_info(alerts)")]
        assert not any(column in columns for column in ("fwd", "back", "flows", "payload"))
        assert conn.execute("SELECT COUNT(*) FROM alert_events").fetchone()[0] == 1


def test_soc_filter_search_pagination_and_status_audit(environment):
    client, _ = environment
    assert analyze(client, [1, 2, 3, 4]).status_code == 200
    resp = client.get(URL + "/soc/alerts?limit=2&offset=1", headers=headers())
    assert resp.status_code == 200
    assert resp.json()["total"] == 4 and len(resp.json()["items"]) == 2
    assert client.get(URL + "/soc/alerts?severity=HIGH&q=DDOS", headers=headers()).json()["total"] == 4
    assert client.get(URL + "/soc/alerts?severity=LOW", headers=headers()).json()["total"] == 0
    assert client.get(URL + "/soc/alerts?q=%27%20OR%201%3D1--", headers=headers()).json()["total"] == 0
    assert client.get(URL + "/soc/alerts?limit=101", headers=headers()).status_code == 422
    assert client.get(URL + "/soc/alerts?status=ACTIVE", headers=headers()).status_code == 422
    alert_id = client.get(URL + "/soc/alerts", headers=headers()).json()["items"][0]["id"]
    updated = client.patch(URL + "/soc/alerts/" + alert_id, headers=headers(),
                           json={"status": "INVESTIGATING", "note": "Review packet-timing evidence."})
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "INVESTIGATING"
    assert updated.json()["analyst_note"] == "Review packet-timing evidence."
    assert len(updated.json()["events"]) == 2
    assert updated.json()["events"][-1]["action"] == "STATUS_UPDATED"
    assert client.get(URL + "/soc/alerts?status=INVESTIGATING", headers=headers()).json()["total"] == 1
    assert client.get(URL + "/soc/stats", headers=headers()).json()["by_status"]["INVESTIGATING"] == 1

    revised = client.patch(URL + "/soc/alerts/" + alert_id, headers=headers(),
                           json={"status": "INVESTIGATING", "note": "Reviewed, retaining evidence."})
    assert revised.json()["events"][-1]["action"] == "NOTE_UPDATED"
    final = client.patch(URL + "/soc/alerts/" + alert_id, headers=headers(),
                         json={"status": "FALSE_POSITIVE", "note": "Confirmed benign in local exercise."})
    assert final.json()["status"] == "FALSE_POSITIVE"
    assert final.json()["events"][-1]["previous_status"] == "INVESTIGATING"
    assert client.get(URL + "/soc/stats", headers=headers()).json()["by_status"]["FALSE_POSITIVE"] == 1


def test_soc_draft_from_persisted_alert_without_submission(environment):
    client, _ = environment
    identifier = analyze(client, [8]).json()["saved_alert_ids"][0]
    update = client.patch(URL + "/soc/alerts/" + identifier, headers=headers(),
                          json={"status": "INVESTIGATING", "note": "Synthetic lab exercise."})
    assert update.status_code == 200
    draft_resp = client.post(URL + "/soc/alerts/" + identifier + "/draft", headers=headers())
    assert draft_resp.status_code == 200, draft_resp.text
    result = draft_resp.json()
    assert result["source_alert_id"] == identifier
    draft = result["draft"]
    assert draft["status"] == "DRAFT_REQUIRES_HUMAN_REVIEW"
    assert draft["reportability_assessment"] == "NOT_DETERMINED"
    assert any(identifier in item for item in draft["evidence"])
    assert any("Synthetic lab exercise" in item for item in draft["evidence"])
    assert "nothing submitted" in result["warning"]
    assert client.get(URL + "/soc/alerts/" + identifier, headers=headers()).json()["status"] == "INVESTIGATING"


def test_soc_missing_bad_key_missing_alert_and_invalid_status(environment, monkeypatch):
    client, _ = environment
    assert client.get(URL + "/soc/stats").status_code == 401
    assert client.get(URL + "/soc/alerts", headers={"X-Guard-Demo-Key": "bad"}).status_code == 401
    assert client.get(URL + "/soc/alerts/" + str(uuid.uuid4()), headers=headers()).status_code == 404
    assert client.post(URL + "/soc/alerts/" + str(uuid.uuid4()) + "/draft",
                       headers=headers()).status_code == 404
    assert client.get(URL + "/soc/alerts/not-a-uuid", headers=headers()).status_code == 422
    assert client.patch(URL + "/soc/alerts/" + str(uuid.uuid4()), headers=headers(),
                        json={"status": "INVALID"}).status_code == 422
    assert client.patch(URL + "/soc/alerts/" + str(uuid.uuid4()), headers=headers(),
                        json={"status": "NEW", "note": "X" * 2001}).status_code == 422
    monkeypatch.delenv("GUARD_DEMO_API_KEY")
    assert client.get(URL + "/soc/stats").status_code == 503


def test_failed_batch_is_atomic_and_model_missing_alert_blocked(environment):
    client, _ = environment
    good = {
        "alert": True, "predicted_class": "DDOS", "reported_label": "DDOS",
        "severity": "HIGH", "risk_score": 0.8, "risk_index": 95,
        "xgboost_attack_score": 0.8, "autoencoder_percentile": 0.5,
        "isolation_percentile": 0.3, "configuration_sha256": SHA,
    }
    broken = {**good, "severity": "NOT_A_SEVERITY"}
    with pytest.raises(ValueError):
        store.save_alerts([good, broken])
    assert store.list_alerts()["total"] == 0
    with pytest.raises(ValueError, match="binary alert"):
        store.save_alerts([{"predicted_class": "DDOS"}])
    assert store.list_alerts()["total"] == 0
    assert analyze(client, [0, 0]).json()["saved_alert_count"] == 0
    assert store.list_alerts()["total"] == 0


def test_notes_maximum_length_still_generate_valid_draft(environment):
    client, _ = environment
    identifier = analyze(client, [3]).json()["saved_alert_ids"][0]
    assert client.patch(URL + "/soc/alerts/" + identifier, headers=headers(),
                        json={"status": "INVESTIGATING", "note": "A" * 2000}).status_code == 200
    draft = client.post(URL + "/soc/alerts/" + identifier + "/draft", headers=headers())
    assert draft.status_code == 200
    assert draft.json()["draft"]["status"] == "DRAFT_REQUIRES_HUMAN_REVIEW"
