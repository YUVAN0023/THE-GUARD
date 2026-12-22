"""Security Command dashboard: real SQLite counts, safe API and wired UI.

All records are synthetic and temporary. No live traffic or test-set inputs.
"""
from datetime import date, timedelta, timezone, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.database import alerts as store
from backend.main import app

KEY = "local-hub-test-key-2026-secure"
API = "/api/v1/soc/analytics"


@pytest.fixture
def hub(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "db" / "alerts.sqlite3"))
    return TestClient(app)


def add_alert(label="DDOS", severity="HIGH", risk_index=88.0):
    return store.save_alerts([{
        "alert": True, "predicted_class": label, "reported_label": label,
        "severity": severity, "risk_score": .8, "risk_index": risk_index,
        "xgboost_attack_score": .9, "autoencoder_percentile": .3,
        "isolation_percentile": .4, "configuration_sha256": "c"*64,
    }])[0]


def headers():
    return {"X-Guard-Demo-Key": KEY}


def test_dashboard_empty_data_is_real_zero_not_fake_demo_telemetry(hub):
    result = hub.get(API, params={"days": 14}, headers=headers())
    assert result.status_code == 200, result.text
    data = result.json()
    assert data["live_monitoring"] is False
    assert data["source"] == "persisted_local_model_positive_alerts_only"
    assert data["total_saved"] == data["open_cases"] == 0
    assert data["total_in_period"] == data["high_critical"] == 0
    assert len(data["timeline"]) == 14
    assert all(day["count"] == 0 for day in data["timeline"])
    assert data["recent_alerts"] == data["top_classes"] == []
    assert sum(data["by_status"].values()) == sum(data["by_severity"].values()) == 0


def test_real_totals_status_severity_and_recent_saved_labels(hub):
    a = add_alert("DDOS", "CRITICAL", 96)
    b = add_alert("DDOS", "HIGH", 81)
    c = add_alert("PortScan", "MEDIUM", 60)
    response = hub.patch("/api/v1/soc/alerts/" + b,
                         headers=headers(),
                         json={"status": "INVESTIGATING", "note": "DO NOT SHOW THIS NOTE"})
    assert response.status_code == 200, response.text
    assert hub.patch("/api/v1/soc/alerts/" + c, headers=headers(),
                     json={"status": "FALSE_POSITIVE", "note": ""}).status_code == 200
    result = hub.get(API, headers=headers())
    assert result.status_code == 200
    data = result.json()
    assert data["total_saved"] == 3
    assert data["total_in_period"] == 3
    assert data["open_cases"] == 2
    assert data["high_critical"] == 2
    assert data["by_status"]["NEW"] == 1
    assert data["by_status"]["INVESTIGATING"] == 1
    assert data["by_status"]["FALSE_POSITIVE"] == 1
    assert data["by_severity"]["CRITICAL"] == 1
    assert data["by_severity"]["HIGH"] == 1
    assert data["by_severity"]["MEDIUM"] == 1
    assert data["top_classes"][0] == {"label": "DDOS", "count": 2}
    assert {row["id"] for row in data["recent_alerts"]} == {a,b,c}
    assert sum(day["count"] for day in data["timeline"]) == 3
    for record in data["recent_alerts"]:
        assert set(record) == {"id","reported_label","severity","status","risk_index","created_at"}
    assert "DO NOT SHOW THIS NOTE" not in result.text
    assert "analyst_note" not in result.text
    assert "xgboost_attack_score" not in result.text
    assert "configuration_sha256" not in result.text


def test_alert_analytics_uses_utc_buckets_inclusive_last_date(hub):
    ids = [add_alert("A"), add_alert("A"), add_alert("B")]
    today = date(2026,12,22)
    with store._db() as conn:
        conn.execute("UPDATE alerts SET created_at=? WHERE id=?",
                     ("2026-12-15T15:00:00.000000+00:00", ids[0]))
        conn.execute("UPDATE alerts SET created_at=? WHERE id=?",
                     ("2026-12-16T00:00:00.000000+00:00", ids[1]))
        conn.execute("UPDATE alerts SET created_at=? WHERE id=?",
                     ("2026-12-22T23:59:59.000000+00:00", ids[2]))
    history = store.alert_analytics(days=7,today=today)
    assert history["period_start_utc"] == "2026-12-16"
    assert history["period_end_utc"] == "2026-12-22"
    assert history["total_saved"] == 3
    assert history["total_in_period"] == 2
    assert history["timeline"][0] == {"date":"2026-12-16","count":1}
    assert history["timeline"][-1] == {"date":"2026-12-22","count":1}
    assert len(history["timeline"]) == 7
    assert sum(day["count"] for day in history["timeline"]) == 2


def test_auth_validation_query_bounds_and_no_mutating_analytics(hub):
    add_alert()
    assert hub.get(API).status_code == 401
    assert hub.get(API,headers={"X-Guard-Demo-Key":"bad"}).status_code == 401
    for value in ("0","6","91","1000","-1","nan","1.5","100;DROP TABLE alerts"):
        assert hub.get(API, params={"days":value}, headers=headers()).status_code == 422
    r = hub.get(API, params={"days":90}, headers=headers())
    assert r.status_code == 200
    assert len(r.json()["timeline"]) == 90
    r = hub.get(API, params={"days":7}, headers=headers())
    assert len(r.json()["timeline"]) == 7
    detail = store.list_alerts()
    assert detail["total"] == 1
    alert = store.get_alert(detail["items"][0]["id"])
    assert alert["audit_integrity"]["event_count"] == 1


def test_dashboard_semantics_and_low_dependency_charts(hub):
    html = hub.get("/").text
    for marker in (
        'id="overview-heading"', 'id="hub-key"', 'id="hub-sync"',
        'id="hub-status"', 'id="hub-range"', 'id="hub-total"',
        'id="hub-open"', 'id="hub-high"', 'id="hub-period"',
        'id="hub-timeline-chart"', 'id="hub-timeline-table"',
        'id="hub-severity-chart"', 'id="hub-severity-legend"',
        'id="hub-status-bars"', 'id="hub-class-bars"', 'id="hub-recent"',
        'id="tool-index"', 'id="api-indicator"', 'id="ml-metric"',
    ):
        assert marker in html
    assert "No live" in html or "no live" in html
    js = hub.get("/app.js").text
    assert "/api/v1/soc/analytics?days=" in js
    assert "createElementNS" in js
    assert "createObjectURL" in js  # Existing evidence-download path preserved
    assert "Math.random" not in js
    assert "setInterval(" not in js
    css = hub.get("/styles.css").text
    assert ".hub-timeline-chart" in css
    assert ".hub-donut" in css
    assert ".hub-detail-grid" in css
    assert ".hub-tool-links" in css
