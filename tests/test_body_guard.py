import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.body_guard import MAX_API_BODY


@pytest.mark.parametrize("headers, expected", [
    ({"content-length": str(MAX_API_BODY + 1)}, 413),
    ({"content-length": "-1"}, 400),
    ({"content-length": "abc"}, 400),
    ({"content-length": "9"}, 400),
    ({"content-encoding": "gzip"}, 415),
])
def test_reject_before_validation(headers, expected):
    with TestClient(app) as client:
        response = client.post("/api/v1/fraud/assess", content=b"{}", headers=headers)
    assert response.status_code == expected
    assert response.headers["cache-control"] == "no-store"


def test_streamed_oversize():
    with TestClient(app) as client:
        response = client.post("/api/v1/fraud/assess",
                               content=iter([b"x" * MAX_API_BODY, b"x"]))
    assert response.status_code == 413


def test_normal_json_replayed():
    with TestClient(app) as client:
        response = client.post("/api/v1/fraud/assess", json={
            "amount_inr": 100, "payer_id": "a", "payee_id": "b",
            "timestamp": "2026-01-01T00:00:00Z"})
    assert response.status_code == 200
    assert "risk_score" in response.json()


def test_exact_limit_reaches_validation():
    with TestClient(app) as client:
        response = client.post("/api/v1/fraud/assess",
                               content=b"{}" + b" " * (MAX_API_BODY - 2),
                               headers={"content-type": "application/json"})
    assert response.status_code == 422
