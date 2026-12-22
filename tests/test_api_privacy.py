import pytest
from fastapi.testclient import TestClient
from backend.main import app

@pytest.mark.parametrize("path,payload", [
    ("/api/v1/fraud/assess", {"amount_inr": "PRIVATE_SENTINEL"}),
    ("/api/v1/incidents/draft", {"observed_at": "PRIVATE_SENTINEL"}),
    ("/api/v1/intelligence/search", {"query": {"PRIVATE_SENTINEL": 1}}),
    ("/api/v1/intelligence/passages", {"query": "PRIVATE_SENTINEL", "top_k": 99}),
])
def test_invalid_request_does_not_echo_input(path, payload):
    client = TestClient(app, base_url="http://localhost")
    response = client.post(path, json=payload)
    assert response.status_code == 422
    assert response.json() == {"detail": "Request validation failed"}
    assert "PRIVATE_SENTINEL" not in response.text
    assert response.headers["cache-control"] == "no-store"

def test_malformed_json_is_private():
    client = TestClient(app, base_url="http://localhost")
    response = client.post("/api/v1/fraud/assess", content='{"PRIVATE_SENTINEL":', headers={"content-type": "application/json"})
    assert response.status_code == 422
    assert "PRIVATE_SENTINEL" not in response.text
    assert response.headers["cache-control"] == "no-store"

def test_successful_fraud_response_is_not_cached():
    client = TestClient(app, base_url="http://localhost")
    response = client.post("/api/v1/fraud/assess", json={
        "amount_inr": 100, "payer_id": "a", "payee_id": "b",
        "timestamp": "2026-12-22T12:00:00Z"
    })
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
