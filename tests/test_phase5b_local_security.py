"""Phase 5B localhost HTTP boundary and rate-limiter regression tests.

These test guardrails for a single-machine research demo. They are NOT a
production authentication, authorization, proxy or DoS security assessment.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend import local_guard

KEY = "phase5b-local-host-and-origin-test-key"
REQUEST = {
    "amount_inr": 1200,
    "payer_id": "synthetic-A",
    "payee_id": "synthetic-B",
    "timestamp": "2026-12-22T12:00:00+00:00",
}


@pytest.mark.parametrize("host", [
    "evil.test", "127.0.0.1.evil.test", "localhost.attacker",
    "127.0.0.1@evil.test", "localhost/", "[::1]x", "127.0.0.1:999999",
    "[::1", "::1", "LOCALHOST.",
])
def test_malformed_or_external_host_rejected_even_on_public_demo_routes(host):
    client = TestClient(app)
    response = client.get("/health", headers={"Host": host})
    assert response.status_code == 400
    assert "local hostnames" in response.json()["detail"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


@pytest.mark.parametrize("host", ["localhost:8000", "127.0.0.1:8000", "[::1]:8000", "testserver"])
def test_local_hostnames_accepted(host):
    response = TestClient(app).get("/health", headers={"Host": host})
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.parametrize("origin", [
    "https://malicious.example", "http://localhost.attacker:8000",
    "null", "http://testserver.evil", "http://testserver:8000",
    "http://127.0.0.1@evil.test",
])
def test_cross_origin_browser_post_rejected(origin):
    r = TestClient(app).post("/api/v1/fraud/assess", headers={"Origin": origin}, json=REQUEST)
    assert r.status_code == 403
    assert "Cross-origin" in r.json()["detail"]


def test_matching_origin_and_headless_local_clients_supported():
    client = TestClient(app)
    no_origin = client.post("/api/v1/fraud/assess", json=REQUEST)
    with_origin = client.post(
        "/api/v1/fraud/assess",
        headers={"Origin": "http://testserver"}, json=REQUEST,
    )
    assert no_origin.status_code == with_origin.status_code == 200
    assert no_origin.json()["risk_score"] == with_origin.json()["risk_score"]
    assert client.post("/api/v1/fraud/assess", headers={
        "Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000",
    }, json=REQUEST).status_code == 200


@pytest.mark.parametrize("host", ["localhost:", "[::1]:", "127.0.0.1:"])
def test_empty_explicit_host_port_rejected(host):
    r = TestClient(app).get("/health", headers={"Host": host})
    assert r.status_code == 400


def test_origin_scheme_must_match_http_scheme_even_with_same_host_and_port():
    client = TestClient(app, base_url="http://127.0.0.1:8000")
    allowed = client.post(
        "/api/v1/fraud/assess",
        headers={"Origin": "http://127.0.0.1:8000"}, json=REQUEST,
    )
    mismatch = client.post(
        "/api/v1/fraud/assess",
        headers={"Origin": "https://127.0.0.1:8000"}, json=REQUEST,
    )
    assert allowed.status_code == 200
    assert mismatch.status_code == 403


def test_origin_scheme_allows_exact_https_on_https_test_transport():
    client = TestClient(app, base_url="https://testserver")
    response = client.post(
        "/api/v1/fraud/assess",
        headers={"Origin": "https://testserver"}, json=REQUEST,
    )
    assert response.status_code == 200
    wrong_scheme = client.post(
        "/api/v1/fraud/assess",
        headers={"Origin": "http://testserver"}, json=REQUEST,
    )
    assert wrong_scheme.status_code == 403


def test_local_api_rate_limit_and_retry_after(monkeypatch, tmp_path):
    clock = [1000.0]
    limiter = local_guard.LocalRateLimiter(
        limit=2, window_seconds=60, clock=lambda: clock[0]
    )
    monkeypatch.setattr(local_guard, "rate_limiter", limiter)
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "isolated.sqlite3"))
    client = TestClient(app)
    headers = {"X-Guard-Demo-Key": KEY}
    assert client.get("/api/v1/soc/stats", headers=headers).status_code == 200
    assert client.get("/api/v1/soc/stats", headers=headers).status_code == 200
    blocked = client.get("/api/v1/soc/stats", headers=headers)
    assert blocked.status_code == 429
    assert blocked.headers["Retry-After"] == "60"
    assert blocked.headers["Cache-Control"] == "no-store"
    # Unprivileged research health path isn't counted by local SOC limiter.
    assert client.get("/health").status_code == 200
    clock[0] += 60
    assert client.get("/api/v1/soc/stats", headers=headers).status_code == 200


def test_limiter_isolated_peers_and_bounded_memory():
    clock = [0.0]
    limiter = local_guard.LocalRateLimiter(
        limit=1, window_seconds=30, max_peers=2, clock=lambda: clock[0]
    )
    assert limiter.allow("127.0.0.1") == (True, 0)
    assert limiter.allow("127.0.0.1") == (False, 30)
    assert limiter.allow("::1") == (True, 0)
    clock[0] += 31
    assert limiter.allow("new-peer") == (True, 0)
    assert len(limiter._hits) <= 2


def test_investigation_response_hardening_including_auth_errors(monkeypatch):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    client = TestClient(app)
    r = client.get("/api/v1/soc/stats")
    assert r.status_code == 401
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert r.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "X-Guard-Demo-Key" not in r.text
