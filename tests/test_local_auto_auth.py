"""Strict one-device browser auto-session security regression tests.

Use synthetic saved alerts; no real API key, PCAP or frozen model assets.
"""
from __future__ import annotations

import os
from fastapi.testclient import TestClient
import pytest

from backend.main import app
from backend.local_session import (
    COOKIE, CSRF_HEADER, SessionStore, sessions, TTL_SECONDS,
    _bound_to_loopback,
)
from scripts.start_guard_local import configure_local_environment

KEY = "test-local-demo-key-only-not-real-user-secret-2026"
FETCH_HEADERS = {
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
}
URL = "http://127.0.0.1:8000"


def browser(*, client_host="127.0.0.1", base_url=URL):
    return TestClient(
        app,
        base_url=base_url,
        client=(client_host, 52123),
    )


@pytest.fixture
def configured(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_LOCAL_AUTO_AUTH", "1")
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "alerts.sqlite3"))
    monkeypatch.delenv("GUARD_MODEL_ROOT", raising=False)
    return browser()


def bootstrap(client):
    return client.get("/api/v1/auth/local-bootstrap", headers=FETCH_HEADERS)


def headers(csrf, **extra):
    return {**FETCH_HEADERS, CSRF_HEADER: csrf, **extra}


def test_disabled_by_default_preserves_original_manual_demo_key(monkeypatch, tmp_path):
    monkeypatch.delenv("GUARD_LOCAL_AUTO_AUTH", raising=False)
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "isolated.sqlite3"))
    client = browser()
    r = bootstrap(client)
    assert r.status_code == 403
    assert COOKIE not in client.cookies
    assert client.get("/api/v1/soc/stats", headers=FETCH_HEADERS).status_code == 401
    success = client.get("/api/v1/soc/stats", headers={"X-Guard-Demo-Key": KEY})
    assert success.status_code == 200
    assert success.json()["total"] == 0


def test_launcher_creates_ephemeral_private_key_without_disclosing_it():
    provided = {}
    result = configure_local_environment(provided)
    assert result["GUARD_LOCAL_AUTO_AUTH"] == "1"
    assert len(result["GUARD_DEMO_API_KEY"]) == 64
    assert result["GUARD_DEMO_API_KEY"] == provided["GUARD_DEMO_API_KEY"]
    again = configure_local_environment(provided)
    assert again["GUARD_DEMO_API_KEY"] == result["GUARD_DEMO_API_KEY"]
    with pytest.raises(ValueError):
        configure_local_environment({"GUARD_DEMO_API_KEY": "short"})


def test_auto_local_cookie_is_httponly_strict_and_no_key_is_returned(configured):
    response = bootstrap(configured)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["mode"] == "local_browser_session"
    assert len(result["csrf_token"]) == 64
    assert KEY not in response.text
    cookie = response.headers.get("set-cookie", "").lower()
    assert f"{COOKIE}=" in cookie
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/api/v1" in cookie
    assert result["expires_in_seconds"] == TTL_SECONDS
    assert response.headers["Cache-Control"] == "no-store"
    assert "authorization" not in response.headers


def test_cookie_alone_never_authorizes_protected_soc(configured):
    response = bootstrap(configured)
    csrf = response.json()["csrf_token"]
    assert configured.get("/api/v1/soc/stats", headers=FETCH_HEADERS).status_code == 401
    assert configured.get("/api/v1/soc/stats", headers=headers("f" * 64)).status_code == 401
    assert configured.get("/api/v1/soc/stats", headers=headers(csrf)).status_code == 200
    assert configured.get("/api/v1/soc/analytics?days=7", headers=headers(csrf)).status_code == 200
    assert configured.get("/api/v1/soc/stats", headers=headers(csrf)).headers["Cache-Control"] == "no-store"


def test_auto_session_can_perform_write_with_both_csrf_and_same_origin(configured):
    from backend.database.alerts import save_alerts, get_alert

    record = {
        "alert":True,"predicted_class":"DDOS","reported_label":"DDOS",
        "severity":"HIGH","risk_score":0.85,"risk_index":87.0,
        "xgboost_attack_score":0.9,"autoencoder_percentile":0.4,
        "isolation_percentile":0.5,"configuration_sha256":"e"*64
    }
    alert_id = save_alerts([record])[0]
    csrf = bootstrap(configured).json()["csrf_token"]
    route = "/api/v1/soc/alerts/" + alert_id
    denied = configured.patch(route, json={"status":"INVESTIGATING","note":"test"})
    assert denied.status_code == 401
    accepted = configured.patch(
        route, json={"status":"INVESTIGATING","note":"synthetic only"},
        headers=headers(csrf, Origin=URL),
    )
    assert accepted.status_code == 200, accepted.text
    assert get_alert(alert_id)["status"] == "INVESTIGATING"
    wrong_origin = configured.patch(
        route,json={"status":"RESOLVED","note":"bad"},
        headers=headers(csrf, Origin="https://attacker.invalid"),
    )
    assert wrong_origin.status_code == 403
    assert get_alert(alert_id)["status"] == "INVESTIGATING"


@pytest.mark.parametrize("changes", [
    {"Sec-Fetch-Site":"cross-site"},
    {"Sec-Fetch-Site":"same-site"},
    {"Sec-Fetch-Site":"none"},
    {"Sec-Fetch-Mode":"navigate"},
    {"Sec-Fetch-Mode":"no-cors"},
    {"Sec-Fetch-Dest":"document"},
    {"Sec-Fetch-Site":""},
    {"Origin":"https://evil.invalid"},
    {"Forwarded":"for=127.0.0.1"},
    {"X-Forwarded-For":"127.0.0.1"},
])
def test_untrusted_browser_metadata_never_receives_bootstrap_cookie(configured, changes):
    fields = {**FETCH_HEADERS, **changes}
    response = configured.get("/api/v1/auth/local-bootstrap", headers=fields)
    assert response.status_code in (400,403)
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("base_url,client_host", [
    ("http://localhost:8000","127.0.0.1"),
    ("http://127.0.0.1:8000","192.0.2.5"),
    ("http://127.0.0.1:8000","::1"),
    ("http://127.0.0.1:8000","testclient"),
    ("https://127.0.0.1:8000","127.0.0.1"),
])
def test_auto_auth_never_bootstraps_on_non_exact_endpoint(monkeypatch, base_url, client_host):
    monkeypatch.setenv("GUARD_LOCAL_AUTO_AUTH","1")
    monkeypatch.setenv("GUARD_DEMO_API_KEY",KEY)
    response = bootstrap(browser(base_url=base_url, client_host=client_host))
    assert response.status_code == 403
    assert "set-cookie" not in response.headers


def test_rebootstrap_invalidates_previous_cookie_csrf_and_logout(configured):
    first = bootstrap(configured)
    csrf1 = first.json()["csrf_token"]
    cookie1 = configured.cookies.get(COOKIE)
    second = bootstrap(configured)
    csrf2 = second.json()["csrf_token"]
    assert csrf1 != csrf2
    assert configured.get("/api/v1/soc/stats", headers=headers(csrf1)).status_code == 401
    assert configured.get("/api/v1/soc/stats", headers=headers(csrf2)).status_code == 200
    signout = configured.post(
        "/api/v1/auth/local-logout", headers=headers(csrf2, Origin=URL)
    )
    assert signout.status_code == 200, signout.text
    assert signout.json()["signed_out"] is True
    assert configured.get("/api/v1/soc/stats", headers=headers(csrf2)).status_code == 401


def test_session_expiry_revoke_and_global_session_limit():
    t = [10.0]
    store = SessionStore(clock=lambda:t[0])
    pair = store.issue()
    assert store.check(*pair)
    assert not store.check(pair[0], "a" * 64)
    t[0] += TTL_SECONDS
    assert not store.check(*pair)
    store.revoke(pair[0])
    for i in range(16):
        token, csrf = store.issue()
        assert store.check(token, csrf)
    with pytest.raises(OverflowError):
        store.issue()


def test_manual_explicit_bad_key_cannot_fall_through_to_local_session(configured):
    csrf = bootstrap(configured).json()["csrf_token"]
    rejected = configured.get(
        "/api/v1/soc/stats",
        headers=headers(csrf, **{"X-Guard-Demo-Key":"wrong-manual-key"}),
    )
    assert rejected.status_code == 401
    allowed = configured.get(
        "/api/v1/soc/stats", headers={"X-Guard-Demo-Key":KEY}
    )
    assert allowed.status_code == 200


def test_auto_auth_is_limited_to_protected_api_paths(configured):
    csrf = bootstrap(configured).json()["csrf_token"]
    assert configured.get("/health", headers=headers(csrf)).status_code == 200
    # No forged demo-key access is added to unrelated endpoints.
    assert configured.get("/api/v1/soc/stats", headers=headers(csrf)).status_code == 200
    assert configured.get("/api/v1/network/schema", headers=headers(csrf)).status_code == 503


def test_frontend_has_local_bootstrap_but_never_stores_key(configured):
    html = configured.get("/").text
    script = configured.get("/app.js").text
    assert 'id="local-auth-badge"' in html
    assert "initializeLocalSession()" in script
    assert "/api/v1/auth/local-bootstrap" in script
    assert "researchAuthHeaders" in script
    assert "X-Guard-Local-CSRF" in script
    assert "localStorage" in script  # only in the explicit negative security comment
    assert "localStorage.setItem(" not in script
    assert "sessionStorage.setItem(" not in script
