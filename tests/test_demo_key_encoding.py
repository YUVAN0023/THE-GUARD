"""Regression: non-ASCII credentials must not trigger compare_digest TypeError."""
import pytest
from fastapi import HTTPException
from backend.security import require_demo_key

@pytest.mark.parametrize("provided", [None, "", "wrong", "é" * 16, "🔑" * 16])
def test_invalid_credentials_are_unauthorized(monkeypatch, provided):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", "local-research-key-123")
    with pytest.raises(HTTPException) as exc:
        require_demo_key(provided)
    assert exc.value.status_code == 401

@pytest.mark.parametrize("key", ["local-research-key-123", "é" * 16])
def test_exact_key_matches(monkeypatch, key):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", key)
    require_demo_key(key)

@pytest.mark.parametrize("key", ["", "short"])
def test_unconfigured_key_fails_closed(monkeypatch, key):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", key)
    with pytest.raises(HTTPException) as exc:
        require_demo_key(key)
    assert exc.value.status_code == 503
