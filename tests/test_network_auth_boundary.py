"""Regression coverage for shared network research authentication."""
import pytest
from fastapi import HTTPException

from backend.services import network_service


@pytest.mark.parametrize("provided", [None, "", "wrong-key", "é" * 16, "🔑" * 16])
def test_invalid_key_rejected_before_model_access(monkeypatch, tmp_path, provided):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", "valid-demo-key-123")
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    def forbidden(*args):
        pytest.fail("Unauthenticated request accessed model artifacts")
    monkeypatch.setattr(network_service, "_ensemble_for", forbidden)
    with pytest.raises(HTTPException) as exc:
        network_service.network_schema(provided)
    assert exc.value.status_code == 401


@pytest.mark.parametrize("key", ["valid-demo-key-123", "é" * 16])
def test_valid_key_authorizes(monkeypatch, tmp_path, key):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", key)
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    assert network_service._authorize(key) == str(tmp_path)


def test_missing_model_root_fails_closed(monkeypatch):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", "valid-demo-key-123")
    monkeypatch.delenv("GUARD_MODEL_ROOT", raising=False)
    with pytest.raises(HTTPException) as exc:
        network_service._authorize("valid-demo-key-123")
    assert exc.value.status_code == 503
