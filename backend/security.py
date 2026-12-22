"""Local research authentication for network and SOC endpoints.

A shared development key is NOT production identity/authentication. Bind API
to 127.0.0.1; never publish this demo or log the key.
"""
import os
import secrets

from fastapi import HTTPException


def require_demo_key(provided: str | None) -> None:
    configured = os.getenv("GUARD_DEMO_API_KEY", "")
    if len(configured) < 16:
        raise HTTPException(status_code=503, detail="Research API key is not configured")
    if not provided or not secrets.compare_digest(provided.encode("utf-8"), configured.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid demo key")
