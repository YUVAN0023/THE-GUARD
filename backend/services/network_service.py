"""Gated, local-only loader for network ML proof-of-concept inference.

Never expose this endpoint on an untrusted network. Configuring a demo key is
necessary but not sufficient for production authentication or authorization.
"""
import os
import math
import sqlite3
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated

import numpy as np
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

from ml.network_inference import load_ensemble
from backend.database.alerts import save_alerts

router = APIRouter(prefix="/api/v1/network", tags=["network-research"])


class NetworkRequest(BaseModel):
    flows: list[dict[str, float]] = Field(min_length=1, max_length=10)

    @field_validator("flows", mode="before")
    @classmethod
    def reject_non_numeric_features(cls, rows):
        """Validate raw JSON values BEFORE Pydantic can coerce booleans/strings."""
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict) and any(
                    type(v) not in (int, float) or not math.isfinite(v)
                    for v in row.values()
                ):
                    raise ValueError("Every feature must be a finite JSON number, not a string or boolean")
        return rows


@lru_cache(maxsize=1)
def _ensemble_for(project_root: str):
    return load_ensemble(project_root, require_frozen=True)

def _authorize(x_guard_demo_key: str | None) -> str:
    """Fail closed before reading serialized model artifacts."""
    configured_key = os.getenv("GUARD_DEMO_API_KEY", "")
    project_root = os.getenv("GUARD_MODEL_ROOT", "")
    if len(configured_key) < 16 or not project_root:
        raise HTTPException(status_code=503, detail="Network research service is not configured")
    if x_guard_demo_key is None or not secrets.compare_digest(x_guard_demo_key, configured_key):
        raise HTTPException(status_code=401, detail="Invalid demo key")
    if not Path(project_root).is_dir():
        raise HTTPException(status_code=503, detail="Configured model root is unavailable")
    return project_root


@router.get("/schema")
def network_schema(x_guard_demo_key: Annotated[str | None, Header()] = None):
    """Return canonical feature order only to authenticated local research users."""
    root = _authorize(x_guard_demo_key)
    try:
        engine = _ensemble_for(root)
    except (FileNotFoundError, KeyError, ValueError, RuntimeError, ImportError, OSError) as exc:
        raise HTTPException(status_code=503, detail="Trusted frozen artifacts unavailable") from exc
    return {
        "model_status": "frozen_offline_research",
        "feature_count": len(engine.feature_names),
        "ordered_features": engine.feature_names,
        "max_flows": 10,
        "configuration_sha256": engine.frozen_fusion.config_sha256 if engine.frozen_fusion is not None else None,
        "note": "Upload already-extracted flow features; this is not a packet capture service.",
    }

@router.post("/analyze")
def analyze_network(
    request: NetworkRequest,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    project_root = _authorize(x_guard_demo_key)
    try:
        engine = _ensemble_for(project_root)
    except (FileNotFoundError, KeyError, ValueError, RuntimeError, ImportError, OSError) as exc:
        raise HTTPException(status_code=503, detail="Trusted artifacts could not be loaded") from exc
    expected = set(engine.feature_names)
    if any(set(row) != expected for row in request.flows):
        raise HTTPException(status_code=422, detail="Each flow must contain exactly the configured 70 features")
    rows = []
    for flow in request.flows:
        row = [flow[column] for column in engine.feature_names]
        if any(isinstance(value, bool) or not isinstance(value, (int, float)) for value in row):
            raise HTTPException(status_code=422, detail="Feature values must be numeric")
        rows.append(row)
    matrix = np.asarray(rows, dtype=np.float32)
    if not np.isfinite(matrix).all():
        raise HTTPException(status_code=422, detail="All feature values must be finite")
    try:
        detections = engine.analyze(matrix)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=422, detail="Feature processing failed") from exc
    try:
        # Persist only actual positive alerts, never uploaded feature vectors.
        saved_ids = save_alerts(detections)
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise HTTPException(status_code=503, detail="Detection completed but local alert persistence failed") from exc
    return {
        "model_status": "frozen_offline_research",
        "model_count": 3,
        "saved_alert_ids": saved_ids,
        "saved_alert_count": sum(alert_id is not None for alert_id in saved_ids),
        "fusion": "pinned_phase_2g_v2",
        "detections": detections,
        "notice": "Frozen CICIDS2017 offline research fusion. No raw packet extraction, real-time monitoring, calibrated probabilities, or production claims.",
    }
