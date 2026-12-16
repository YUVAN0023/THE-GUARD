"""Offline capture ingestion with a hard model-compatibility boundary.

Only *full externally extracted* 70-feature JSON records may invoke the
independently validated frozen model and SOC persistence. Raw PCAPs can be
inspected, but not scored: we have not established CICFlowMeter parity.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException, Request, status
from pydantic import Field, StrictBool, model_validator

from backend.security import require_demo_key
from backend.services.network_service import NetworkRequest, analyze_network
from ml.risk_engine.frozen_inference import PHASE2G_CONFIG_SHA256
from streaming import pcap_jobs
from streaming.pcap_inspector import MAX_PCAP_BYTES

router = APIRouter(prefix="/api/v1/ingestion", tags=["offline-ingestion"])


def _frozen_feature_contract() -> dict:
    path = Path(__file__).resolve().parents[2] / "configs" / "hybrid_risk_config_v2.json"
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != PHASE2G_CONFIG_SHA256:
        raise ValueError("Frozen published feature schema has changed")
    cfg = json.loads(source)
    names = cfg["features"]
    if len(names) != 70 or len(set(names)) != 70:
        raise ValueError("Invalid frozen 70-feature contract")
    return {
        "configuration_sha256": PHASE2G_CONFIG_SHA256,
        "required_feature_count": 70,
        "ordered_features": names,
        "raw_pcap_compatible": False,
        "note": (
            "PCAP header observations are not a proven CICFlowMeter feature vector. "
            "Only externally extracted, verified-to-training 70-feature data should "
            "be passed to the existing research model API."
        ),
    }


@router.get("/compatibility")
def compatibility_status(x_guard_demo_key: Annotated[str | None, Header()] = None):
    """Truthful research gate: known names are NOT validated extraction."""
    require_demo_key(x_guard_demo_key)
    try:
        from streaming.feature_inventory import feature_inventory
        inventory = feature_inventory(Path(__file__).resolve().parents[2])
    except (OSError, ValueError, KeyError) as exc:
        raise HTTPException(status_code=503, detail="Frozen feature inventory is unavailable") from exc
    return {
        "status": "BLOCKED_UNVERIFIED_EXTRACTOR_PARITY",
        "required_feature_count": 70,
        "features_inventoried": len(inventory),
        "features_semantically_verified": 0,
        "independent_reference_cases_verified": 0,
        "raw_pcap_inference_authorized": False,
        "compatibility_scoring_enabled": False,
        "feature_inventory": inventory,
        "note": (
            "Feature names and aliases are documented, but no independently "
            "trusted PCAP + CSV source has been verified. Only the separate "
            "externally extracted JSON research path may call the frozen model."
        ),
    }


@router.get("/schema")
def ingestion_schema(x_guard_demo_key: Annotated[str | None, Header()] = None):
    require_demo_key(x_guard_demo_key)
    try:
        return _frozen_feature_contract()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="Pinned feature schema unavailable") from exc


@router.post("/pcap", status_code=status.HTTP_202_ACCEPTED)
async def upload_classic_pcap(
    request: Request,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    require_demo_key(x_guard_demo_key)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type not in ("application/vnd.tcpdump.pcap", "application/octet-stream"):
        raise HTTPException(status_code=415, detail="Upload a raw classic PCAP byte stream, not multipart or JSON")
    if request.headers.get("content-encoding"):
        raise HTTPException(status_code=415, detail="Compressed request bodies are not supported")
    length = request.headers.get("content-length")
    if length is not None:
        try:
            declared = int(length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc
        if declared > MAX_PCAP_BYTES:
            raise HTTPException(status_code=413, detail="PCAP exceeds 8 MiB limit")
    buffer = bytearray()
    async for chunk in request.stream():
        if len(buffer) + len(chunk) > MAX_PCAP_BYTES:
            raise HTTPException(status_code=413, detail="PCAP exceeds 8 MiB limit")
        buffer.extend(chunk)
    if len(buffer) < 24:
        raise HTTPException(status_code=422, detail="Not a complete classic PCAP header")
    try:
        info = pcap_jobs.create_job(bytes(buffer))
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return {**info, "poll_url": f"/api/v1/ingestion/jobs/{info['job_id']}",
            "model_inference_permitted": False,
            "notice": "Inspection only. No model scoring or SOC alerts from raw PCAPs."}


@router.get("/jobs/{job_id}")
def ingestion_job(job_id: UUID, x_guard_demo_key: Annotated[str | None, Header()] = None):
    require_demo_key(x_guard_demo_key)
    info = pcap_jobs.public_job(str(job_id))
    if info is None:
        raise HTTPException(status_code=404, detail="Job missing or expired")
    return info


class ExternalFeatureBatch(NetworkRequest):
    """Requires explicit provenance acknowledgement; this does not prove parity."""

    acknowledged_external_feature_provenance: StrictBool = Field(
        description="You confirm these 70 features came from an external extractor; compatibility is not validated by THE GUARD."
    )

    @model_validator(mode="after")
    def verify_acknowledgement(self):
        if self.acknowledged_external_feature_provenance is not True:
            raise ValueError("Externally extracted feature provenance must be acknowledged")
        return self


@router.post("/features")
def ingest_externally_extracted_features(
    request: ExternalFeatureBatch,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    """Reuse the existing exact-schema detector and transactional SOC storage."""
    require_demo_key(x_guard_demo_key)
    # Constructing the original request also runs all existing numeric checks.
    result = analyze_network(NetworkRequest(flows=request.flows), x_guard_demo_key)
    return {
        **result,
        "ingestion_source": "externally_extracted_70_feature_json",
        "compatibility_evidence": "not_provided_or_independently_validated",
        "warning": (
            "The exact 70 named inputs were validated structurally, not against "
            "the original CICFlowMeter extraction semantics. These are research "
            "model outputs; test domain shift before making operational claims."
        ),
    }
