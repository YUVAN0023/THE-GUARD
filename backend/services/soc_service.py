"""Local research SOC routes: evidence, investigations and human-reviewed drafts.

Only the same local demo key used by the network lab may access saved alerts.
This is not suitable for a multi-user or internet-exposed SOC.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, Field

from backend.database import alerts as store
from backend.security import require_demo_key
from compliance.reporting import Incident, draft_incident_report

router = APIRouter(prefix="/api/v1/soc", tags=["soc-research"])

Status = Literal["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

Sort = Literal["created_at", "updated_at", "risk_index", "severity"]
Direction = Literal["asc", "desc"]


def _utc_bound(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Date filters must include a timezone")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


class EvidenceOptions(BaseModel):
    include_notes: bool = False


class BatchExportFilters(BaseModel):
    status: Status | None = None
    severity: Severity | None = None
    q: str = Field(default="", max_length=80)
    created_after: datetime | None = None
    created_before: datetime | None = None
    min_risk: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    max_risk: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    sort_by: Sort = "created_at"
    direction: Direction = "desc"
    limit: int = Field(default=100, ge=1, le=100)



class InvestigationUpdate(BaseModel):
    status: Status
    note: str = Field(default="", max_length=2000)


def _call_store(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Local alert database unavailable") from exc


@router.get("/analytics")
def soc_analytics(
    x_guard_demo_key: Annotated[str | None, Header()] = None,
    days: Annotated[int, Query(ge=7, le=90)] = 14,
):
    """Local alert-history charts, never live network-traffic analytics."""
    require_demo_key(x_guard_demo_key)
    return _call_store(store.alert_analytics, days=days)


@router.get("/stats")
def soc_stats(x_guard_demo_key: Annotated[str | None, Header()] = None):
    require_demo_key(x_guard_demo_key)
    return _call_store(store.alert_stats)


@router.get("/alerts")
def soc_alerts(
    x_guard_demo_key: Annotated[str | None, Header()] = None,
    status: Status | None = None,
    severity: Severity | None = None,
    q: Annotated[str, Query(max_length=80)] = "",
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0, le=100000)] = 0,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    min_risk: Annotated[float | None, Query(ge=0, le=100, allow_inf_nan=False)] = None,
    max_risk: Annotated[float | None, Query(ge=0, le=100, allow_inf_nan=False)] = None,
    sort_by: Sort = "created_at",
    direction: Direction = "desc",
):
    require_demo_key(x_guard_demo_key)
    start, end = _utc_bound(created_after), _utc_bound(created_before)
    if start is not None and end is not None and start > end:
        raise HTTPException(status_code=422, detail="Start date exceeds end date")
    if min_risk is not None and max_risk is not None and min_risk > max_risk:
        raise HTTPException(status_code=422, detail="Minimum risk exceeds maximum risk")
    return _call_store(store.list_alerts, status=status, severity=severity,
                       search=q.strip(), limit=limit, offset=offset,
                       created_after=start, created_before=end,
                       min_risk=min_risk, max_risk=max_risk,
                       sort_by=sort_by, direction=direction)


@router.get("/alerts/{alert_id}")
def soc_alert_detail(alert_id: UUID, x_guard_demo_key: Annotated[str | None, Header()] = None):
    require_demo_key(x_guard_demo_key)
    detail = _call_store(store.get_alert, str(alert_id))
    if detail is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return detail


@router.patch("/alerts/{alert_id}")
def soc_update_alert(
    alert_id: UUID,
    change: InvestigationUpdate,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    require_demo_key(x_guard_demo_key)
    detail = _call_store(store.update_alert, str(alert_id),
                         status=change.status, note=change.note.strip())
    if detail is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return detail




@router.post("/alerts/export/csv")
def soc_export_csv(
    selection: BatchExportFilters,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    """Explicitly requested, bounded, notes-free CSV with spreadsheet hardening."""
    require_demo_key(x_guard_demo_key)
    start, end = _utc_bound(selection.created_after), _utc_bound(selection.created_before)
    if start is not None and end is not None and start > end:
        raise HTTPException(status_code=422, detail="Start date exceeds end date")
    if selection.min_risk is not None and selection.max_risk is not None and selection.min_risk > selection.max_risk:
        raise HTTPException(status_code=422, detail="Minimum risk exceeds maximum risk")
    data = _call_store(
        store.export_csv,
        status=selection.status, severity=selection.severity, search=selection.q.strip(),
        created_after=start, created_before=end,
        min_risk=selection.min_risk, max_risk=selection.max_risk,
        sort_by=selection.sort_by, direction=selection.direction, limit=selection.limit,
    )
    return {
        "filename": "the_guard_soc_alerts.csv",
        "media_type": "text/csv; charset=utf-8",
        **data,
        "warning": "Local demonstration evidence only. Export contains no analyst note bodies or raw feature vectors.",
    }


@router.get("/alerts/{alert_id}/audit")
def soc_alert_audit(
    alert_id: UUID,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    require_demo_key(x_guard_demo_key)
    detail = _call_store(store.get_alert, str(alert_id))
    if detail is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "alert_id": str(alert_id),
        "integrity": detail["audit_integrity"],
        "entries": detail["audit_events"],
        "warning": "Local hash chain only; not a digital signature or independent chain of custody.",
    }


@router.post("/alerts/{alert_id}/evidence")
def soc_export_evidence(
    alert_id: UUID,
    options: EvidenceOptions,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    require_demo_key(x_guard_demo_key)
    payload = _call_store(store.evidence_snapshot, str(alert_id),
                          include_notes=options.include_notes)
    if payload is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return {
        "filename": f"the_guard_alert_{alert_id}.json",
        "payload": payload,
        "payload_sha256": hashlib.sha256(canonical).hexdigest(),
        "checksum_method": "SHA-256 of canonical UTF-8 JSON payload, sorted keys, compact separators",
        "notes_included": options.include_notes,
        "warning": "Local integrity checksum, not an authenticated signature or regulatory chain of custody. No report submitted.",
    }

@router.post("/alerts/{alert_id}/draft")
def soc_alert_incident_draft(
    alert_id: UUID,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    require_demo_key(x_guard_demo_key)
    alert = _call_store(store.get_alert, str(alert_id))
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    # Evidence comes only from persisted, non-sensitive model summaries.
    incident = Incident(
        title=f"Research network alert: {alert['reported_label']}",
        observed_at=datetime.fromisoformat(alert["created_at"]),
        summary=(
            "Locally evaluated network flow was flagged by THE GUARD's frozen "
            f"Phase 2G research detector as {alert['reported_label']}. "
            f"Severity {alert['severity']}, analyst status {alert['status']}. "
            "This is not independently verified malicious activity."
        ),
        evidence=(
            f"Research alert ID: {alert['id']}",
            f"Frozen model fingerprint: {alert['configuration_sha256']}",
            f"Fusion score (not a probability): {alert['risk_score']:.8f}",
            f"Risk index (not a probability): {alert['risk_index']:.2f}/100",
            f"XGBoost predicted class: {alert['predicted_class']}",
            f"Analyst note (up to 1800 chars): {alert['analyst_note'][:1800] or 'No analyst note recorded'}",
        ),
    )
    draft = draft_incident_report(incident)
    # Drafting is an auditable human-initiated action, not an external filing.
    _call_store(store.record_action, str(alert_id), "DRAFT_CREATED",
                detail="unsubmitted_report_draft")
    return {"source_alert_id": alert["id"], "draft": draft,
            "warning": "Local draft only; nothing submitted or reported to an authority."}
