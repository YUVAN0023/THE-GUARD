"""Local research SOC routes: evidence, investigations and human-reviewed drafts.

Only the same local demo key used by the network lab may access saved alerts.
This is not suitable for a multi-user or internet-exposed SOC.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime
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


class InvestigationUpdate(BaseModel):
    status: Status
    note: str = Field(default="", max_length=2000)


def _call_store(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Local alert database unavailable") from exc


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
    offset: Annotated[int, Query(ge=0)] = 0,
):
    require_demo_key(x_guard_demo_key)
    return _call_store(store.list_alerts, status=status, severity=severity,
                       search=q.strip(), limit=limit, offset=offset)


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
    return {"source_alert_id": alert["id"], "draft": draft,
            "warning": "Local draft only; nothing submitted or reported to an authority."}
