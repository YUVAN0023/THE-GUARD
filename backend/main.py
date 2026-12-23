"""THE GUARD starter API. No trained fraud or IDS model is implied here."""
from datetime import datetime
import os
from typing import Annotated, Literal

from fastapi import FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

from fraud_detection.rules import Transaction, assess_transaction
from backend.local_guard import enforce_local_request
from backend.security import require_demo_key
from backend.body_guard import bounded_api_body
from backend.local_session import authorize_downstream, router as local_session_router

app = FastAPI(
    title="THE GUARD API",
    description="India-focused cyber defense research API; fraud screening uses explicit rules, not a trained fraud model.",
    version="0.1.0",
)

@app.middleware("http")
async def research_response_headers(request, call_next):
    denied = enforce_local_request(request)
    if denied is None:
        # Only a strictly same-origin loopback browser session may obtain
        # a server-internal credential for existing research endpoints.
        # Manual-key requests are untouched.
        authorize_downstream(request)
    response = denied if denied is not None else await bounded_api_body(request, call_next)
    # Guard browser-side handling of research evidence and prevent caching.
    if request.url.path.startswith("/api/v1/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return response



@app.exception_handler(RequestValidationError)
async def private_validation_error(request, exc):
    # Do not echo submitted values, arbitrary field names, or validator context.
    return JSONResponse(status_code=422, content={"detail": "Request validation failed"})


class TransactionRequest(BaseModel):
    amount_inr: float = Field(gt=0, le=10_000_000)
    payer_id: str = Field(min_length=1, max_length=128)
    payee_id: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    transactions_last_10m: int = Field(default=0, ge=0)
    is_new_payee: bool = False
    is_new_device: bool = False
    device_location_changed: bool = False
    account_age_days: int = Field(default=365, ge=0)

    @model_validator(mode="after")
    def validate_transaction(self):
        if not self.payer_id.strip() or not self.payee_id.strip():
            raise ValueError("payer_id and payee_id must contain non-whitespace characters")
        if self.payer_id.strip().lower() == self.payee_id.strip().lower():
            raise ValueError("payer_id and payee_id must differ")
        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        return self


class TransactionResponse(BaseModel):
    risk_score: int
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    decision: Literal["MONITOR", "REVIEW"]
    reasons: list[str]
    model_type: str
    warning: str = "Illustrative rules only; not calibrated or authorized for payment blocking."


@app.get("/health")
def health():
    return {"service": "THE GUARD", "status": "ok", "version": "0.1.0"}


@app.get("/readiness")
def readiness():
    return {
        "service": "THE GUARD",
        "fraud_rules": "available_research_only",
        "network_ml": ("configured_research_only" if os.getenv("GUARD_MODEL_ROOT") and len(os.getenv("GUARD_DEMO_API_KEY", "")) >= 16 else "not_integrated"),
        "production_ready": False,
    }


@app.post("/api/v1/fraud/assess", response_model=TransactionResponse)
def fraud_assess(request: TransactionRequest):
    decision = assess_transaction(Transaction(**request.model_dump()))
    return TransactionResponse(
        risk_score=decision.risk_score,
        severity=decision.severity,
        decision=decision.decision,
        reasons=list(decision.reasons),
        model_type=decision.model_type,
    )


class IntelligenceQuery(BaseModel):
    query: str = Field(min_length=1, max_length=500)
    top_k: int = Field(default=3, ge=1, le=10)


@app.post("/api/v1/intelligence/search")
def intelligence_search(request: IntelligenceQuery):
    from rag.retrieval import retrieve
    return {
        "query": request.query,
        "results": [hit.__dict__ for hit in retrieve(request.query, request.top_k)],
        "warning": "Source summaries only. Check original official documents and applicability.",
    }


@app.post("/api/v1/intelligence/passages")
def offline_intelligence_passages(
    request: IntelligenceQuery,
    x_guard_demo_key: Annotated[str | None, Header()] = None,
):
    """Verified local UTF-8 source excerpts, not an LLM or web crawler."""
    require_demo_key(x_guard_demo_key)
    root = os.getenv("GUARD_INTELLIGENCE_CORPUS_ROOT", "").strip()
    if not root:
        raise HTTPException(
            status_code=503,
            detail="Local intelligence corpus not configured; consult the offline research guide",
        )
    from rag.offline_corpus import CorpusError, search_passages
    try:
        hits = search_passages(request.query, root=root, top_k=request.top_k)
    except (CorpusError, OSError, UnicodeError, ValueError) as exc:
        # Keep private disk paths and document contents out of error messages.
        raise HTTPException(status_code=503, detail="Local intelligence corpus unavailable or invalid") from exc
    return {
        "query": request.query,
        "results": hits,
        "source_type": "operator_supplied_checked_local_text",
        "automatic_updates": False,
        "warning": "Literal offline excerpts and local checksums only; publisher authenticity, currency, applicability and legal conclusions require independent verification.",
    }


class IncidentRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    observed_at: datetime
    summary: str = Field(min_length=1, max_length=5000)
    evidence: list[str] = Field(default_factory=list, max_length=50)
    affected_systems: list[str] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def validate_observed_at(self):
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must include timezone")
        return self


@app.post("/api/v1/incidents/draft")
def incident_draft(request: IncidentRequest):
    from compliance.reporting import Incident, draft_incident_report
    return draft_incident_report(Incident(
        title=request.title,
        observed_at=request.observed_at,
        summary=request.summary,
        evidence=tuple(request.evidence),
        affected_systems=tuple(request.affected_systems),
    ))


app.include_router(local_session_router)

from backend.services.network_service import router as network_router
app.include_router(network_router)
from backend.services.soc_service import router as soc_router
app.include_router(soc_router)
from backend.services.ingestion_service import router as ingestion_router
app.include_router(ingestion_router)


# Development-only SPA shell. Register all API routes before this fallback.
from pathlib import Path
from fastapi.staticfiles import StaticFiles

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="dashboard")
