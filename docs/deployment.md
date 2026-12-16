# THE GUARD — local research deployment

The current API is a **demo-only research preview**, not a production security appliance. Network models can be enabled explicitly with trusted, frozen Phase 2G assets; the fraud-scoring endpoint remains a transparent heuristic, not a learned model.

## Run directly

```bash
python -m pip install -r requirements-api.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/ for the dashboard and http://127.0.0.1:8000/docs for API documentation.

## Build container

```bash
docker build -t the-guard:dev .
docker run --rm -p 127.0.0.1:8000:8000 the-guard:dev
```

This default minimal Docker build does not install optional PyTorch/XGBoost model runtime dependencies or contain trained artifacts. Use the direct Python setup in [ML integration](ml-integration.md) for model inference. Binding port 8000 to localhost limits exposure to the local machine. SOC history uses `GUARD_DB_PATH` or `instance/guard_alerts.sqlite3`. The default container has no persistent mounted volume and its unprivileged user may not be able to create this file under `/app`; for containerized SOC usage explicitly provide a writable, private volume and appropriate path. The recommended, verified workflow is the local Python setup described in [Phase 3B SOC](phase3b-soc.md). Avoid deploying this demo publicly before implementing authentication, throttling, logging/redaction, secrets management and security testing.

## Production blockers

- A local SQLite research alert store now exists, but there is no real multi-user identity/authentication, authorization model, rate limiting, retention policy, or production-grade durable event infrastructure.
- Frozen network models are available only when externally provided; there is no packet/flow-feature extractor, ingestion pipeline, robust authentication or high-scale inference service.
- India-focused catalog uses summaries of official documents, not a full licensed corpus or a continuously refreshed legal reference.
- Incident report endpoint drafts only and **never sends** reports to CERT-In.
- The `/readiness` endpoint intentionally reports `production_ready: false`.

## Smoke tests

```bash
python -m pip install -r requirements.txt
python -m pytest -q tests/
node --check frontend/app.js
```
