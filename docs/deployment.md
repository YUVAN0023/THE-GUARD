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

This default minimal Docker build does not install optional PyTorch/XGBoost model runtime dependencies or contain trained artifacts. Use the direct Python setup in [ML integration](ml-integration.md) for model inference. Binding port 8000 to localhost limits exposure to the local machine. SOC history uses `GUARD_DB_PATH` or `instance/guard_alerts.sqlite3`. The container creates a writable `/app/instance` for its non-root runtime user, but its filesystem is ephemeral unless you explicitly mount a persistent private volume (for example, `docker run -v guard-soc-data:/app/instance ...`). The minimal image does not bundle trained model assets, so it cannot produce ML alerts without a separate model-enabled build. The recommended, verified workflow is the local Python setup described in [Phase 3B SOC](phase3b-soc.md). Avoid deploying this demo publicly before implementing authentication, throttling, logging/redaction, secrets management and security testing.

## Phase 5B — local HTTP and SQLite recovery safeguards

The service rejects non-local/ambiguous Host headers and cross-site
browser Origins on state-changing requests, sends no-store security
headers for privileged routes, and throttles SOC/network/ingestion
requests in-process (240 per peer per 60 seconds). These measures are
best-effort only and **do not** make a public bind safe.

Create consistent SQLite SOC backups with the offline command
`python -m scripts.backup_soc_sqlite --destination <private-new.sqlite3>`.
The destination parent must exist and reside outside Git. The tool
uses SQLite's online backup API, verifies integrity including local SOC
seals, and refuses overwrites. Do not publish backup files; they can
contain private investigation notes. See [Phase 5B runbook](phase5b-local-security.md).

## Offline capture ingestion (Phase 4)

The service provides two explicitly separated paths at
`/api/v1/ingestion/`: authenticated classic-PCAP header-only inspection
(with bounded in-memory progress jobs), and externally extracted complete
feature JSON passed through the existing frozen detector and local SOC.
PCAP records are **not** sent to the trained model because exact CICFlowMeter
feature parity is unproven. The PCAP inspector adds no Python dependencies.

Use a **single Uvicorn process** for the in-memory job registry; multi-worker
deployments cannot reliably poll progress. Captures are limited to 8 MiB,
50,000 packets and 2,500 observed flows. Jobs are ephemeral; no uploaded
PCAP is written to SQLite. This is still an explicitly localhost-only
research tool. See [Phase 4 ingestion](phase4-ingestion.md).

## Production blockers

- The local SOC uses a single shared development key and a best-effort per-process request limiter, not real multi-user identity/authentication, per-analyst authorization, distributed throttling, secure sessions, retention or production-grade independently attested evidence storage. See [Phase 5B local safeguards](phase5b-local-security.md).
- Frozen network models are available only with trusted external artifacts. The header-only PCAP inspection path does not provide a CICFlowMeter-equivalent 70-feature extractor, live capture, robust authentication or high-scale inference.
- India-focused catalog uses summaries of official documents, not a full licensed corpus or a continuously refreshed legal reference.
- Incident report endpoint drafts only and **never sends** reports to CERT-In.
- The `/readiness` endpoint intentionally reports `production_ready: false`.

## Smoke tests

```bash
python -m pip install -r requirements.txt
python -m pytest -q tests/
node --check frontend/app.js
```
