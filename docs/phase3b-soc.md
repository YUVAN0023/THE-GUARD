# THE GUARD — Phase 3B: Local SOC and investigations

> **Phase 5A upgrade:** This document describes the original Phase 3B
> implementation. Search, export, and auditable investigation capabilities
> have since been added. See [Phase 5A SOC investigation guide](phase5a-soc-investigations.md).
> Historical Phase 3B events migrate into the locally hashed event table
> without retroactive authentication or external attestation.


## Scope and safety

Phase 3B persists **only model-positive alerts** created by the existing,
frozen Phase 2G offline network inference API. It is not a live IDS, packet
capture tool, firewall, notification engine, fraud classifier, or certified SOC.

No 70-feature input arrays, PCAPs, network payloads, customer identifiers or
API keys are written to the database. Only model-derived metadata is stored:
class labels, evidence scores, frozen model fingerprint, severity, timestamps,
analyst status, and explicitly-entered analyst notes. **Notes may contain
sensitive text if the operator types it**; use synthetic or non-sensitive data.

Database writes are transactional: in a batch of up to 10 flows, either every
positive alert and its initial activity event is saved, or the API returns an
error instead of claiming success. No-alert flows are **not** saved.
Repeated analyses create separate alert records, intentionally; there is no
source-flow identity/deduplication pipeline yet.

## Run locally

From the existing checkout with Phase 3A model bundle configured:

```powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main
# Keep your existing Python virtual environment and model files.
$env:GUARD_MODEL_ROOT = "$env:USERPROFILE\Models\THE_GUARD_FROZEN"
# Set a NEW, private, long local GUARD_DEMO_API_KEY as in docs/ml-integration.md.
# Optional: change the location of the local, persistent SOC database:
$env:GUARD_DB_PATH = "$env:USERPROFILE\THE_GUARD_DATA\alerts.sqlite3"
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

If `GUARD_DB_PATH` is omitted, the SQLite file defaults to
`instance/guard_alerts.sqlite3` inside the repository checkout. Git ignores
this directory and SQLite sidecar files. On first access, the database schema
and indexes are initialized automatically.

**Keep the same GUARD_DB_PATH across restarts.** Changing this setting points
the application at a different database, making earlier alerts appear missing.

Visit <http://127.0.0.1:8000/#soc>. Enter your local demo key, or use
**Use network key** if the Network Analysis form still contains that key.

1. Analyze feature-extracted flows at <http://127.0.0.1:8000/#network>.
2. Only flows flagged `ALERT` get a durable alert ID and an **Open saved SOC
   alert** link. No-alert flows create no SOC entry.
3. Open the SOC tab, click **Refresh alerts**. See the actual counts for
   New, Investigating, Resolved, False positive and Total.
4. Filter by severity/status or search class/alert ID. Results are paginated.
5. Select an alert. Review its frozen model score, reported label, provenance
   fingerprint and timestamped activity history.
6. Change the investigation status, add a non-sensitive analyst note and
   save. Every save creates a separate timestamped activity event.
7. Use **Create incident draft** to construct a structured document from
   stored alert evidence. It requires a human reviewer. Nothing is sent to
   CERT-In or an external system.

The incident draft copies only the first 1,800 characters of an analyst note
into the evidence list; the full note remains in the local database.

## API contract

All endpoints in the table below require the existing
`X-Guard-Demo-Key` header. This is a **single development key**, not secure
multi-user authentication.

| Method | Route | Effect |
|---|---|---|
| POST | `/api/v1/network/analyze` | Returns detections plus `saved_alert_ids` (aligned with flows, null for no-alert) and `saved_alert_count`. |
| GET | `/api/v1/soc/stats` | Counts by current status and severity from persisted local alerts. |
| GET | `/api/v1/soc/alerts` | Paginated alert history. Query: `status`, `severity`, `q`, `limit` (1–100), `offset`. |
| GET | `/api/v1/soc/alerts/{uuid}` | Selected alert with complete investigation activity timeline. |
| PATCH | `/api/v1/soc/alerts/{uuid}` | Update status and analyst note (up to 2,000 chars); creates audit event. |
| POST | `/api/v1/soc/alerts/{uuid}/draft` | Creates and returns an **unsubmitted** internal incident report draft. |

Allowed investigation statuses are `NEW`, `INVESTIGATING`, `RESOLVED`
and `FALSE_POSITIVE`. Allowed severity filters are `LOW`, `MEDIUM`,
`HIGH`, `CRITICAL`. SQL uses parameterized placeholders rather than user
strings for statements. IDs are UUIDs and unknown IDs return 404.

The app does **not** automatically update the status of previously stored
alerts if the model or investigation changes. The frozen model version is
included per alert to preserve provenance.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_soc.py tests/test_guard.py
```

Tests use a temporary SQLite file and synthetic predictions, not the real
CICIDS2017 independent test partition. They check:

- Key protection, model-to-database creation and no-alert behavior.
- Record persistence across connections, UUIDs, absence of raw input fields.
- Pagination, search escaping, severity/status filtering.
- Investigation transitions, persistent notes and ordered activity events.
- Incident-report draft generation and explicit non-submission.
- Invalid filters, UUIDs, status values, oversized notes and atomic batch
  rejection.

## Operational limits

- The app must run on **127.0.0.1**. This demo key is insufficient for
  internet exposure, shared accounts or deployments handling real customer
  data. No user roles, per-user activity attribution or rate limiting exist.
- SQLite is for a single-machine development workload. Back up the DB and
  store it in a restricted directory if the records matter.
- No retention, encrypted database, automatic data purging or alert
  de-duplication mechanism exists. Phase 5A adds explicitly requested
  redacted JSON and bounded CSV export; see its privacy guidance.
- No automatic evidence verification. A model alert does **not** prove an
  incident or legal/reporting obligation.
- No real-time telemetry or live chart is fabricated. Counts are based
  entirely on stored local alert rows.

Next work: trusted 70-feature flow extraction, ingestion and operational
security hardening. A newer model would require new external evaluation data;
do not retune against the completed Phase 2G independent test.
