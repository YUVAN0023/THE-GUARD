# THE GUARD — Phase 5A: searchable SOC evidence and local audit trails

**Status:** Offline, local-only research feature. Alerts are frozen Phase 2G
model outputs, **not** verified incidents, live IDS detections, calibrated
probabilities, or legally admissible evidence.

## What's new

1. **Advanced server-side search:** Status, severity, class or UUID substring,
   UTC-aware detected time window, risk index min/max, sort key and direction,
   and bounded pagination. The normal SOC controls remain visible; advanced
   options live in a collapsible section. Inputs are validated, queries use
   bound SQL parameters, and sort columns are whitelisted.
2. **Local append-only audit entries:** The existing Phase 3B
   `alert_events` timeline remains intact. A separate
   `soc_audit_events` table records each detection, status/note update,
   incident draft and evidence export. Each alert's chain is hashed with
   SHA-256 over canonical event fields and the previous event hash.
   A separate, append-only local seal hashes the original immutable model
   evidence (class, severity, risk scores, configuration SHA and detection
   timestamp), so later direct edits to these stored values fail verification.
   Analyst note **bodies are not duplicated** into the audit ledger; only
   their SHA-256 digests are recorded.
3. **Legacy database migration:** The first SOC access creates the new
   table and backfills existing Phase 3B activity events as
   `origin: legacy_import`. A migrated row is **not** retroactively
   authenticated: we cannot establish its original creation time or any
   previously altered content from a local hash.
4. **Evidence exports:** JSON evidence for a selected alert includes
   scores, model fingerprint, the immutable model-evidence seal, current status,
   redacted timeline, audit entries, and a SHA-256 checksum. Analyst note bodies are **omitted by default**;
   the user must explicitly check "Include analyst notes" to export them.
   Bounded CSV exports cover at most 100 filtered alerts, do **not** include
   note bodies, and escape spreadsheet formula-like cells. Each affected
   alert gets an `EVIDENCE_EXPORTED` audit entry.
5. **Audit verification:** An authenticated endpoint checks per-alert event
   sequence, prior hash, event digests, source-event cross-references, and
   current alert status. Unexpected changes fail closed with an unavailable
   response rather than claiming the evidence is intact.

## Safeguards and what "audit" does **not** mean

**This is a research-grade *local integrity indicator*, NOT a trusted
immutable evidence store.** Anyone with administrator or direct SQLite file
access could delete/recreate the DB, remove database triggers, replace the
chain, alter system clocks, or change application code. Shared demo keys
cannot identify individual analysts or certify their actions. SHA-256 alone
does not prove authorship, authenticity, capture provenance, time accuracy,
non-repudiation, chain of custody or compliance/reportability.

The app never sends data to CERT-In or an external system and never claims
an incident or alert is confirmed malicious. Exports remain on the user's
machine; browser downloads are initiated only on click. Analysts can put
sensitive information into notes, so do not enter actual customer data.
Snapshots may contain labels and timestamps; treat all evidence files as
sensitive. No PCAP, 70-feature vector, packet payload, API key or payment
details is exported by these endpoints.

Existing `GUARD_DB_PATH` persists across upgrades. **Back up the SQLite
database before an upgrade if you care about previous alerts.** Use SQLite's
backup API or stop the API process before copying the DB together with any
WAL sidecar files. The migration runs on the next database access and
retains the original `alert_events` timeline. There is no automatic
retention, deletion or encryption mechanism. Keep the API bound to
`127.0.0.1`; the development key is not production authentication.

## Local startup

From the project directory:

~~~powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main
# Preserve existing GUARD_MODEL_ROOT, GUARD_DB_PATH and GUARD_DEMO_API_KEY.
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
~~~

Open [SOC local dashboard](http://127.0.0.1:8000/#soc).
Existing saved alerts are retained and their historical timeline is
marked as legacy import when first sealed.

Suggested workflow: apply filters, select an alert, review frozen scores and
activity history, update human-review status and note, verify local audit,
then explicitly export a redacted JSON case. For multiple alerts, use
**Export filtered CSV** (maximum 100 rows) and check the truncated-count
warning. A case export is a local artifact, **not** a report submission.

## API contract

Every endpoint below requires `X-Guard-Demo-Key`.

| HTTP | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/soc/alerts` | Search and paginate alerts |
| GET | `/api/v1/soc/stats` | Counts based on persisted alerts |
| GET | `/api/v1/soc/alerts/{uuid}` | Scores, events and verified local ledger |
| PATCH | `/api/v1/soc/alerts/{uuid}` | Investigation update and audit append |
| GET | `/api/v1/soc/alerts/{uuid}/audit` | Verify and inspect redacted audit chain |
| POST | `/api/v1/soc/alerts/{uuid}/evidence` | Downloadable JSON evidence snapshot |
| POST | `/api/v1/soc/alerts/export/csv` | Export at most 100 filtered alert summaries |
| POST | `/api/v1/soc/alerts/{uuid}/draft` | Unsubmitted human-reviewed report draft, audited |

GET alert-list query parameters:

- `status`: `NEW`, `INVESTIGATING`, `RESOLVED`, or `FALSE_POSITIVE`
- `severity`: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- `q`: class or alert UUID substring (at most 80 chars; SQL wildcards escaped)
- `created_after`, `created_before`: ISO 8601 date-times WITH timezone,
  converted to UTC, inclusive bounds
- `min_risk`, `max_risk`: inclusive numerical range 0 through 100
  (operational risk index **not an attack probability**)
- `sort_by`: `created_at`, `updated_at`, `risk_index`, `severity`
- `direction`: `asc` or `desc`
- `limit`: 1–100, default 25; `offset`: 0–100000.

JSON export request body is `{"include_notes":false}`, default
false. Response includes `payload` and its `payload_sha256`, calculated
from UTF-8 JSON with sorted keys and compact separators; the download
includes this whole envelope. The SHA is an unauthenticated checksum for
local comparisons, not a cryptographic signature. Each export is itself
recorded in that alert's audit ledger.

CSV export request body supports the same filter names as GET,
`sort_by`, `direction`, and `limit` (1–100); no offset is included so
operators should refine filters if the reported `truncated` flag is
true. The response contains `content` (CSV UTF-8), `sha256`,
`exported_count`, `matching_total`, and `truncated`. Each CSV
row includes the current per-alert `audit_head_sha256` and
`audit_event_count` after its export event, enabling local
re-verification of the row's recorded checkpoint. This checkpoint is
not a trusted digital signature or independent notarization.
The browser creates a local CSV download.

**Audit migration limitations:** Backfill binds the current contents
of historical `alert_events` rows into the new hash ledger with
`origin=legacy_import`. A later modification to a recorded source
event is detectable by the API. Historical events could have been
modified before migration, so they remain unverified historical records.

## Offline verification of a downloaded case

A redacted or explicitly note-inclusive JSON export contains the local audit
hash-chain fields required for verification. After downloading
`the_guard_alert_<UUID>.json` in your browser, run this command from your
project directory:

~~~powershell
.\.venv\Scripts\python.exe -m scripts.verify_soc_evidence "C:\Users\Administrator\Downloads\the_guard_alert_<UUID>.json"
~~~

The tool verifies the envelope payload checksum, every locally chained event
hash and previous-link, the event sequence, the original stored-model
evidence seal, and source activity digests. If
analyst notes were explicitly included, their individual SHA-256 digests
are checked too. It prints `authenticated: false` deliberately: **an
attacker controlling the entire file can recompute all of these unkeyed
hashes**. To establish authenticity, independently record a trusted
export-time hash or signature outside the local system. This script does
not provide that functionality.

## Tests

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_soc.py tests/test_phase5a_soc.py tests/test_guard.py
~~~

CI also runs the complete Python suite, ML integration, Docker/API smoke,
and Windows extractor-script syntax check. SOC tests use synthetic
predictions and temporary SQLite DBs; they do not access frozen model
weights, independent CICIDS2017 test data or private captures.

## Next security-engineering work

For an actual multi-user deployment: implement real identities and
least-privilege roles, independent append-only/WORM audit storage or
externally signed checkpoint roots, trusted timestamps, encrypted
backups, retention policy, secure service binding, API rate limits and
access logging. Conduct independent penetration and data-handling
reviews before accepting real network or payment records.

For packet capture, Phase 4C 85-versus-84 header mismatch remains
unresolved, so **raw-PCAP-to-ML inference is still disabled**.
