# THE GUARD

**AI-Powered Cyber Defense & Fraud Intelligence System**

THE GUARD is an India-focused, independent AI/ML cybersecurity research and engineering project. The aim is to detect and explain suspicious network traffic, combine supervised intrusion classification with unsupervised anomaly detection, and develop threat-intelligence, financial-fraud, and incident-reporting assistance capabilities.

> **Research status, not a production security product.** Current evaluation uses CICIDS2017. Reported validation performance is not proof of zero-day detection or real-world deployment readiness.

## Project completion and acceptance

Follow the [evidence-based research completion checklist](docs/project-acceptance.md)
for remaining engineering work, verified milestones and external
PCAP/model/data blockers. The project is **not production-ready**; CI
success does not establish original CICFlowMeter numerical parity,
modern-network deployment accuracy or independent SOC evidence authenticity.

## Current progress

- **Phase 1 — Foundation:** Repository structure, environment and Colab development workflow established.
- **Phase 2A — Data preparation:** CICIDS2017 preprocessing, class normalization, feature selection and train/validation/test partitioning.
- **Phase 2B — Baseline models:** Dummy classifier, logistic regression, decision tree and random forest.
- **Phase 2C — Gradient boosting:** Weighted and unweighted XGBoost experiments.
- **Phase 2D — Isolation Forest:** Benign-only anomaly detection and false-positive threshold calibration.
- **Phase 2E — Autoencoder:** Benign-only PyTorch reconstruction-based anomaly detection.
- **Phase 2F — Hybrid risk engine:** Completed v2 validation recalibration after a documented failed audit; frozen weights and threshold.
- **Phase 2G — Independent evaluation:** Completed one-time untouched CICIDS2017 test (374,513 flows): **0.0811% FPR**, **99.9812% attack recall**. [Detailed report](docs/phase2g-independent-evaluation.md).

## Runnable research prototype

The repository now contains a **local-only demonstration** of:
- A FastAPI backend (`backend/main.py`) and responsive dashboard (`frontend/`).
- **Security Command / NOIR GLASS UI:** A cohesive black-and-red frosted cybersecurity hub with real, authenticated SQLite historical charts, **two pie charts** (severity and case status), open-case summaries, detection classes, investigation drilldowns and transparent system readiness. No fabricated live threat feed. [Dashboard guide](docs/security-command-dashboard.md) · [Design system](docs/noir-glass-design.md).
- A transparent, uncalibrated Indian-payment fraud **rules baseline**; this is not a trained UPI fraud model.
- A small source-backed intelligence catalog (CERT-In, RBI and MITRE), plus an optional local, SHA-256-checked plaintext passage search with literal line-level citations. Neither path is a live threat feed or generative RAG. [Offline source setup](docs/offline-intelligence.md).
- An incident report **draft** tool for human review; it does not submit reports or determine reporting obligations.
- **Phase 3 research model integration:** Frozen 2G hybrid scores, alert decisions, and risk index are available from the authenticated local API when trusted model assets are explicitly installed. Preserves model feature order, float32 scores and the evaluated config hashes.
- Risk fusion utilities, multiclass XGBoost TreeSHAP margin attribution utilities, and a leakage audit scaffold.
- **Network analysis UI** with one-click navigation, JSON upload, authenticated 70-feature schema and genuine model outputs (no live packet capture). Disabled until configured; the other research tools remain available.
- **Phase 3B SOC:** SQLite-backed local alert history for model-positive detections, severity and status filters, timestamped analyst decisions, and human-reviewed draft incident reports. [Usage and limits](docs/phase3b-soc.md).
- **Phase 5A SOC investigations:** Advanced time/risk/severity search, redacted JSON and bounded CSV evidence downloads, append-only per-alert local hash-chain audit, integrity verification and legacy SQLite event migration. This is not a signed, independently trusted chain of custody. [Research workflow and safeguards](docs/phase5a-soc-investigations.md).
- **Phase 5B local hardening:** Local Host/Origin checks, bounded research API request throttling, security response headers and a privacy-conscious, WAL-consistent, integrity-checked SQLite backup command. These safeguards do not provide production identity, RBAC, independent evidence authenticity or public deployment readiness. [Runbook](docs/phase5b-local-security.md).
- **Phase 4 offline ingestion:** Header-only classic PCAP inspection with bounded local progress and no raw-PCAP model inference. Full external 70-feature JSON can reuse the frozen detector and SOC; semantic feature compatibility remains unproven. [Design and limitations](docs/phase4-ingestion.md).
- **Phase 4B extractor compatibility research:** Pinned 70-feature inventory, strict CICFlowMeter CSV column importer, hashed flow-identity alignment, real capture/CSV/JAR SHA-256 provenance reports, and gated numerical comparison. Raw-PCAP-to-model scoring remains **blocked** without trusted reference captures and external parity evidence. [Protocol and research](docs/phase4b-cicflowmeter-compatibility.md).
- **Phase 4C pinned Java extractor:** Reproducible Windows CICFlowMeter V4 runner, historical 85-column vs V4 84-column layout diagnosis and a strictly optional 69-shared-field comparison. The historical second forward-header field is not invented and raw-PCAP model scoring stays blocked. [Windows setup and audit](docs/phase4c-pinned-extractor.md).
- Automated tests via GitHub Actions, with heavier ML tests skipped when optional packages are absent.

### Quick start

```bash
python -m pip install -r requirements-api.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) for the browser dashboard and [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) for API documentation.

**One-command trusted local browser access (opt-in):** If you want to avoid
manually pasting the local demo key, stop the existing Uvicorn process and
start `./.venv/Scripts/python.exe -m scripts.start_guard_local` from the
project root. This binds strictly to `127.0.0.1:8000` and creates a
short-lived local browser session using an HttpOnly cookie plus CSRF token.
This is single-user convenience, not production authentication.
[Session safeguards and startup](docs/local-auto-auth.md).

**Approved brand artwork:** The header and dashboard support the exact
operator-provided PNG/WebP without recreating or hotlinking it.
[Install your original emblem safely](docs/branding.md). The repo preserves
its built-in wordmark until that source image is supplied.

The command dashboard's charts require your local `GUARD_DEMO_API_KEY` and display only persisted model-positive SOC alerts. Without the configured private model and previously saved alerts, the dashboard accurately displays an empty state—**not** fabricated monitoring metrics.

Run tests with `python -m pytest -q tests/` after installing development dependencies. See [deployment notes](docs/deployment.md) and [development notes](docs/development.md).

**Do not deploy this research dashboard publicly.** The network demo key is not a production authorization system. Do not use its outputs for real payments, customer enforcement or incident filing.


### Enable the real frozen network detector (Windows)

The API-only setup above runs without model artifacts. To enable actual frozen
network predictions, extract the private Phase 2G model bundle into a folder
**outside** this repository (e.g. `C:\Users\Administrator\Models\THE_GUARD_FROZEN`).
Install `requirements-model.txt`, then set `GUARD_MODEL_ROOT` and a long
`GUARD_DEMO_API_KEY` before starting Uvicorn on `127.0.0.1`. Open
[Network analysis](http://127.0.0.1:8000/#network), enter the same local key,
and upload JSON with 1–10 feature-extracted network flows. All 70 named features
are required. See [model setup and provenance](docs/ml-integration.md) for
commands and caveats. No raw-PCAP parser or live monitoring is included.

### Phase 3B — SOC alert investigations

Open [the local SOC workspace](http://127.0.0.1:8000/#soc) using the same
development key as Network Analysis. **Only flagged detections** are persisted.
The default local SQLite file is `instance/guard_alerts.sqlite3`; override with
`GUARD_DB_PATH` if needed. The database, analyst notes and model files must not
be committed to Git or exposed publicly.

Each saved alert has a searchable investigation history, analyst status and
timestamped notes; selected alerts can produce **unsubmitted** incident-report
drafts. No real-time packet ingestion or user authentication system exists.
See [the Phase 3B guide](docs/phase3b-soc.md).

### Phase 5B — Local API safeguards and private SOC backups

THE GUARD now rejects non-local or ambiguous HTTP hostnames and unrelated
browser Origins, adds best-effort per-process SOC/network/ingestion throttling,
and sets security response headers. Use localhost only; none of these are
production authentication or network isolation.

To create a safe SQLite snapshot without copying a live WAL database:

~~~powershell
.\.venv\Scripts\python.exe -m scripts.backup_soc_sqlite --destination "$env:USERPROFILE\Documents\THE_GUARD_BACKUPS\soc_snapshot.sqlite3"
~~~

The destination parent must already exist, be outside Git, and the file must
not already exist. Choose the same GUARD_DB_PATH as the running application.
The tool verifies the local audit and DB integrity before publishing.
Keep SOC backups private—they may contain analyst notes.

[Phase 5B local security and backup runbook](docs/phase5b-local-security.md).

### Phase 5A — SOC evidence and local audit trail

Use [the SOC tab](http://127.0.0.1:8000/#soc) to filter alerts by
status, severity, date/time and risk index. Advanced filters stay folded
until needed. For a selected alert, the investigator can verify its local
SHA-256 audit chain, export redacted evidence as JSON, and opt in to notes
when appropriate. Up to 100 filtered alert summaries can be exported
as spreadsheet-safe CSV. The original Phase 3B SQLite database is migrated
in place, with old events explicitly marked as unauthenticated legacy imports.

The demo key does **not** provide multi-user identity or production
authorization. A local SHA-256 ledger is **not** immutable external storage,
an authenticated signature, trusted timestamping or legal chain of custody.
All exports and case drafts remain local and require human judgment.
See [Phase 5A documentation](docs/phase5a-soc-investigations.md).

### Security Command and offline source retrieval

The [Security Command overview](http://127.0.0.1:8000/#overview)
uses restrained **black/red glassmorphism** with real daily saved-alert
trends (7/14/30 UTC days), severity **and investigation-status pies**,
top-label bars, recent case links, and shortcuts
to all workspaces. Charts are native SVG/CSS, use no external chart service
and have text/table alternatives. Research statistics are saved model-positive
records only; a zero count does not imply a safe or monitored network.
[Read its data provenance and controls](docs/security-command-dashboard.md).

The [Threat Intelligence workspace](http://127.0.0.1:8000/#intelligence)
still searches the curated catalog by default. A separate opt-in mode
can search manually permitted and checksum-verified local UTF-8 excerpts
with source line citations and stale-content warnings. Configure
`GUARD_INTELLIGENCE_CORPUS_ROOT` and create its manifest with
`scripts/prepare_offline_intelligence.py`. No automatic downloads,
LLM synthesis, authenticated publisher attestation or legal advice
are provided. [Setup and limitations](docs/offline-intelligence.md).

### Phase 4 — Offline Capture Lab

Open [Capture Lab](http://127.0.0.1:8000/#ingestion). Upload a consented
classic Ethernet `.pcap` (max 8 MiB) for real bounded parsing-progress
information and **non-inferential** header observations. The inspector does
not invent any of the 70 CICIDS2017 features. Alternatively, provide an
externally extracted full 70-feature JSON document to the separate research
model path, with an explicit warning that feature names alone do not prove
extractor compatibility. The frozen Phase 2G inference threshold and SQLite
SOC behavior are unchanged.

**Raw PCAP → model inference remains BLOCKED** pending independently measured
feature-extractor parity. [Read requirements and safety boundaries](docs/phase4-ingestion.md).

### Phase 4B — Verify CICFlowMeter feature parity (blocked until evidenced)

The repository includes command-line tools to inventory the **exact 70
frozen model features**, record provenance of a separately run CICFlowMeter
Java build, and compare two real CSV exports using **flow identity rather
than row order**. It rejects nonfinite fields, ambiguous duplicate columns,
unmatched flow IDs and mismatched file hashes.

```powershell
.\.venv\Scripts\python.exe -m scripts.show_feature_inventory --output feature_inventory.json
```

See [the full CICFlowMeter parity protocol](docs/phase4b-cicflowmeter-compatibility.md)
for manifest and comparison commands. **No independent reference CSV/PCAP
pair has been verified yet**; successful synthetic tests do not establish
training-pipeline compatibility and cannot enable raw PCAP inference.

### Phase 4C — Historical vs V4 CSV compatibility

The original CICIDS2017 Friday morning CSV has 85 headers including two
forward-header-length columns. The separately pinned CICFlowMeter V4
candidate emits only 84 headers, with one such column. The reference CSV's
first 200 sampled rows were structurally imported on Windows, but this is
**not** numerical extraction parity.

A fail-closed diagnostic now compares these layouts without fabricating the
missing historical input or passing PCAP data into the model:

~~~powershell
.\.venv\Scripts\python.exe -m scripts.audit_cicflow_v4 --reference "C:\path\historical.csv" --candidate "C:\path\synthetic_guard_capture.pcap_Flow.csv"
~~~

Both current files were generated from **different captures** and cannot be
compared numerically. See [Phase 4C reproducible runner and audit guide](docs/phase4c-pinned-extractor.md).
Raw-PCAP inference stays disabled pending independently trusted matching
capture/CSV evidence and 70-feature validation.

## Remaining research work

- Independent external-network evaluation with new authorized data, rather
  than reusing the consumed CICIDS2017 final test split.
- Authentic matching historical PCAP / reference CSV pairs and numerical
  parity for all frozen features before any PCAP-to-model inference approval.
- An independently evaluated UPI fraud model only if a lawful labeled dataset
  and non-leaking split are obtained; current rules remain an honest baseline.
- Reviewed, permitted official text sources for the optional local corpus,
  accompanied by dates, authentic provenance and human interpretation.
- Real local-machine UI walkthrough, preserved database migration,
  private frozen model bundle smoke test and final security audit.

See [evidence-based project acceptance](docs/project-acceptance.md).

## Technology

Python, FastAPI, SQLite, XGBoost, scikit-learn, PyTorch, Google Colab,
HTML/CSS/vanilla JavaScript, native SVG charting, Docker and GitHub Actions.
External document ingestion and LLM-based interpretation are deliberately
disabled unless independently designed and validated.

## Project layout

`ml/` — detection and risk engines  
`data/` — datasets and preprocessing outputs (large/private data not committed)  
`models/` — private model artifacts (not committed)  
`notebooks/` — Colab research notebooks  
`rag/` — curated source catalog and opt-in offline passage retrieval  
`compliance/` — human-review incident drafting  
`fraud_detection/` — transparent UPI rules baseline  
`backend/`, `frontend/`, `streaming/` — API, command dashboard and offline capture lab

Google Colab notebooks use the Drive project directory `/content/drive/MyDrive/THE_GUARD` after the migration. Existing historical artifacts and checkpoint filenames may retain their original names for compatibility.

## Research safeguards

- Report precision, recall, F1, false-positive rates and per-class support, not accuracy alone.
- Fit preprocessing only on permitted training data.
- Verify feature order and prediction-row alignment before combining models.
- Do not use the independent test split to tune thresholds.
- Treat a 0–100 risk index as operational evidence, **not a calibrated probability of compromise**.

## Disclaimer

THE GUARD is an independent educational and research project. It is not affiliated with, approved by, or certified by CERT-In, RBI, NPCI, or the Government of India.
