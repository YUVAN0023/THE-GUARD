# THE GUARD — Research Project Acceptance Checklist

**Living engineering acceptance gate · last reviewed December 23, 2026.**

This document defines what “finish THE GUARD” means for a defensible
**offline-first cybersecurity research demonstration**. It does **not** define
production readiness. Automated GitHub Actions can verify application source
and synthetic fixtures, but cannot substitute for private Colab model artifacts,
user-owned Windows PCAPs, external network evaluation, or real multi-user
security review.

**Status vocabulary:** VERIFIED = supported by checked-in tests/reports or CI;
IMPLEMENTED / LOCAL CHECK NEEDED = code exists but target-machine evidence is
missing; BLOCKED = needs independently obtained evidence; PLANNED = not
implemented; NOT IN SCOPE = would require production operational controls.

## A. Core model and data science

- [x] CICIDS2017 preprocessing / 70 selected features, supervised XGBoost,
  benign-only Isolation Forest and autoencoder experiments (Phase 2A–E).
- [x] Frozen Phase 2F v2 fusion weights, feature schema and strict threshold;
  fingerprint checks enforce the released bundle.
- [x] Phase 2G independent test executed exactly once, reported transparently,
  including **0.0811% FPR** and **99.9812% attack recall** on CICIDS2017.
  The hybrid's measured advantage over calibrated XGBoost is only one FP.
- [x] Research API accepts complete, already extracted 70-feature JSON only
  with a trusted frozen model configuration; rejects malformed or incompatible
  configurations rather than guessing inputs.
- [ ] **LOCAL CHECK NEEDED:** Repeat smoke test on the user's exact private
  frozen bundle, Windows environment, and persisted local SOC data after
  security upgrades. The CI model tests use synthetic model fixtures.
- [ ] **BLOCKED:** Independently evaluate on new external captures/sites,
  including realistic benign background traffic and class distribution.
  Do not reuse the consumed Phase 2G test set as a fresh holdout.

## B. Offline PCAP / feature compatibility

- [x] Offline classic-PCAP header inspector with bounded progress.
- [x] Pinned CICFlowMeter V4 source builds and processes a synthetic
  authorized capture on Windows; generated 84-column CSV vs historical
  85-column CICIDS2017 reference, missing second forward header field.
- [x] Structural 70-vs-69 diagnostic and optional bounded flow-aligned
  69-feature comparison tooling; permanently fail-closed raw-PCAP AI gate.
- [ ] **BLOCKED:** Obtain authenticated *matching original PCAP/reference CSV*
  and track extractor provenance and file hashes.
- [ ] **BLOCKED:** Establish correct historical 70-feature numerical parity
  across multiple independent captures and robust flow alignment before
  considering raw-PCAP inference. Never fabricate the 70th column.
- [ ] **NOT APPROVED:** Live packet capture, continuous IDS monitoring,
  production incident detection or automatic response.

## C. Analyst-facing local SOC

- [x] SQLite model-positive alert persistence, status/severity search,
  investigation notes, timeline, and manual incident draft creation.
- [x] Phase 5A advanced filtering, non-sensitive CSV/JSON exports,
  append-only local SHA-256 event hashes, old-event provenance labels and
  audit verification with explicitly acknowledged limitations.
- [x] Phase 5B Host/Origin guard, best-effort rate limiter, response
  hardening, verified online SQLite backup command, and cross-platform
  regression suites.
- [ ] **LOCAL CHECK NEEDED:** Upgrade an actual existing user database
  without loss; verify exported files and backup restoration from a
  *disposable copy*, never over the only existing live database.
- [ ] **IN PROGRESS:** Authentication now compares UTF-8 bytes to avoid non-ASCII credential exceptions; regression tests passed in CI #288. API validation redaction and no-store responses passed CI #290. A 256 KiB non-PCAP API body limit and regression tests are implemented; passed CI #294 (run 51181404906). Network routes now use the shared byte-safe key verifier; dedicated regression tests added, CI pending. The authenticated raw PCAP streaming limit remains unchanged. Complete robust local threat model; review authentication,
  key handling, backup permissions, risky inputs, error paths, clock/ledger
  limits and browser security with regression tests.
- [x] **VERIFIED IN CI WITH SYNTHETIC DATA:** Security Command
  cybersecurity hub with authenticated local SQLite trends, severity
  mix, investigation caseload, class counts, recent cases, native SVG and
  an accessible data table. Real Chromium smoke verifies interactive chart
  loading, key clearing, direct case navigation and layout at 1440px and
  390px with synthetic SQLite cases. Desktop/mobile screenshots are
  uploaded as labeled CI artifacts. [Dashboard data guide](security-command-dashboard.md).
- [ ] **LOCAL CHECK NEEDED:** Actual private Windows/browser walkthrough,
  design review and fuller keyboard/screen-reader audit. Automated
  Chromium smoke is useful, but not full accessibility certification.
- [ ] **NOT IN SCOPE until separately designed and tested:** Multi-user
  accounts/RBAC, public hosting, trusted timestamp/immutable external audit,
  legal chain of custody, and incident enforcement.

## D. Fraud and threat-intelligence research

- [x] Explicitly labeled synthetic UPI fraud **rules baseline**; never
  described as a trained payment-blocking system.
- [x] Small curated official-source intelligence catalog with links
  and manual incident-report drafting.
- [ ] **PLANNED:** Build a reproducible, *independently evaluated* fraud
  model only after choosing a lawful, appropriately licensed labeled dataset
  with a documented non-leaking split. The rules-only demonstration remains
  the honest fallback.
- [x] **IMPLEMENTED / SOURCE REVIEW NEEDED:** Optional offline-first
  authenticated lookup over operator-supplied UTF-8 text excerpts, with SHA-256
  verification, fixed official catalog IDs, line citations, capture dates,
  stale-content indication, bounded inputs and literal (non-executed) text.
  Prompt-injection-looking text is displayed only. No LLM synthesis or
  automatic fetch is performed. [Usage protocol](offline-intelligence.md).
- [ ] **BLOCKED ON EVIDENCE:** Obtain licensed original documents, confirm
  human review of source authenticity, applicability and stale/conflicting
  versions; include contradiction testing before calling the corpus a
  trusted regulatory knowledge base. Local checksums alone cannot prove
  publisher authenticity or legal currency.
- [ ] **IN PROGRESS:** End-to-end integration/demo showing clearly
  separated frozen network model, fraud rules baseline, authenticated SOC,
  and optional checksummed source passages. The command dashboard now plots
  only real stored alerts and has no fabricated live statistics; private
  model bundle/source excerpts and actual browser acceptance remain unverified.

## E. Engineering release gate

- [x] GitHub Actions Python tests, optional ML-integration tests, Docker/API
  smoke, Windows-specific SOC/backup tests and a Chromium desktop/mobile
  synthetic command-dashboard smoke have completed successfully.
  Browser screenshots are explicit synthetic artifacts; not real
  network telemetry or a local-device visual sign-off.
- [ ] **IN PROGRESS:** Review dependencies, supply-chain risks, security
  headers, local interface behavior and sensitive-data storage; add tests
  and record mitigation status.
- [ ] **PLANNED:** Reproducible local setup/upgrade/backup/restore guide
  verified against clean Windows and Linux test environments.
- [ ] **PLANNED:** End-to-end user-acceptance checklist on the local
  machine with preserved frozen artifacts, SOC and downloads.
- [ ] **PLANNED:** Final signed-off **research demo release** with commit
  SHA, green full CI, accuracy/limitations, security caveats and any
  evidence-blocked features disabled. Do not label as production ready.

## Rules for autonomous engineering checkpoints

Each recurring engineering checkpoint should read this document and the
latest GitHub CI result, select the highest-impact **unblocked** task,
implement a small cohesive change and tests, commit, and confirm CI.
Update this checklist only with verifiable evidence. No speculative
churn, unnecessary UI redesign, altered frozen ML settings or invented
claims of historical feature parity.

If all remaining work requires the user's private PCAP, local model bundle,
licensed fraud dataset, real device interaction, permission or credentials,
document the exact handoff and stop making superficial changes. A full
research release may keep *unvalidated raw-PCAP inference disabled*, but
must never describe the unavailable feature as completed.
