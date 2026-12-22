# Phase 5B — THE GUARD local SOC security

**Scope:** Offline-first, single-machine research only. Not production authentication, a legal chain of custody, certified incident response or a production WAF.

## Local HTTP protections

The application validates the Host header against localhost, 127.0.0.1 and [::1] (with valid optional ports); the testserver hostname is accepted only from the in-process test transport. DNS-rebinding hostnames, ambiguous authorities and invalid port values are rejected. Browser state-changing requests that supply an Origin must match the current host and port; headless local scripts without Origin are still supported.

Privileged SOC, network and ingestion endpoints have a best-effort in-process limit of **240 requests per peer per 60 seconds**, with HTTP 429 and Retry-After. The limiter does not trust X-Forwarded-For. These limits reset on restart and do not protect against distributed attacks or a server bound publicly.

Responses receive X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, Cross-Origin-Resource-Policy: same-origin, and Cache-Control: no-store on sensitive routes.

Use the existing long, secret GUARD_DEMO_API_KEY only locally. It is not per-user identity or RBAC. **Run Uvicorn on 127.0.0.1; do not expose the prototype publicly.**

## WAL-safe, integrity-checked SOC backups

Avoid copying an active SQLite file with a normal filesystem copy: uncheckpointed WAL content may be missed. Instead, run the offline backup CLI, which uses SQLite's backup API, verifies snapshot integrity, and checks Phase 5A audit chains.

From the project folder:

~~~powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main

$destination = "$env:USERPROFILE\Documents\THE_GUARD_BACKUPS\alerts_$(Get-Date -Format yyyyMMdd_HHmmss).sqlite3"
New-Item -ItemType Directory -Force -Path (Split-Path $destination) | Out-Null
.\.venv\Scripts\python.exe -m scripts.backup_soc_sqlite --source "$env:USERPROFILE\THE_GUARD_DATA\alerts.sqlite3" --destination "$destination"
~~~

Use the same actual GUARD_DB_PATH as your server; the shown source is only an example. Omit --source when GUARD_DB_PATH points to the correct database. The destination must be an existing private directory OUTSIDE the Git repository. Each backup filename must be new. The tool refuses overwrites, verifies SQLite quick_check and foreign keys, and verifies sealed local SOC evidence. It prints the backup SHA-256 and counts, not analyst note bodies.

A legacy Phase 3B database without integrity seals is backed up with explicit legacy_unsealed status. That is not historical attestation. If auditing or SQLite integrity fails, the tool does not publish a backup.

The backup utility uses atomic same-filesystem hardlinks after validation. If the local filesystem does not support that operation, it fails rather than overwriting existing evidence. On POSIX, the private temporary file is mode 0600; review Windows directory ACLs and store backups on encrypted, access-controlled drives.

**Important:** Backup files may contain analyst notes, alert labels, timestamps and risk summaries. Never commit, share publicly or upload backups without explicit controls. The SHA-256 digest is an unauthenticated checksum, not a digital signature.

### Restore guidance

The CLI intentionally does not overwrite or restore the live database. To recover, stop the server; preserve the original database and WAL/SHM files; independently verify the backup checksum; and start THE GUARD with GUARD_DB_PATH pointing to the recovered file. Recheck saved alerts and audit verification before relying on the record. Do not silently repair altered evidence.

## Automated tests

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_phase5b_local_security.py tests/test_phase5b_backup.py tests/test_soc.py tests/test_phase5a_soc.py
~~~

The tests use synthetic flows and temporary SQLite databases. CI also runs the complete Python suite, model loader integration, Docker API smoke and Windows PowerShell script parsing. This does not prove actual Windows backup ACLs, native PCAP feature parity, external ML performance, or production deployment safety.

## Remaining work

Real individual analyst authentication/RBAC, hardened sessions, external signed audit storage and trusted timestamps, encrypted recovery backups, retention policy, penetration tests, per-user authorization and monitoring remain unimplemented. Raw-PCAP-to-model inference remains blocked pending validated matching historical extraction and 70-feature numerical parity. Frozen model weights, thresholds and the original independent test partition remain untouched. The readiness API continues to report production_ready=false.
