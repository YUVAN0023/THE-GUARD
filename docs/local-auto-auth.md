# THE GUARD — Strict local browser auto-authentication

## What this feature is

**Opt-in convenience for ONE trusted Windows user, running the research
server on `127.0.0.1`.** Opening the local site can establish an 8-hour
HttpOnly cookie session without pasting or storing the API key in JavaScript
or browser storage. This is NOT multi-user authentication, a defense against
malware running on your computer, public-internet security, or independently
attributed SOC actions.

The existing manual `X-Guard-Demo-Key` mechanism remains available and
unchanged if you use the traditional Uvicorn start command.

## Start the preferred local mode

Stop an existing server using **Ctrl+C**. Use the same terminal environment
that points to your original `GUARD_DB_PATH` and `GUARD_MODEL_ROOT`:

~~~powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main
.\.venv\Scripts\python.exe -m scripts.start_guard_local
~~~

Open **http://127.0.0.1:8000/#overview**. Use exactly `127.0.0.1`,
not `localhost`, a LAN address, a forwarded link, or `0.0.0.0`.

You should see **Local browser session active** and the saved SOC data
without typing a demo key. You can also navigate to the SOC, Network
Analysis, and Capture Lab without re-entering the same key.

The launcher sets `GUARD_LOCAL_AUTO_AUTH=1`, binds to `127.0.0.1`,
uses one Uvicorn worker, and disables proxy-header trust. If
`GUARD_DEMO_API_KEY` is unset, the launcher generates a new
random process-only key; otherwise it retains your configured key.
The key is **never printed or returned to the browser**.

Keep your existing private SQLite database settings. Changing
`GUARD_DB_PATH` may cause a different SOC database to open; the
login method does not migrate or replace your alerts.

## Internal safeguards

- HTTP is accepted only on the exact IPv4 loopback host with a
  loopback-connected client and a loopback-bound server.
- The browser bootstrap checks `Sec-Fetch-Site: same-origin`,
  `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`, and Origin;
  forwarded proxy headers are rejected.
- The server issues a cryptographic random session cookie,
  `HttpOnly; SameSite=Strict; Path=/api/v1`, and an independent CSRF
  token returned to in-page JavaScript memory only.
- Protected API requests require **both** the cookie and valid CSRF
  header plus the same-origin loopback boundary.
- The existing API demo-key authorization remains in place; the server
  injects its own key internally into authorized request scopes only.
  This key is never present in HTTP responses or browser requests.
- Sessions expire after eight hours or server restart; there are a
  maximum of 16 concurrent process-local sessions and a logout endpoint.
  Rebooting/restarting invalidates in-memory sessions.
- Disabling `GUARD_LOCAL_AUTO_AUTH` immediately disables automatic
  authorization. Traditional API clients can still supply the manually
  configured demo key.
- The design does not provide independent analyst identity, protected
  audit attribution, a security boundary against a malicious local
  operating-system user, or a substitute for RBAC/TLS/reverse-proxy
  hardening on any remote deployment.

## Original manual mode

If you intentionally want explicit demo-key entry, use:

~~~powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
~~~

Unless `GUARD_LOCAL_AUTO_AUTH=1` was explicitly configured, this requires
the original `GUARD_DEMO_API_KEY` for protected endpoints. Do not paste
real keys in public screenshots, docs, GitHub issues, or AI chats.

## Verification

Python: `python -m pytest -q tests/test_local_auto_auth.py`

Chromium: `scripts/browser_local_auth.cjs` runs in GitHub Actions
against four synthetic alerts; it verifies keyless chart load, strict
HttpOnly cookie properties, CSRF-only protected requests, denied hostile
Origin, SOC navigation, and narrow mobile layout. It is not a substitute
for testing against your own private SQLite or frozen model bundle.

**Safeguards remain:** raw-PCAP inference stays disabled pending
CICFlowMeter numerical parity, frozen model calibration is unchanged,
and no automatic incident submission is added.
