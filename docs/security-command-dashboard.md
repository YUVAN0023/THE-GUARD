# THE GUARD — Security Command dashboard

**Research operations hub; not a live SOC or monitored network.**

The default `#overview` route is an operational dashboard rather than a
marketing landing page. It now uses restrained black/red glassmorphism,
navigation to six workspaces and accessibility-oriented reduced-motion design.

## Local data connection

1. Start the API on `127.0.0.1` with your existing
   `GUARD_DEMO_API_KEY` and `GUARD_DB_PATH`.
2. Open [the local command center](http://127.0.0.1:8000/#overview).
3. Enter the existing local demo key, or use the key already entered into
   Network Analysis, then choose **Load data**.
4. Choose 7, 14 or 30 UTC days in the timeline selector. Click a recently
   saved alert to open its case in the SOC investigation workspace.
5. Click a severity legend item, investigation-status bar or detection-class
   bar to open the SOC with that dimension prefiltered.

All figures are produced from the same persisted SQLite database used by
the SOC and guarded behind the existing local demo key. Keys remain in
the current page's input memory only; no localStorage, cookies,
analytics service or third-party chart CDN is introduced.

The hub loads on demand and when navigating back with a key already
entered. The page does **not** poll continuously. Errors clear stale
numbers instead of showing the previous database state as current data.

## Definitions

| Visualization | Scope / interpretation |
|---|---|
| Saved alerts | Total persisted **model-positive** saved alerts, all time |
| Open cases | Alert status NEW plus INVESTIGATING |
| High / critical | Severity labels HIGH plus CRITICAL across saved alerts |
| Recent count | Model-positive alerts saved within the selected 7/14/30-day UTC window |
| Daily timeline | Number of rows with `created_at` on each UTC calendar day; zeros mean no saved alerts in that period |
| Severity pie | All-time proportions of local alert severity labels |
| Investigation pie and bars | All-time case status proportions and counts; clickable drilldowns |
| Top detections | Top five saved `reported_label` values; NOT independently confirmed attack families |
| Recent alert queue | Five most recently saved alert summaries; deep links to human investigation |
| Readiness | Actual local API availability and whether the frozen model is configured; PCAP inference remains unapproved |

**Critical:** No unsaved benign flows, raw PCAPs, live packet throughput,
new attack frequency, attack probabilities, or external telemetry are
included. A count of zero is **not evidence that a machine or network is safe**.
CICIDS2017 research model outputs must not be represented as production
intrusion-detection coverage.

## API and security

`GET /api/v1/soc/analytics?days=14` requires `X-Guard-Demo-Key` and
accepts `days` from 7 through 90. It returns no analyst notes,
raw 70-feature arrays, packet captures, addresses, passwords or private
model bundle paths. Search/sort information is aggregated in parameterized
SQLite queries. The API has no state-changing analytics behavior.

The redesigned frontend uses a separate `frontend/glass.css` layer and relies only on data-driven conic pie fills for gradients. Its modest backdrop blur falls back to solid surfaces on narrow devices. See [NOIR GLASS](noir-glass-design.md) for the complete design contract.\n\nThis endpoint uses local demo-key authentication, the existing
origin/host boundary and the in-process research rate limiter.
It is NOT authorized for public internet hosting or shared analyst access.

The timeline is rendered as lightweight native SVG using JavaScript
without visualization dependencies or heavy animation. The rendered
SVG has descriptive accessible text, and an expandable daily
HTML data table provides exact counts for keyboard and screen-reader
readers. Severity/count lists have textual values independent of color.
Small displays show stacked panels and horizontal navigation.

## Testing and unverified conditions

The `tests/test_hub_dashboard.py` suite covers real SQLite aggregates,
empty-state zeros, UTC boundary behavior, incident status changes,
authentication, time-window constraints, privacy-safe response fields
and the expected frontend chart wiring. GitHub Actions also
runs JavaScript syntax, API/Docker smoke and frozen model tests.

**Real Chromium CI browser test now runs on desktop 1440 × 900 and mobile
390 × 844 using four disposable synthetic saved alerts.** It verifies actual
chart display, empty authentication state, key-clearing behavior,
case deep linking to the SOC, the intelligence mode switch and that
the mobile document does not horizontally overflow. GitHub Actions
uploads labeled **synthetic desktop/mobile screenshots** as a short-lived
artifact. See the `browser-command-hub` job in the
[CI workflow](../.github/workflows/python-tests.yml).
The first successful browser-smoke evidence was
[Actions run #265](https://github.com/YUVAN0023/THE-GUARD/actions/runs/51062392125).

**The user's actual Windows screen, private model bundle, production
responsiveness and real historical SQLite migration remain unverified.**
Passing an automated browser smoke test is not a visual-design approval,
a complete accessibility audit or a production security certification.
Existing models, thresholds, the independent test partition and raw-PCAP
inference gates remain untouched.
