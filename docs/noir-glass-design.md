# THE GUARD — NOIR GLASS redesign

The site now uses **black and signal red** with low-glare translucent
surfaces, restrained frosted panels, and deliberately few gradients.
The only actively generated CSS gradient is the **data-derived conic
pie chart fill**; there are no ambient colorful gradient backgrounds.

## Design system

- Background: near black `#090a0e`.
- Accent: signal red `#f04454`, with muted red shades for counts
  and severity segments.
- Glass: translucent dark solids plus thin neutral borders, modest
  backdrop blur on larger screens, and solid fallbacks on small devices
  or when users prefer reduced transparency.
- Typography: modern system sans-serif for headings and content;
  restrained monospace for technical metadata. No external font CDN.
- Controls: rounded but compact, plainly labeled and accessible with
  visible keyboard focus.
- Performance: no continuous animation, giant filters, chart library,
  streaming visual effects or remote background images.
- Charts: historical local SQLite data only, not simulated live traffic.

## Information architecture

The command overview contains four real saved-alert counters, a
7/14/30-day trend, a severity pie chart, a second investigation-status
pie chart, top detected classes, case list, model-readiness disclosures
and direct workspaces.

Both pies are generated in the browser from the authenticated local
`/api/v1/soc/analytics` response, without changing stored model scores
or their research labels. Severity legend and case-status bars remain
clickable and drill down to the same SOC filter. Pie colors are also
represented by readable labels and counts.

The theme applies to **all** workspaces: network analysis, PCAP lab,
SOC, fraud screening, intelligence lookup and incident drafting.

## Technical implementation

- Historical functional styling remains in `frontend/styles.css`.
- The final theme layer `frontend/glass.css` is loaded **after**
  `styles.css`, allowing rapid design revisions without rewriting
  the SOC and API interaction logic.
- Some older source uses the `--lime` variable name; `glass.css`
  deliberately maps that legacy variable to red for compatibility.
- Frosting uses translucent solids and `backdrop-filter:blur(6px-8px)`
  on selected panels only. Under 760px width it falls back to an opaque
  surface to save GPU work.
- Under `prefers-reduced-motion`, animations/transitions are disabled.
- Under `prefers-reduced-transparency`, backgrounds become solid.
- Chart sectors are supplied by actual `by_severity` and `by_status`
  counts. When no history has been loaded, counters show em dashes
  and the pies are neutral, not fabricated data.

## Validation

GitHub Actions runs Python app/UI contracts, frozen ML tests,
Docker smoke and Chromium checks at desktop and narrow mobile widths.
Browser tests verify both pies, red severity values, dashboard key
clearing and case navigation. Synthetic screenshots are provided as
CI artifacts, not user data.

User acceptance on the actual machine still requires checking local
browser scale, responsive behavior, saved alerts and performance. This
design does not certify the research detector for production use.
Raw-PCAP inference remains blocked by independent feature parity.
