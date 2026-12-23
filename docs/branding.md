# THE GUARD — User-provided brand asset

The professional noir/red UI has reserved image slots in the top
navigation and command dashboard. Until the **original user-owned
emblem** is available as a file, the existing text identity remains
visible. No replacement logo or stock icon is presented as the
user's artwork.

## Install an original PNG/WebP (local)

Keep the original image intact and use a transparent-background PNG
or WebP, ideally at least 256px in its smaller dimension.

From PowerShell:

~~~powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main
.\.venv\Scripts\python.exe -m scripts.install_branding "C:\path\to\original-logo.png"
~~~

This copies the original bytes to
`frontend/assets/guard-emblem.png` (or `.webp`) and updates
`frontend/assets/brand-custom.css` with same-origin static styling.
The image appears as the header mark and the dashboard mark after
refreshing your browser. The text **THE GUARD** remains next to the
header mark for accessibility and clear product identification.

The installer verifies a PNG/WebP signature and size limit, rejects
SVG/HTML or symlink sources, never fetches a URL or alters the image,
and refuses to overwrite an existing asset without `--replace`.
The output includes a SHA-256 hash for checking the installed bytes.
Use only artwork you own or are licensed to use.

If you want the branding included in the **shared GitHub repo**, first
review the asset and ensure it contains no private data, then commit:

~~~powershell
git add frontend/assets/brand-custom.css frontend/assets/guard-emblem.png
git commit -m "brand: apply approved THE GUARD emblem"
git push origin main
~~~

For WebP use `guard-emblem.webp` instead of `.png`.
Alternatively, provide the original file to the connected assistant so
it can commit the verified asset. Do not send a screenshot containing
secrets or private security findings.

## Professional UI principles

- Black/red frosted UI with low blur and no ambient gradients.
- Typography, spacing and information hierarchy consistent across
  network analysis, SOC, capture lab, fraud, intelligence and reports.
- Brand mark displayed via same-origin static asset, no remote hotlinking.
- Accessible text wordmark always available even when the graphic fails.
- 35–40px compact icons in header and 30–34px on smaller screens;
  an original wide logo will be scaled to fit rather than stretched.
- Historical charts must use authenticated real SQLite data,
  never simulated live threat volume.

The exact image is intentionally **not** included until its source is
available to the implementation environment. A screenshot preview
alone is not a verified, reusable brand asset.
