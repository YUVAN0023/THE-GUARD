# THE GUARD — Verified offline intelligence passages

**Experimental offline research mode.** The default catalog search remains
available without a downloaded source corpus. Optional local passage search
is not generative RAG, a web crawler, a legal interpretation engine, or
an authoritative reproduction of government instructions.

## What the feature actually verifies

The operator supplies plaintext UTF-8 documents and a local manifest with
SHA-256 digests, manual capture dates, publication-date assertions and
an existing catalog source ID. The API validates **all** documents before
returning any matching passages. It refuses changed hashes, invalid IDs,
path traversal, symlinked files, unsupported formats, incomplete records,
future dates, oversized content and unrecognized permission assertions.

- Each result is a **literal substring paragraph** from a local file, with
  a 1-based source line range and stable passage identifier.
- Source URL/publisher/title come from the existing curated catalog,
  not from arbitrary document metadata. Review links on the original
  publisher's current site before using them.
- `stale_capture` is true when a local capture is over 180 days old.
  Lack of that flag does **not** prove the source is current.
- No model converts the source into instructions; no requests fetch live
  websites, call LLMs, or submit incident reports.
- The permission assertion means only that the **operator confirmed**
  they may process the excerpt. The software cannot verify copyright
  permission, publisher authenticity, regulatory applicability, or the
  correctness of captured text. SHA-256 detects accidental file changes,
  **not** maliciously replaced local files/manifest pairs.

## Prepare a private local corpus

Keep source material **outside Git** and use only authorized excerpts or
your own notes, without secrets, credentials, private customer data,
or copyrighted full text you lack permission to reproduce.

The corpus loader and preparation CLI **explicitly reject any directory
inside THE GUARD's Git repository**, including `frontend/`, to prevent
private local source text from becoming publicly served static content or
accidentally committed. The selected path must exist outside the checkout.

Example Windows PowerShell session (modify paths to your own files):

~~~powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main
$root = "$env:USERPROFILE\THE_GUARD_reference\intelligence_docs"
New-Item -ItemType Directory -Force -Path $root | Out-Null

# Manually create an authorized UTF-8 source excerpt called
# certin_notes.md inside $root, then inspect its contents yourself.
$utcDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
.\.venv\Scripts\python.exe -m scripts.prepare_offline_intelligence `
  --directory "$root" `
  --filename "certin_notes.md" `
  --source-id "cert-in-70b-2022" `
  --captured-on "$utcDate" `
  --confirm-permitted-use

$env:GUARD_INTELLIGENCE_CORPUS_ROOT = $root
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
~~~

The preparer creates `manifest.json` with a SHA-256 digest,
but **never overwrites an existing manifest**. It reports a digest and
passage count without printing the source text or uploading anything.
If you have a known verified publication date, add
`--published-on YYYY-MM-DD`. Omit it when unknown.

Open the local [Threat Intelligence tab](http://127.0.0.1:8000/#intelligence),
choose **Verified local excerpts (opt-in)**, provide the local demo
key, and search. The default curated catalog mode continues to work
even if the corpus path is unset.

### Manifest format

~~~json
{
  "format_version": 1,
  "documents": [
    {
      "source_id": "cert-in-70b-2022",
      "filename": "certin_notes.md",
      "sha256": "REPLACE_WITH_ACTUAL_LOWERCASE_64_CHARACTER_SHA256",
      "captured_on": "2026-12-22",
      "published_on": null,
      "capture_method": "manual_excerpt",
      "license_assertion": "operator_confirms_permitted_use"
    }
  ]
}
~~~

You may manually add records after review (maximum 16 unique catalog
IDs and 200 paragraphs total). Each file must be `.txt` or `.md`,
regular (not symlink), UTF-8, 1–128 KiB, placed directly in the corpus
root. Blank lines separate paragraphs, each at most 3,000 characters.
The manifest must be below 64 KiB. Only approved source IDs from
`rag/knowledge_base/catalog.json` may be used; this prevents
unapproved arbitrary publisher URLs from entering the UI.
Place multiple paragraphs separated by blank lines to retain
line citations. Unknown or missing capture/published dates are not
replaced by invented publication claims.

## API

`POST /api/v1/intelligence/passages` requires `X-Guard-Demo-Key`
and accepts the same request body as the curated catalog
(`{"query":"incident reporting","top_k":4}`, 1–500 query chars and 1–10 results).
It returns the original excerpt, source ID, canonical source URL, local
file SHA-256, line numbers, capture/publish dates, citation ID and
staleness flag. The response is `Cache-Control: no-store`.

Without `GUARD_INTELLIGENCE_CORPUS_ROOT`, the endpoint returns 503
instead of silently falling back to invented passages. Invalid
manifest/digests also fail closed with a generic error that
does not reveal source file paths or content. All payloads are plain
text rendered through DOM `textContent`; no HTML is evaluated.

## Security boundaries and limitations

- No network access or automatic document updates.
- No prompt injection interpretation: retrieved text can contain
  hostile instructions but is **never submitted as a system prompt**.
- Only operator-asserted source provenance; a forged pair of source text
  and hash is not detectable without independent verification.
- No trained similarity model or LLM synthesis; retrieval is transparent
  token overlap of literal paragraphs.
- No determination of legal reportability or regulatory deadlines.
- The local key and Host/Origin checks are not production RBAC.
- Full permission, source-date and publisher-authenticity verification
  are human responsibilities.

Tests: `python -m pytest -q tests/test_offline_intelligence.py`.
These use synthetic documents and do not distribute real CERT-In/RBI
copyrighted guidance or ingest user files.
