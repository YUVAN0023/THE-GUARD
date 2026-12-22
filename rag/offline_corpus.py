"""Opt-in offline source-passages for THE GUARD threat-intelligence research.

Only manually supplied, permitted UTF-8 text/Markdown is accepted. All files
are checksummed and anchored to existing catalog IDs. The manifest is an
operator assertion, NOT proof of publisher authenticity or a live source crawl.
No networking, LLM execution, code evaluation or automatic compliance advice.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from pathlib import Path

from rag.retrieval import load_catalog, tokenize

MAX_DOCUMENTS = 16
MAX_FILE_BYTES = 128 * 1024
MAX_PASSAGES = 200
MAX_PASSAGE_CHARS = 3000
MAX_RESULTS = 10
HEX64 = re.compile(r"^[0-9a-f]{64}$")
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(?:txt|md)$")
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,79}$")


class CorpusError(ValueError):
    """Offline document trust/format gate rejected the configured corpus."""


@dataclass(frozen=True)
class Passage:
    source_id: str
    title: str
    publisher: str
    source_url: str
    local_filename: str
    local_sha256: str
    captured_on: str
    published_on: str | None
    capture_method: str
    license_assertion: str
    line_start: int
    line_end: int
    passage_id: str
    excerpt: str
    stale_capture: bool


def _iso_day(value, *, nullable=False) -> date | None:
    if nullable and value is None:
        return None
    if not isinstance(value, str):
        raise CorpusError("Manifest date must be a YYYY-MM-DD string")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise CorpusError("Invalid manifest date") from exc
    if parsed.isoformat() != value:
        raise CorpusError("Manifest date must be canonical YYYY-MM-DD")
    return parsed


def _paragraphs(text: str) -> list[tuple[int, int, str]]:
    """Split on blank lines, retaining stable 1-based line ranges."""
    result = []
    current = []
    start = None
    previous = None
    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            if current:
                result.append((start, previous, "\n".join(current)))
                current = []
                start = None
            continue
        if start is None:
            start = line_number
        previous = line_number
        current.append(line)
        if sum(len(x) + 1 for x in current) > MAX_PASSAGE_CHARS:
            raise CorpusError("Document paragraph exceeds bounded passage size")
    if current:
        result.append((start, previous, "\n".join(current)))
    return result


def load_passages(root: str | Path, *, today: date | None = None) -> list[Passage]:
    """Validate every document BEFORE exposing any evidence to the API."""
    base = Path(root).expanduser().resolve()
    project_root = Path(__file__).resolve().parents[1]
    if base == project_root or project_root in base.parents:
        raise CorpusError("Private corpus must remain outside the Git repository and static frontend")
    manifest = base / "manifest.json"
    if not base.is_dir() or not manifest.is_file() or manifest.is_symlink():
        raise CorpusError("Configured offline corpus or manifest is missing")
    if manifest.stat().st_size > 64 * 1024:
        raise CorpusError("Corpus manifest exceeds 64 KiB")
    try:
        body = json.loads(manifest.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError, OSError) as exc:
        raise CorpusError("Invalid UTF-8 corpus manifest") from exc
    if not isinstance(body, dict) or set(body) != {"format_version", "documents"} or body["format_version"] != 1:
        raise CorpusError("Unsupported offline corpus manifest version")
    records = body["documents"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_DOCUMENTS:
        raise CorpusError("Corpus must contain 1 to 16 document records")
    official = {item["source_id"]: item for item in load_catalog()}
    seen_names, seen_sources = set(), set()
    now = today if today is not None else datetime.now(timezone.utc).date()
    if not isinstance(now, date):
        raise CorpusError("Invalid verification date")
    passages = []
    for item in records:
        if not isinstance(item, dict) or set(item) != {
            "source_id", "filename", "sha256", "captured_on",
            "published_on", "capture_method", "license_assertion"
        }:
            raise CorpusError("Corpus document manifest has missing/extra fields")
        source_id = item["source_id"]
        filename = item["filename"]
        digest = item["sha256"]
        if (not isinstance(source_id, str) or not SOURCE_ID.fullmatch(source_id)
                or source_id not in official or source_id in seen_sources):
            raise CorpusError("Unknown or duplicate catalog source ID")
        if (not isinstance(filename, str) or not FILE_NAME.fullmatch(filename)
                or filename in seen_names or "/" in filename or "\\" in filename):
            raise CorpusError("Unsafe or duplicate document filename")
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            raise CorpusError("A lowercase SHA-256 checksum is required")
        if item["capture_method"] not in ("manual_excerpt", "approved_local_export"):
            raise CorpusError("Unrecognized offline capture method")
        if item["license_assertion"] != "operator_confirms_permitted_use":
            raise CorpusError("Usage permission assertion is required")
        captured = _iso_day(item["captured_on"])
        published = _iso_day(item["published_on"], nullable=True)
        if captured > now or (published is not None and published > now):
            raise CorpusError("Document metadata date is in the future")
        if published is not None and published > captured:
            raise CorpusError("Claimed publication date is later than capture date")
        file = base / filename
        if not file.is_file() or file.is_symlink() or file.resolve().parent != base:
            raise CorpusError("Document must be a non-symlink file in corpus root")
        size = file.stat().st_size
        if not 1 <= size <= MAX_FILE_BYTES:
            raise CorpusError("Offline source exceeds 128 KiB document limit")
        payload = file.read_bytes()
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
            raise CorpusError("Offline source checksum mismatch")
        try:
            content = payload.decode("utf-8")
        except UnicodeError as exc:
            raise CorpusError("Only UTF-8 text is supported") from exc
        if "\x00" in content:
            raise CorpusError("Binary content is not permitted")
        paragraphs = _paragraphs(content)
        if not paragraphs:
            raise CorpusError("Source text contains no passages")
        for first, last, excerpt in paragraphs:
            if len(passages) >= MAX_PASSAGES:
                raise CorpusError("Corpus exceeds 200 total passages")
            title = official[source_id]
            passage_id = hashlib.sha256(
                f"{source_id}:{digest}:{first}:{last}:{excerpt}".encode("utf-8")
            ).hexdigest()[:20]
            passages.append(Passage(
                source_id=source_id, title=title["title"],
                publisher=title["publisher"], source_url=title["source_url"],
                local_filename=filename, local_sha256=digest,
                captured_on=captured.isoformat(),
                published_on=published.isoformat() if published else None,
                capture_method=item["capture_method"],
                license_assertion="operator_asserted_not_independently_verified",
                line_start=first, line_end=last, passage_id=passage_id,
                excerpt=excerpt, stale_capture=(now - captured).days > 180,
            ))
        seen_names.add(filename)
        seen_sources.add(source_id)
    return passages


def search_passages(query: str, *, root: str | Path, top_k: int = 4,
                    today: date | None = None) -> list[dict]:
    """Return literal locally checksummed paragraphs, never generated claims."""
    if not isinstance(query, str) or not query.strip() or len(query) > 500:
        raise ValueError("Query must contain 1–500 characters")
    if not 1 <= top_k <= MAX_RESULTS:
        raise ValueError("top_k must be 1–10")
    passages = load_passages(root, today=today)
    terms = tokenize(query)
    if not terms:
        return []
    scored = []
    for passage in passages:
        tokens = tokenize(passage.excerpt)
        matched = tokens & terms
        if not matched:
            continue
        score = len(matched) / len(terms)
        # Bounded deterministic, evidence-only ranking; no self-asserted relevance.
        scored.append((score, passage))
    scored.sort(key=lambda r: (-r[0], r[1].source_id, r[1].line_start, r[1].passage_id))
    return [
        {
            **asdict(passage),
            "relevance_score": round(score, 6),
            "citation": f"{passage.source_id}:{passage.local_filename}:L{passage.line_start}-L{passage.line_end}",
            "verification_level": "local_checksum_only_not_publisher_authenticated",
        }
        for score, passage in scored[:top_k]
    ]
