"""Prepare an explicitly permitted, offline-only research source corpus.

Does not fetch, copy, execute, modify or upload source text. Creates a
manifest for ONE existing UTF-8 text document without overwriting files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import date, datetime, timezone
from pathlib import Path

from rag.offline_corpus import (
    MAX_FILE_BYTES, FILE_NAME, SOURCE_ID, CorpusError, _iso_day, load_passages,
)
from rag.retrieval import load_catalog


def prepare(root: str | Path, filename: str, *, source_id: str,
            captured_on: str, published_on: str | None,
            confirm_permitted_use: bool) -> dict:
    if not confirm_permitted_use:
        raise CorpusError("Explicit operator permission confirmation is required")
    if (not isinstance(filename, str) or not FILE_NAME.fullmatch(filename)
            or "/" in filename or "\\" in filename):
        raise CorpusError("Choose a safe .txt or .md filename in the corpus root")
    if not isinstance(source_id, str) or not SOURCE_ID.fullmatch(source_id):
        raise CorpusError("Invalid source ID")
    if source_id not in {row["source_id"] for row in load_catalog()}:
        raise CorpusError("Source ID must already exist in the curated official catalog")
    captured = _iso_day(captured_on)
    published = _iso_day(published_on, nullable=True)
    today = datetime.now(timezone.utc).date()
    if captured > today or (published is not None and published > today):
        raise CorpusError("Future source dates cannot be attested")
    if published is not None and published > captured:
        raise CorpusError("Publication date cannot be later than capture date")
    base = Path(root).expanduser().resolve()
    project_root = Path(__file__).resolve().parents[1]
    if base == project_root or project_root in base.parents:
        raise CorpusError("Private source material must remain outside the Git repository")
    if not base.is_dir():
        raise CorpusError("Source directory does not exist")
    file = base / filename
    if not file.is_file() or file.is_symlink() or file.resolve().parent != base:
        raise CorpusError("Source must be a regular non-symlink file in corpus root")
    size = file.stat().st_size
    if not 1 <= size <= MAX_FILE_BYTES:
        raise CorpusError("Document must be 1–128 KiB")
    raw = file.read_bytes()
    if b"\x00" in raw:
        raise CorpusError("Binary content cannot be indexed")
    try:
        raw.decode("utf-8")
    except UnicodeError as exc:
        raise CorpusError("Only UTF-8 text permitted") from exc
    manifest = {
        "format_version": 1,
        "documents": [{
            "source_id": source_id, "filename": filename,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "captured_on": captured.isoformat(),
            "published_on": published.isoformat() if published else None,
            "capture_method": "manual_excerpt",
            "license_assertion": "operator_confirms_permitted_use",
        }],
    }
    file_path = base / "manifest.json"
    # Refuse overwrite, even when a manifest is already present. No hidden
    # update of trusted evidence without operator review.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(file_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(manifest, output, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        passages = load_passages(base)
    except BaseException:
        file_path.unlink(missing_ok=True)
        raise
    return {
        "document": filename, "source_id": source_id,
        "sha256": manifest["documents"][0]["sha256"],
        "passages": len(passages),
        "manifest": str(file_path),
        "data_uploaded": False,
        "publisher_authenticated": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Prepare manifest for consented local evidence; no network access")
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--filename", required=True)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--captured-on", required=True, help="YYYY-MM-DD date locally saved")
    parser.add_argument("--published-on", help="YYYY-MM-DD or leave blank if unknown")
    parser.add_argument("--confirm-permitted-use", required=True, action="store_true")
    args = parser.parse_args(argv)
    try:
        result = prepare(
            args.directory, args.filename, source_id=args.source_id,
            captured_on=args.captured_on, published_on=args.published_on,
            confirm_permitted_use=args.confirm_permitted_use,
        )
    except (OSError, UnicodeError, ValueError, CorpusError) as exc:
        parser.exit(2, "Offline source preparation rejected: " + str(exc) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
