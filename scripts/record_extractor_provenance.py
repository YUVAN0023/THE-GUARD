"""Prepare a local CICFlowMeter extraction provenance manifest.

This hashes actual capture/CSV/extractor binary bytes but DOES NOT run the
extractor, infer its source version, or certify its results. Operators must
supply the version and pinned source commit explicitly.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from streaming.reference_audit import MAX_BINARY, MAX_CAPTURE, MAX_CSV_BYTES, digest_file


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate auditable local extractor provenance")
    parser.add_argument("--role", choices=["reference", "candidate"], required=True)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--source-repository", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--version-claim", required=True)
    parser.add_argument("--runtime", required=True, help="OS, Java/runtime and extraction settings")
    parser.add_argument("--flow-timeout-us", type=int, required=True)
    parser.add_argument("--activity-timeout-us", type=int, required=True)
    parser.add_argument("--independent-run", action="store_true",
                        help="Self-declare a separately executed extraction (not proof)")
    parser.add_argument("--notes", default="")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{40}", args.source_commit):
        parser.error("Source commit must be a full 40-hex Git SHA, not a branch name")
    if not args.source_repository.startswith("https://github.com/"):
        parser.error("A documented HTTPS GitHub source URL is required")
    if not 0 < args.flow_timeout_us < 10**10 or not 0 < args.activity_timeout_us < 10**10:
        parser.error("Timeouts must be positive microseconds")
    if len(args.notes) > 500:
        parser.error("Notes must be <= 500 characters")
    manifest = {
        "manifest_version": 1,
        "role": args.role,
        "capture_sha256": digest_file(args.capture, limit=MAX_CAPTURE),
        "csv_sha256": digest_file(args.csv, limit=MAX_CSV_BYTES),
        "binary_sha256": digest_file(args.binary, limit=MAX_BINARY),
        "source_commit": args.source_commit,
        "source_repository": args.source_repository,
        "extractor_version_claim": args.version_claim,
        "runtime_environment": args.runtime,
        "flow_timeout_microseconds": args.flow_timeout_us,
        "activity_timeout_microseconds": args.activity_timeout_us,
        "reference_run_is_independent": bool(args.independent_run),
        "notes": args.notes,
    }
    args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Local artifact hashes written to", args.output)
    print("Manifest declares provenance; it does NOT certify extractor compatibility.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
