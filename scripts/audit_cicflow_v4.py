"""Diagnose CICIDS2017 historical CSV vs pinned V4 extractor CSV safely.

Does NOT assume either file came from same PCAP; produces *only schema*
evidence. For an optional research-level 69-feature numerical comparison,
pass --same-capture-pair, with bounded <=4 MiB per input, and record your
separate capture provenance. Nothing feeds the model or SOC.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from streaming.cicflow_compatibility import (
    PINNED_V4_COMMIT, compare_layouts, compare_same_capture_v4, inspect_csv_schema,
)
from streaming.parity import ParityInputError


def _hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CICFlowMeter V4 layout audit; ML is always BLOCKED")
    parser.add_argument("--reference", type=Path, required=True,
                        help="Original historical CICIDS2017 CSV (can be large)")
    parser.add_argument("--candidate", type=Path, required=True,
                        help="Pinned V4 Flow.csv")
    parser.add_argument("--reference-sha256", help="Optional verified original CSV SHA-256")
    parser.add_argument("--candidate-commit", default=PINNED_V4_COMMIT)
    parser.add_argument("--sample-rows", type=int, default=200)
    parser.add_argument("--same-capture-pair", action="store_true",
                        help="Opt into bounded 69-shared-feature comparison ONLY if both CSVs came from same capture")
    parser.add_argument("--report", type=Path, help="Privacy-minimized report file, not source CSV")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parents[1]
    try:
        if args.candidate_commit.lower() != PINNED_V4_COMMIT:
            raise ParityInputError("Unreviewed V4 source commit; cannot use pinned mapping")
        if args.reference_sha256:
            if len(args.reference_sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in args.reference_sha256):
                raise ParityInputError("Reference SHA-256 must be exactly 64 hex digits")
            if _hash(args.reference) != args.reference_sha256.lower():
                raise ParityInputError("Historical CSV SHA-256 mismatch")
        baseline = inspect_csv_schema(args.reference, root, sample_rows=args.sample_rows)
        candidate = inspect_csv_schema(args.candidate, root, sample_rows=args.sample_rows)
        summary = {
            "source_commit": PINNED_V4_COMMIT,
            "source_version": "CICFlowMeter V4 candidate; NOT historical CICIDS2017 extractor",
            "reference": baseline,
            "candidate": candidate,
            "layout_comparison": compare_layouts(baseline, candidate),
            "same_capture_verified": False,
            "raw_pcap_inference_authorized": False,
        }
        if args.same_capture_pair:
            if args.reference.stat().st_size > 4 * 1024 * 1024 or args.candidate.stat().st_size > 4 * 1024 * 1024:
                raise ParityInputError("Numerical audit requires small <=4 MiB aligned CSV subsets")
            summary["research_69_feature_audit"] = compare_same_capture_v4(
                args.reference.read_bytes(), args.candidate.read_bytes(), root
            )
        output = json.dumps(summary, indent=2, allow_nan=False) + "\\n"
        if args.report:
            args.report.write_text(output, encoding="utf-8")
        print(output)
        # A successful exit means exactly the *expected structural gap*:
        # original 70 named features vs pinned V4's 69, with the historical
        # duplicate absent. It never means numeric/model compatibility.
        layout_expected = (
            baseline["full_70_feature_schema_present"]
            and baseline["sampled_invalid_numeric_cells"] == 0
            and baseline["sampled_malformed_width_rows"] == 0
            and candidate["missing_frozen_features"] == ["Fwd Header Length.1"]
            and candidate["feature_columns_mapped"] == 69
            and not candidate["ambiguous_columns"]
            and candidate["sampled_invalid_numeric_cells"] == 0
            and candidate["sampled_malformed_width_rows"] == 0
        )
        return 0 if layout_expected else 1
    except (OSError, ValueError, UnicodeError) as exc:
        parser.error(str(exc))
    return 2
