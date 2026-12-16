"""Compare two locally produced CICFlowMeter CSVs from the same capture.

Requires attested extractor binaries and manifests. This command is a research
audit, not an automatic raw-PCAP-compatibility certification.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from streaming.parity import ParityInputError
from streaming.reference_audit import evaluate_attested_pair


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare pinned 70-feature CICFlowMeter exports by exact flow identity"
    )
    for name in ("capture", "reference-csv", "candidate-csv",
                 "reference-binary", "candidate-binary",
                 "reference-manifest", "candidate-manifest"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--rel-tol", type=float, default=1e-5)
    parser.add_argument("--abs-tol", type=float, default=1e-5)
    parser.add_argument("--report", type=Path, help="Optional privacy-minimized JSON summary path")
    args = parser.parse_args(argv)
    try:
        result = evaluate_attested_pair(
            project_root=Path(__file__).resolve().parents[1],
            capture_path=args.capture,
            reference_csv_path=args.reference_csv,
            candidate_csv_path=args.candidate_csv,
            reference_binary_path=args.reference_binary,
            candidate_binary_path=args.candidate_binary,
            reference_manifest_path=args.reference_manifest,
            candidate_manifest_path=args.candidate_manifest,
            rel_tol=args.rel_tol,
            abs_tol=args.abs_tol,
        )
    except (OSError, ValueError, KeyError, UnicodeError) as exc:
        parser.error(str(exc))
    encoded = json.dumps(result, indent=2, sort_keys=True, allow_nan=False)
    if args.report is not None:
        args.report.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    print("RAW-PCAP INFERENCE IS STILL BLOCKED. This is not extractor certification.")
    ok = (
        result["flow_alignment_passed"]
        and result["numeric_comparison_passed"]
        and result["artifact_hashes_verified"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
