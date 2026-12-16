"""Offline 70-feature parity comparison scaffold; NOT automatic validation.

Usage:
 python -m scripts.audit_feature_parity --reference reference.json --candidate candidate.json

Use separately generated reference/candidate feature JSON from the SAME
consented capture, with manually verified one-to-one flow row ordering.
Never use the already-consumed Phase 2G independent test partition to
approve a revised extractor.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from streaming.parity import ParityInputError, compare_feature_batches, frozen_feature_names

MAX_JSON_BYTES = 4 * 1024 * 1024


def load_bounded_json(path: Path):
    with path.open("rb") as fh:
        data = fh.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise ParityInputError(f"Feature file too large: {path.name}")
    return json.loads(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Numerical feature comparison only, no ML scoring")
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--abs-tol", type=float, default=1e-5)
    parser.add_argument("--rel-tol", type=float, default=1e-5)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        features = frozen_feature_names(root)
        comparison = compare_feature_batches(
            load_bounded_json(args.reference), load_bounded_json(args.candidate),
            features, abs_tol=args.abs_tol, rel_tol=args.rel_tol,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps(comparison, indent=2, allow_nan=False))
    return 0 if comparison["numeric_comparison_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
