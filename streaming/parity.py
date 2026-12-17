"""Numerical parity audit scaffold; never authorizes raw-PCAP model scoring.

Compare 70-feature rows from a *trusted* reference extractor against the
candidate extractor on precisely the same consented capture, in the same
flow-row order. This is only one prerequisite for extractor certification.
No saved CICIDS2017 train/validation/test partition is read here.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Sequence

from ml.risk_engine.frozen_inference import verified_frozen_config_bytes


class ParityInputError(ValueError):
    pass


def frozen_feature_names(project_root: Path | str) -> list[str]:
    path = Path(project_root) / "configs/hybrid_risk_config_v2.json"
    try:
        content = verified_frozen_config_bytes(path.read_bytes())
    except ValueError as exc:
        raise ParityInputError("Frozen training feature contract hash mismatch") from exc
    items = json.loads(content)
    names = items["features"]
    if not isinstance(names, list) or len(names) != 70 or len(set(names)) != 70:
        raise ParityInputError("Invalid 70-feature frozen contract")
    return names


def _validate_flows(payload: dict, names: Sequence[str]) -> list[dict]:
    if not isinstance(payload, dict) or set(payload) != {"flows"}:
        raise ParityInputError("Provide a JSON object with exactly a 'flows' array")
    rows = payload["flows"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 1000:
        raise ParityInputError("Expected 1–1000 aligned feature rows")
    required = set(names)
    for pos, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != required:
            raise ParityInputError(f"Row {pos}: wrong feature set")
        if any(type(row[name]) not in (int, float) or not math.isfinite(row[name]) for name in names):
            raise ParityInputError(f"Row {pos}: values must be finite JSON numbers")
    return rows


def compare_feature_batches(
    reference: dict, candidate: dict, names: Sequence[str], *,
    rel_tol: float = 1e-5, abs_tol: float = 1e-5,
) -> dict:
    if (not math.isfinite(rel_tol) or not math.isfinite(abs_tol) or
            rel_tol < 0 or abs_tol < 0 or rel_tol > 1 or abs_tol > 1):
        raise ParityInputError("Invalid numerical tolerance")
    if len(names) != 70 or len(set(names)) != 70:
        raise ParityInputError("Must use exact 70-feature contract")
    baseline = _validate_flows(reference, names)
    proposed = _validate_flows(candidate, names)
    if len(baseline) != len(proposed):
        raise ParityInputError("Different row counts: manual flow alignment required")
    failures = {name: 0 for name in names}
    maximum = {name: 0.0 for name in names}
    mismatch_samples = []
    compared = 0
    for position, (expected, actual) in enumerate(zip(baseline, proposed)):
        for feature in names:
            first, second = float(expected[feature]), float(actual[feature])
            delta = abs(first - second)
            matched = math.isclose(first, second, rel_tol=rel_tol, abs_tol=abs_tol)
            if not math.isfinite(delta):
                matched = False
            if not math.isfinite(delta):
                # Two finite but opposite extreme values can overflow on subtraction.
                # Record an explicit mismatch without emitting Infinity in JSON.
                maximum[feature] = None
            elif maximum[feature] is not None:
                maximum[feature] = max(maximum[feature], delta)
            compared += 1
            if not matched:
                failures[feature] += 1
                if len(mismatch_samples) < 20:
                    mismatch_samples.append({
                        "row_index": position,
                        "feature": feature,
                        "abs_difference": delta if math.isfinite(delta) else None,
                    })
    failing = {name: count for name, count in failures.items() if count}
    return {
        "numeric_comparison_passed": not failing,
        "rows_compared": len(baseline),
        "values_compared": compared,
        "features_compared": len(names),
        "features_with_mismatches": len(failing),
        "mismatch_counts_by_feature": failing,
        "maximum_abs_difference_by_feature": maximum,
        "first_20_mismatches": mismatch_samples,
        "relative_tolerance": rel_tol,
        "absolute_tolerance": abs_tol,
        "raw_pcap_inference_authorized": False,
        "release_gate": "BLOCKED_REQUIRES_INDEPENDENT_EXTRACTOR_PARITY_AND_EXTERNAL_VALIDATION",
        "notice": (
            "A numeric rowwise match does NOT prove capture-flow alignment, "
            "session/direction compatibility, generalized extractor equivalence, "
            "or reliable model behavior on new traffic. Raw PCAP inference remains disabled."
        ),
    }
