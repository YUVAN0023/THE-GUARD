"""Validate a locally trusted THE GUARD model bundle without touching test data.

Usage:
  python -m scripts.verify_frozen_model_bundle /path/to/THE_GUARD_FROZEN

This is a *runtime smoke test*. A synthetic all-zero feature row is not an
accuracy, robustness, or real-world performance evaluation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np


def main() -> int:
    parser = argparse.ArgumentParser(description="Check trusted frozen Phase 2G artifacts locally")
    parser.add_argument("model_root", type=Path, help="Directory containing configs/, metrics/, models/")
    parser.add_argument("--write-template", type=Path, help="Save empty 70-feature JSON template (not real traffic)")
    args = parser.parse_args()

    from ml.network_inference import load_ensemble

    ensemble = load_ensemble(args.model_root, require_frozen=True)
    frozen = ensemble.frozen_fusion
    print("FROZEN CONFIG VERIFIED:", frozen.config_sha256)
    print("NORMALIZATION REFERENCE VERIFIED:", frozen.reference_sha256)
    print("FEATURES:", len(ensemble.feature_names), "| LABELS:", len(ensemble.label_names))
    if args.write_template is not None:
        data = {"flows": [dict.fromkeys(ensemble.feature_names, 0.0)]}
        args.write_template.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print("BLANK TEMPLATE SAVED:", args.write_template, "(zero values are not real traffic)")

    # Use a synthetic row to check code, checkpoint, scaler and inference wiring.
    zeros = np.zeros((1, len(ensemble.feature_names)), dtype=np.float32)
    output = ensemble.analyze(zeros)
    assert len(output) == 1 and "risk_score" in output[0] and "alert" in output[0]
    assert np.isfinite(output[0]["risk_score"])
    assert output[0]["configuration_sha256"] == frozen.config_sha256
    print("MODEL RUNTIME SMOKE TEST PASSED (synthetic zero feature row)")
    print("NOT AN ACCURACY OR PRODUCTION-READINESS TEST")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
