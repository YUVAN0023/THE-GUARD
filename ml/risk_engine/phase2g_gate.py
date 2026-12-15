"""Fail-closed gate before independent Phase 2G testing.

This module reads ONLY the frozen Phase 2F config and its development-benign
normalization reference. It intentionally has no access to test data.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path


class Phase2GBlocked(RuntimeError):
    """Raised when frozen validation artifacts are absent or unapproved."""


@dataclass(frozen=True)
class FrozenFusion:
    config_path: Path
    reference_path: Path
    config_sha256: str
    reference_sha256: str
    threshold: float
    baseline_threshold: float
    budget: float
    strategy: str
    weight: float
    if_share: float
    features: tuple[str, ...]


def verify_frozen_fusion(project_root: str | Path) -> FrozenFusion:
    """Check 2F gate without opening train, validation, or test Parquet files.

    Raises Phase2GBlocked for missing, inconsistent, or nonapproved outputs.
    This is an evaluation protocol gate, not an anti-tampering security boundary.
    """
    root = Path(project_root)
    config_path = root / "configs" / "hybrid_risk_config.json"
    reference_path = root / "metrics" / "hybrid" / "normalization_references.npz"
    if not config_path.is_file() or not reference_path.is_file():
        raise Phase2GBlocked("Phase 2F frozen config/references missing; test stays unopened")
    config_bytes = config_path.read_bytes()
    try:
        config = json.loads(config_bytes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise Phase2GBlocked("Malformed Phase 2F config") from exc
    for key, expected in (
        ("project", "THE GUARD"),
        ("phase", "2F"),
        ("status", "frozen_validation_audit"),
        ("comparison_operator", ">"),
        ("preprocessing", "RobustScaler(25,75) -> signed_log1p -> float32"),
        ("normalization", "development benign empirical CDF, right side"),
        ("test_dataset_used", False),
        ("audit_is_independent_test", False),
        ("ready_for_phase_2g", True),
        ("audit_budget_met", True),
    ):
        if config.get(key) != expected:
            raise Phase2GBlocked(f"Phase 2F gate rejected: {key}")
    try:
        sha = hashlib.sha256(reference_path.read_bytes()).hexdigest()
        if sha != config["normalization_reference_sha256"]:
            raise Phase2GBlocked("Development reference fingerprint mismatch")
        features = tuple(config["features"])
        budget = float(config["target_fpr"])
        threshold = float(config["threshold"])
        baseline = float(config["baseline_threshold"])
        strategy = config["fusion"]["kind"]
        weight = float(config["fusion"]["weight"])
        share = float(config["fusion"]["if_share"])
        audit_fpr = float(config["audit_metrics"]["selected_fusion"]["FPR"])
        if len(features) != 70 or len(set(features)) != 70:
            raise Phase2GBlocked("Canonical 70-feature contract missing")
        if strategy not in ("xgb", "weighted", "max"):
            raise Phase2GBlocked("Unknown frozen fusion strategy")
        if not all(math.isfinite(n) for n in (budget, threshold, baseline, weight, share, audit_fpr)):
            raise Phase2GBlocked("Non-finite fusion parameters")
        if not 0 < budget < 1 or not 0 <= threshold <= 1 or not 0 <= baseline <= 1:
            raise Phase2GBlocked("Invalid frozen threshold or FPR budget")
        if not 0 <= weight <= 1 or not 0 <= share <= 1:
            raise Phase2GBlocked("Invalid frozen fusion weights")
        if audit_fpr > budget:
            raise Phase2GBlocked("Validation audit FPR budget not met")
        if not config.get("validation_fingerprint"):
            raise Phase2GBlocked("Missing validation row-order fingerprint")
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise Phase2GBlocked("Incomplete Phase 2F freeze information") from exc
    return FrozenFusion(
        config_path=config_path, reference_path=reference_path,
        config_sha256=hashlib.sha256(config_bytes).hexdigest(),
        reference_sha256=sha,
        threshold=threshold, baseline_threshold=baseline, budget=budget,
        strategy=strategy, weight=weight, if_share=share, features=features,
    )
