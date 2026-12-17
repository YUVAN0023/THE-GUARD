"""Immutable Phase 2G model-fusion contract for local, offline research inference.

The pinned configuration and development-reference digests are taken from the
one-time independent evaluation. Refuse changed thresholds and references.
No test dataset is opened by this module.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path

import numpy as np

# Exact configuration evaluated once on the independent CICIDS2017 test set.
PHASE2G_CONFIG_SHA256 = "0398fb0674b869597fde0c2accd1f5b2e164ac2aec3421930fa71b26a6d055d4"
PHASE2G_REFERENCE_SHA256 = "f1b9ba89c1b174a7747b71b93c05aeeea60de5912c3396da6711549e837818c4"


def verified_frozen_config_bytes(raw: bytes) -> bytes:
    """Return only the exact Phase 2G file, allowing Git's CRLF checkout.

    Git for Windows can change LF to CRLF on checkout even though every JSON
    value is unchanged. The only allowed normalization is CRLF -> LF, and the
    normalized bytes MUST still hash to the independent-test pinned digest.
    This does not ignore whitespace changes or accept reserialized JSON.
    """
    if hashlib.sha256(raw).hexdigest() == PHASE2G_CONFIG_SHA256:
        return raw
    if b"\r\n" in raw:
        normalized = raw.replace(b"\r\n", b"\n")
        if hashlib.sha256(normalized).hexdigest() == PHASE2G_CONFIG_SHA256:
            return normalized
    raise ValueError("Frozen Phase 2G config SHA-256 mismatch: refusing changed settings")



@dataclass(frozen=True)
class FrozenNetworkFusion:
    feature_names: tuple[str, ...]
    class_names: tuple[str, ...]
    benign_id: int
    kind: str
    weight: float
    if_share: float
    threshold: float
    baseline_threshold: float
    target_fpr: float
    if_reference: np.ndarray
    ae_reference: np.ndarray
    config_sha256: str
    reference_sha256: str

    def score(self, xgb_attack, isolation_scores, autoencoder_errors):
        """Match Phase 2G float32 XGBoost arithmetic and right-CDF normalization."""
        xgb = np.asarray(xgb_attack)
        if xgb.dtype != np.float32:
            raise ValueError("Expected saved XGBoost float32 attack scores")
        if xgb.ndim != 1 or not np.isfinite(xgb).all() or np.any((xgb < 0) | (xgb > 1)):
            raise ValueError("Invalid XGBoost scores")
        isolation = np.asarray(isolation_scores, dtype=np.float64)
        reconstruction = np.asarray(autoencoder_errors, dtype=np.float64)
        if isolation.shape != xgb.shape or reconstruction.shape != xgb.shape:
            raise ValueError("Anomaly score shape mismatch")
        if not np.isfinite(isolation).all() or not np.isfinite(reconstruction).all():
            raise ValueError("Anomaly scores must be finite")
        i = np.searchsorted(self.if_reference, isolation, side="right") / len(self.if_reference)
        a = np.searchsorted(self.ae_reference, reconstruction, side="right") / len(self.ae_reference)
        anomaly = self.if_share * i + (1.0 - self.if_share) * a
        if self.kind == "xgb":
            risk = xgb
        elif self.kind == "weighted":
            risk = (1.0 - self.weight) * xgb + self.weight * anomaly
        elif self.kind == "max":
            risk = np.maximum(xgb, self.weight * anomaly)
        else:
            raise ValueError("Unsupported fusion")
        if not np.isfinite(risk).all() or np.any((risk < 0) | (risk > 1)):
            raise ValueError("Invalid fusion output")
        return risk, i, a

    def decisions(self, risk):
        """Notebook's strict threshold, 0-100 index and heuristic severity bands."""
        score = np.asarray(risk, dtype=np.float64)
        alert = score > self.threshold
        if 0 < self.threshold < 1:
            risk_index = np.where(
                score <= self.threshold,
                50.0 * score / self.threshold,
                50.0 + 50.0 * (score - self.threshold) / (1.0 - self.threshold),
            )
        else:
            risk_index = 100.0 * score
        risk_index = np.clip(risk_index, 0, 100)
        severity = np.where(
            ~alert,
            np.where(risk_index < 25, "LOW", "MEDIUM"),
            np.where(risk_index >= 85, "CRITICAL", "HIGH"),
        )
        return alert, risk_index, severity


def load_frozen_network_fusion(project_root: str | Path) -> FrozenNetworkFusion:
    """Load the *exact* frozen 2G configuration; never refit against test data."""
    root = Path(project_root)
    config_path = root / "configs/hybrid_risk_config_v2.json"
    reference_path = root / "metrics/hybrid_v2/normalization_references.npz"
    config_bytes = verified_frozen_config_bytes(config_path.read_bytes())
    config_sha = hashlib.sha256(config_bytes).hexdigest()
    cfg = json.loads(config_bytes.decode("utf-8"))
    required = {
        "project": "THE GUARD",
        "phase": "2F",
        "status": "frozen_after_validation_feedback",
        "calibration_protocol": "v2_full_validation_recalibration_after_failed_feedback",
        "calibration_dataset": "existing_validation_only",
        "original_audit_was_seen": True,
        "validation_used_for_threshold_selection": True,
        "audit_is_independent_test": False,
        "test_dataset_used": False,
        "ready_for_phase_2g": True,
        "audit_budget_met": False,
        "comparison_operator": ">",
        "normalization": "development benign empirical CDF, right side",
        "preprocessing": "RobustScaler(25,75) -> signed_log1p -> float32",
    }
    for name, value in required.items():
        if cfg.get(name) != value:
            raise ValueError(f"Frozen Phase 2G metadata mismatch: {name}")
    ref_bytes = reference_path.read_bytes()
    ref_sha = hashlib.sha256(ref_bytes).hexdigest()
    if ref_sha != PHASE2G_REFERENCE_SHA256 or cfg["normalization_reference_sha256"] != ref_sha:
        raise ValueError("Frozen Phase 2G normalization reference SHA-256 mismatch")
    with np.load(reference_path, allow_pickle=False) as values:
        if set(values.files) != {"if", "ae"}:
            raise ValueError("Unexpected normalization reference names")
        references = {key: np.array(values[key], dtype=np.float64) for key in ("if", "ae")}
    for name, arr in references.items():
        if arr.ndim != 1 or len(arr) < 100 or not np.isfinite(arr).all() or np.any(np.diff(arr) < 0):
            raise ValueError(f"Invalid {name} development-benign reference")
        arr.flags.writeable = False

    names = tuple(cfg["features"])
    classes = tuple(cfg["classes"])
    fusion = cfg["fusion"]
    numeric = [cfg["target_fpr"], cfg["calibration_fpr_target"], cfg["threshold"],
               cfg["baseline_threshold"], fusion["weight"], fusion["if_share"]]
    if len(names) != 70 or len(set(names)) != 70 or len(classes) != 15:
        raise ValueError("Frozen network schema mismatch")
    if "BENIGN" not in classes or classes.index("BENIGN") != cfg["benign_id"]:
        raise ValueError("Benign label encoding changed")
    if not all(math.isfinite(float(v)) for v in numeric):
        raise ValueError("Non-finite frozen settings")
    if not (0 < cfg["calibration_fpr_target"] < cfg["target_fpr"] < 1):
        raise ValueError("Invalid frozen FPR budget")
    if not (0 < cfg["threshold"] < 1 and 0 < cfg["baseline_threshold"] < 1):
        raise ValueError("Invalid frozen thresholds")
    if fusion != {"kind": "weighted", "weight": 0.05, "if_share": 0.0}:
        raise ValueError("Unexpected evaluated fusion weights")
    if cfg["calibration_metrics"]["selected_fusion"]["FPR"] > cfg["calibration_fpr_target"]:
        raise ValueError("Frozen calibration budget was not met")
    return FrozenNetworkFusion(
        names, classes, cfg["benign_id"], fusion["kind"], fusion["weight"],
        fusion["if_share"], cfg["threshold"], cfg["baseline_threshold"],
        cfg["target_fpr"], references["if"], references["ae"], config_sha, ref_sha,
    )
