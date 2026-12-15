"""Test the 2G fail-closed gate using synthetic frozen config/references.

These tests NEVER open CICIDS2017 test or validation parquet files.
"""
import hashlib
import json

import numpy as np
import pytest

from ml.risk_engine.phase2g_gate import Phase2GBlocked, verify_frozen_fusion


def synthetic_freeze(tmp_path):
    config_dir = tmp_path / "configs"
    ref_dir = tmp_path / "metrics" / "hybrid"
    config_dir.mkdir(parents=True)
    ref_dir.mkdir(parents=True)
    ref_path = ref_dir / "normalization_references.npz"
    np.savez_compressed(ref_path, **{"if": [0.1, 0.2, 0.3], "ae": [0.01, 0.02, 0.03]})
    config = {
        "project": "THE GUARD",
        "phase": "2F",
        "status": "frozen_validation_audit",
        "comparison_operator": ">",
        "preprocessing": "RobustScaler(25,75) -> signed_log1p -> float32",
        "normalization": "development benign empirical CDF, right side",
        "test_dataset_used": False,
        "audit_is_independent_test": False,
        "ready_for_phase_2g": True,
        "audit_budget_met": True,
        "normalization_reference_sha256": hashlib.sha256(ref_path.read_bytes()).hexdigest(),
        "validation_fingerprint": "synthetic-digest",
        "features": [f"feature_{i}" for i in range(70)],
        "target_fpr": 0.001,
        "threshold": 0.9,
        "baseline_threshold": 0.7,
        "fusion": {"kind": "weighted", "weight": 0.05, "if_share": 0.5},
        "audit_metrics": {"selected_fusion": {"FPR": 0.0005}},
    }
    path = config_dir / "hybrid_risk_config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path, ref_path, config


def test_phase2g_gate_accepts_frozen_audit(tmp_path):
    synthetic_freeze(tmp_path)
    frozen = verify_frozen_fusion(tmp_path)
    assert frozen.strategy == "weighted"
    assert len(frozen.features) == 70
    assert frozen.budget == 0.001


def test_phase2g_gate_fails_before_results_exist(tmp_path):
    with pytest.raises(Phase2GBlocked):
        verify_frozen_fusion(tmp_path)


@pytest.mark.parametrize("key,value", [
    ("ready_for_phase_2g", False),
    ("audit_budget_met", False),
    ("test_dataset_used", True),
    ("status", "draft"),
    ("target_fpr", 0),
])
def test_phase2g_gate_rejects_invalid_freeze(tmp_path, key, value):
    path, _, config = synthetic_freeze(tmp_path)
    config[key] = value
    path.write_text(json.dumps(config))
    with pytest.raises(Phase2GBlocked):
        verify_frozen_fusion(tmp_path)


def test_phase2g_gate_rejects_audit_budget_failure(tmp_path):
    path, _, config = synthetic_freeze(tmp_path)
    config["audit_metrics"]["selected_fusion"]["FPR"] = 0.005
    path.write_text(json.dumps(config))
    with pytest.raises(Phase2GBlocked):
        verify_frozen_fusion(tmp_path)


def test_phase2g_gate_rejects_changed_reference(tmp_path):
    _, ref_path, _ = synthetic_freeze(tmp_path)
    ref_path.write_bytes(b"changed")
    with pytest.raises(Phase2GBlocked):
        verify_frozen_fusion(tmp_path)
