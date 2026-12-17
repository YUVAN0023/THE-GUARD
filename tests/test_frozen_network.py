"""Frozen Phase 2G loader and scoring tests. Do not read independent test rows."""
import hashlib
import json
from pathlib import Path

import numpy as np
import pytest

from ml.risk_engine import frozen_inference as fi

ROOT = Path(__file__).resolve().parents[1]


def test_published_frozen_config_sha_matches_one_time_test():
    raw = fi.verified_frozen_config_bytes(
        (ROOT / "configs/hybrid_risk_config_v2.json").read_bytes()
    )
    assert hashlib.sha256(raw).hexdigest() == fi.PHASE2G_CONFIG_SHA256
    cfg = json.loads(raw)
    assert cfg["normalization_reference_sha256"] == fi.PHASE2G_REFERENCE_SHA256
    assert cfg["fusion"] == {"kind": "weighted", "weight": 0.05, "if_share": 0.0}
    assert cfg["test_dataset_used"] is False
    assert cfg["original_audit_was_seen"] is True


def sample_fusion():
    return fi.FrozenNetworkFusion(
        feature_names=("f0", "f1"), class_names=("BENIGN", "DDOS"),
        benign_id=0, kind="weighted", weight=0.05, if_share=0.0,
        threshold=0.17557879017252656, baseline_threshold=0.14538288116455078,
        target_fpr=0.001,
        if_reference=np.array([0.2, 0.5, 0.8]),
        ae_reference=np.array([0.1, 0.2, 0.4]),
        config_sha256="synthetic", reference_sha256="synthetic",
    )


def test_frozen_fusion_preserves_float32_and_strict_boundary():
    f = sample_fusion()
    xgb = np.array([0.0, 0.1, 0.25], dtype=np.float32)
    score, if_percentile, ae_percentile = f.score(
        xgb, np.array([0.1, 0.51, 0.9]), np.array([0.0, 0.2, 0.5])
    )
    expected_a = np.array([0, 2/3, 1])
    expected_i = np.array([0, 2/3, 1])
    np.testing.assert_array_equal(ae_percentile, expected_a)
    np.testing.assert_array_equal(if_percentile, expected_i)
    np.testing.assert_array_equal(score, .95*xgb + .05*expected_a)
    alerts, indices, severity = f.decisions(score)
    assert alerts.tolist() == [False, False, True]
    assert list(severity) == ["LOW", "MEDIUM", "HIGH"]
    assert (indices >= 0).all() and (indices <= 100).all()
    assert not f.decisions([f.threshold])[0][0], "Strict >, not >="
    with pytest.raises(ValueError, match="float32"):
        f.score(xgb.astype(np.float64), np.zeros(3), np.zeros(3))
    with pytest.raises(ValueError, match="shape"):
        f.score(xgb, np.zeros(2), np.zeros(3))
    with pytest.raises(ValueError, match="finite"):
        f.score(xgb, np.array([0.1, np.nan, 0.2]), np.zeros(3))


def test_frozen_loader_rejects_modified_config(tmp_path):
    cfgpath = tmp_path / "configs" / "hybrid_risk_config_v2.json"
    cfgpath.parent.mkdir(parents=True)
    cfgpath.write_bytes((ROOT / "configs/hybrid_risk_config_v2.json").read_bytes() + b" ")
    with pytest.raises(ValueError, match="SHA-256"):
        fi.load_frozen_network_fusion(tmp_path)


def test_frozen_loader_checks_reference_hash(monkeypatch, tmp_path):
    cfg = json.loads((ROOT / "configs/hybrid_risk_config_v2.json").read_text())
    path = tmp_path / "metrics" / "hybrid_v2" / "normalization_references.npz"
    path.parent.mkdir(parents=True)
    np.savez_compressed(path, **{"if": np.array([0.1, 0.2, 0.3] * 50),
                                 "ae": np.array([0.1, 0.2, 0.3] * 50)})
    # Check integrity even with a synthetically signed temporary config.
    cfg["normalization_reference_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    config_path = tmp_path / "configs" / "hybrid_risk_config_v2.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(cfg))
    monkeypatch.setattr(fi, "PHASE2G_CONFIG_SHA256", hashlib.sha256(config_path.read_bytes()).hexdigest())
    monkeypatch.setattr(fi, "PHASE2G_REFERENCE_SHA256", "not-the-saved-reference")
    with pytest.raises(ValueError, match="SHA-256"):
        fi.load_frozen_network_fusion(tmp_path)
    monkeypatch.setattr(fi, "PHASE2G_REFERENCE_SHA256", cfg["normalization_reference_sha256"])
    with pytest.raises(ValueError, match="reference"):
        # References are intentionally unsorted and must be refused.
        fi.load_frozen_network_fusion(tmp_path)
    np.savez_compressed(path, **{"if": np.linspace(0, 1, 150),
                                 "ae": np.linspace(0, 1, 150)})
    cfg["normalization_reference_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    config_path.write_text(json.dumps(cfg))
    monkeypatch.setattr(fi, "PHASE2G_CONFIG_SHA256", hashlib.sha256(config_path.read_bytes()).hexdigest())
    monkeypatch.setattr(fi, "PHASE2G_REFERENCE_SHA256", cfg["normalization_reference_sha256"])
    frozen = fi.load_frozen_network_fusion(tmp_path)
    assert len(frozen.feature_names) == 70
    assert frozen.threshold == 0.17557879017252656
    assert not frozen.ae_reference.flags.writeable


def test_windows_crlf_checkout_preserves_exact_pinned_config():
    """Only Git newline conversion is accepted; no edited config content."""
    from ml.risk_engine.frozen_inference import verified_frozen_config_bytes

    raw = (ROOT / "configs/hybrid_risk_config_v2.json").read_bytes()
    canonical = verified_frozen_config_bytes(raw)
    windows = canonical.replace(b"\n", b"\r\n")
    assert windows != canonical
    assert verified_frozen_config_bytes(windows) == canonical
    assert hashlib.sha256(canonical).hexdigest() == fi.PHASE2G_CONFIG_SHA256
    with pytest.raises(ValueError, match="SHA-256"):
        verified_frozen_config_bytes(windows + b" ")
    altered = windows.replace(b'"weight": 0.05', b'"weight": 0.06')
    assert altered != windows
    with pytest.raises(ValueError, match="SHA-256"):
        verified_frozen_config_bytes(altered)


def test_frozen_inventory_handles_windows_checkout_but_rejects_edits(tmp_path):
    from streaming.parity import ParityInputError, frozen_feature_names

    pinned = fi.verified_frozen_config_bytes(
        (ROOT / "configs/hybrid_risk_config_v2.json").read_bytes()
    )
    config = tmp_path / "configs" / "hybrid_risk_config_v2.json"
    config.parent.mkdir(parents=True)
    config.write_bytes(pinned.replace(b"\n", b"\r\n"))
    assert len(frozen_feature_names(tmp_path)) == 70
    config.write_bytes(config.read_bytes() + b" ")
    with pytest.raises(ParityInputError, match="hash mismatch"):
        frozen_feature_names(tmp_path)


def test_frozen_model_loader_handles_unchanged_crlf_config(monkeypatch, tmp_path):
    """Full frozen loader also uses the same strict newline-aware verification."""
    cfg = json.loads((ROOT / "configs/hybrid_risk_config_v2.json").read_text())
    ref = tmp_path / "metrics" / "hybrid_v2" / "normalization_references.npz"
    ref.parent.mkdir(parents=True)
    np.savez_compressed(ref, **{
        "if": np.linspace(0.0, 1.0, 120),
        "ae": np.linspace(0.0, 1.0, 120),
    })
    reference_sha = hashlib.sha256(ref.read_bytes()).hexdigest()
    cfg["normalization_reference_sha256"] = reference_sha
    config = tmp_path / "configs" / "hybrid_risk_config_v2.json"
    config.parent.mkdir(parents=True)
    canonical = json.dumps(cfg, indent=2).encode("utf-8")
    config.write_bytes(canonical.replace(b"\n", b"\r\n"))
    monkeypatch.setattr(fi, "PHASE2G_CONFIG_SHA256", hashlib.sha256(canonical).hexdigest())
    monkeypatch.setattr(fi, "PHASE2G_REFERENCE_SHA256", reference_sha)
    result = fi.load_frozen_network_fusion(tmp_path)
    assert result.config_sha256 == hashlib.sha256(canonical).hexdigest()
    assert result.reference_sha256 == reference_sha
    config.write_bytes(config.read_bytes().replace(b'"weight": 0.05', b'"weight": 0.07'))
    with pytest.raises(ValueError, match="SHA-256"):
        fi.load_frozen_network_fusion(tmp_path)
