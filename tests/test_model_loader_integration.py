"""Integration test using GENERATED models only, never the private CICIDS test set."""
import json
import hashlib
from pathlib import Path

import numpy as np
import pytest

joblib = pytest.importorskip("joblib")
pd = pytest.importorskip("pandas")
pytest.importorskip("sklearn")
xgb = pytest.importorskip("xgboost")
torch = pytest.importorskip("torch")
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder, RobustScaler
XGBClassifier = xgb.XGBClassifier

from ml.network_inference import GuardAutoencoder, load_ensemble


def test_load_synthetic_ensemble_and_score(tmp_path, monkeypatch):
    """Prove all artifact interfaces can round-trip through disk."""
    rng = np.random.default_rng(43)
    names = [f"feature_{i:02}" for i in range(70)]
    # 15 classes with at least 8 training examples each.
    X = pd.DataFrame(rng.normal(size=(120, 70)).astype(np.float32), columns=names)
    encoder = LabelEncoder().fit([
        "BENIGN", "BOT", "DDOS", "DOS_GOLDENEYE", "DOS_HULK",
        "DOS_SLOWHTTPTEST", "DOS_SLOWLORIS", "FTP_BRUTE_FORCE",
        "HEARTBLEED", "INFILTRATION", "PORT_SCAN", "SSH_BRUTE_FORCE",
        "WEB_BRUTE_FORCE", "WEB_SQL_INJECTION", "WEB_XSS",
    ])
    labels = np.tile(np.arange(15, dtype=np.int64), 8)
    model = XGBClassifier(n_estimators=2, max_depth=2, n_jobs=1, tree_method="hist",
                          random_state=42, objective="multi:softprob", num_class=15)
    model.fit(X, labels)
    forest = IsolationForest(n_estimators=8, random_state=42).fit(X)
    scaler = RobustScaler(quantile_range=(25, 75)).fit(X)
    ae = GuardAutoencoder.build(70)
    filenames = [
        "configs/feature_config.json",
        "configs/autoencoder_preprocessing.json",
        "configs/autoencoder_threshold.json",
        "configs/anomaly_threshold.json",
        "models/label_encoder.joblib",
        "models/xgboost/xgboost_unweighted.ubj",
        "models/anomaly_detection/isolation_forest.joblib",
        "models/autoencoder/autoencoder_scaler.joblib",
        "models/autoencoder/sentinel_autoencoder.pt",
    ]
    for relative in filenames:
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / filenames[0]).write_text(json.dumps({"selected_features": names}))
    (tmp_path / filenames[1]).write_text(json.dumps({
        "scaler": "RobustScaler", "quantile_range": [25, 75],
        "transformation": "signed_log1p", "feature_order": names}))
    (tmp_path / filenames[2]).write_text(json.dumps({"threshold": 0.1}))
    (tmp_path / filenames[3]).write_text(json.dumps({"threshold": 0.58}))
    joblib.dump(encoder, tmp_path / filenames[4])
    model.save_model(tmp_path / filenames[5])
    joblib.dump(forest, tmp_path / filenames[6])
    joblib.dump(scaler, tmp_path / filenames[7])
    torch.save({"model_state_dict": ae.state_dict()}, tmp_path / filenames[8])

    restored = load_ensemble(tmp_path)
    result = restored.analyze(X.head(2))
    assert len(result) == 2
    assert all(r["predicted_class"] in encoder.classes_ for r in result)
    assert all(0 <= r["xgboost_attack_score"] <= 1 for r in result)
    assert all(np.isfinite(r["autoencoder_error"]) for r in result)
    assert all(np.isfinite(r["isolation_score"]) for r in result)
    with pytest.raises(ValueError, match="Feature names/order"):
        restored.analyze(X[names[::-1]].head(1))

    # Exercise the actual frozen v2 serving path with synthetic reference data.
    from ml.risk_engine import frozen_inference as frozen_module
    source = Path(__file__).resolve().parents[1] / "configs/hybrid_risk_config_v2.json"
    freeze = json.loads(source.read_text())
    freeze["features"] = names
    freeze["classes"] = list(encoder.classes_)
    ref_path = tmp_path / "metrics/hybrid_v2/normalization_references.npz"
    ref_path.parent.mkdir(parents=True)
    np.savez_compressed(ref_path,
                        **{"if": np.linspace(0.1, 0.9, 200),
                           "ae": np.linspace(0.01, 0.5, 200)})
    reference_digest = hashlib.sha256(ref_path.read_bytes()).hexdigest()
    freeze["normalization_reference_sha256"] = reference_digest
    config_path = tmp_path / "configs/hybrid_risk_config_v2.json"
    config_path.write_text(json.dumps(freeze))
    monkeypatch.setattr(frozen_module, "PHASE2G_CONFIG_SHA256",
                        hashlib.sha256(config_path.read_bytes()).hexdigest())
    monkeypatch.setattr(frozen_module, "PHASE2G_REFERENCE_SHA256", reference_digest)
    restored_frozen = load_ensemble(tmp_path, require_frozen=True)
    frozen_output = restored_frozen.analyze(X.head(3))
    assert len(frozen_output) == 3
    for detection in frozen_output:
        assert detection["configuration_sha256"]
        assert detection["reported_label"] in ["NO_ALERT", "UNKNOWN_ANOMALY"] + list(encoder.classes_)
        assert 0 <= detection["risk_index"] <= 100
        assert 0 <= detection["risk_score"] <= 1
        assert detection["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        expected = (0.95 * np.float32(detection["xgboost_attack_score"]) +
                    0.05 * detection["autoencoder_percentile"])
        assert np.isclose(detection["risk_score"], expected, atol=1e-7)
    freeze["threshold"] = 0.99
    config_path.write_text(json.dumps(freeze))
    with pytest.raises(ValueError, match="SHA-256"):
        load_ensemble(tmp_path, require_frozen=True)

    # Fail closed if the saved Phase 2E feature ordering contract changes.
    pre = tmp_path / filenames[1]
    config = json.loads(pre.read_text())
    config["feature_order"] = names[::-1]
    pre.write_text(json.dumps(config))
    with pytest.raises(ValueError, match="preprocessing"):
        load_ensemble(tmp_path)
