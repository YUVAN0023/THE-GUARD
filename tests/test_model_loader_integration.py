"""Integration test using GENERATED models only, never the private CICIDS test set."""
import json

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


def test_load_synthetic_ensemble_and_score(tmp_path):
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

    # Fail closed if the saved Phase 2E feature ordering contract changes.
    pre = tmp_path / filenames[1]
    config = json.loads(pre.read_text())
    config["feature_order"] = names[::-1]
    pre.write_text(json.dumps(config))
    with pytest.raises(ValueError, match="preprocessing"):
        load_ensemble(tmp_path)
