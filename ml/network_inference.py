"""Offline network-ML inference bridge for trusted THE GUARD Colab artifacts.

No real-time traffic capture, model calibration, authentication, or deployment
is provided here. Load joblib checkpoints only from a trusted source.
"""
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np


def unwrap_autoencoder_checkpoint(checkpoint: object) -> dict:
    """Accept Phase 2E raw state dictionaries and common wrapped checkpoint forms."""
    if not isinstance(checkpoint, dict):
        raise ValueError("Autoencoder checkpoint must be a state dictionary")
    for key in ("model_state_dict", "state_dict", "model_state", "model"):
        if key in checkpoint and isinstance(checkpoint[key], dict):
            return checkpoint[key]
    return checkpoint


def signed_log_preprocess(features, scaler) -> np.ndarray:
    """Exact Phase 2E preprocessing: float64 RobustScaler -> signed_log1p -> float32."""
    data = features if hasattr(scaler, "feature_names_in_") and hasattr(features, "columns") else np.asarray(features, dtype=np.float64)
    scaled = scaler.transform(data.astype(np.float64))
    result = (np.sign(scaled) * np.log1p(np.abs(scaled))).astype(np.float32)
    if not np.isfinite(result).all():
        raise ValueError("Autoencoder preprocessing produced non-finite values")
    return result


class GuardAutoencoder:
    """Factory for Phase 2E architecture. Import torch lazily."""

    @staticmethod
    def build(input_features=70):
        import torch.nn as nn

        class Network(nn.Module):
            def __init__(self):
                super().__init__()
                self.encoder = nn.Sequential(
                    nn.Linear(input_features, 64), nn.ReLU(),
                    nn.Linear(64, 32), nn.ReLU(),
                    nn.Linear(32, 16),
                )
                self.decoder = nn.Sequential(
                    nn.Linear(16, 32), nn.ReLU(),
                    nn.Linear(32, 64), nn.ReLU(),
                    nn.Linear(64, input_features),
                )

            def forward(self, x):
                return self.decoder(self.encoder(x))

        return Network()


@dataclass
class GuardNetworkEnsemble:
    feature_names: list[str]
    label_names: list[str]
    xgb_model: object
    isolation_model: object
    autoencoder: object
    autoencoder_scaler: object
    isolation_threshold: float
    autoencoder_threshold: float
    frozen_fusion: object | None = None

    def analyze(self, features) -> list[dict]:
        """Evaluate ordered feature matrix; no output is a calibrated probability."""
        import torch

        if hasattr(features, "columns"):
            if list(features.columns) != self.feature_names:
                raise ValueError("Feature names/order do not match trained model schema")
        matrix = np.asarray(features, dtype=np.float32)
        if matrix.ndim != 2 or matrix.shape[1] != len(self.feature_names):
            raise ValueError("Expected a 2-D matrix with matching feature count")
        if not np.isfinite(matrix).all():
            raise ValueError("Network inputs must be finite")
        import pandas as pd

        named = pd.DataFrame(matrix, columns=self.feature_names)
        booster_names = self.xgb_model.get_booster().feature_names if hasattr(self.xgb_model, "get_booster") else None
        classifier_input = named if booster_names is not None else matrix
        # Preserve the original float32 classifier outputs for frozen fusion.
        probabilities = np.asarray(self.xgb_model.predict_proba(classifier_input))
        if probabilities.shape != (len(matrix), len(self.label_names)) or not np.isfinite(probabilities).all():
            raise ValueError("Classifier output dimension or finiteness mismatch")
        benign_index = self.label_names.index("BENIGN")
        classes = np.argmax(probabilities, axis=1)
        attack_scores = 1 - probabilities[:, benign_index]
        if_input = named if hasattr(self.isolation_model, "feature_names_in_") else matrix
        if_scores = -np.asarray(self.isolation_model.score_samples(if_input), dtype=np.float64)
        # IMPORTANT: Phase 2E used RobustScaler then signed_log1p.
        scaled = signed_log_preprocess(named, self.autoencoder_scaler)
        self.autoencoder.eval()
        with torch.inference_mode():
            tensor = torch.from_numpy(scaled)
            reconstructed = self.autoencoder(tensor)
            ae_scores = ((tensor - reconstructed) ** 2).mean(dim=1).cpu().numpy()
        if len(if_scores) != len(matrix) or len(ae_scores) != len(matrix):
            raise ValueError("Anomaly model output length mismatch")
        if not np.isfinite(if_scores).all() or not np.isfinite(ae_scores).all():
            raise ValueError("Non-finite anomaly score detected")
        if self.frozen_fusion is not None:
            frozen = self.frozen_fusion
            if list(frozen.feature_names) != self.feature_names or list(frozen.class_names) != self.label_names:
                raise ValueError("Frozen schema differs from trained artifacts")
            risks, if_percentiles, ae_percentiles = frozen.score(attack_scores, if_scores, ae_scores)
            alerts, indices, severities = frozen.decisions(risks)
        results = [
            {
                "predicted_class": self.label_names[int(classes[i])],
                "xgboost_attack_score": float(attack_scores[i]),
                "isolation_score": float(if_scores[i]),
                "isolation_flag": bool(if_scores[i] > self.isolation_threshold),
                "autoencoder_error": float(ae_scores[i]),
                "autoencoder_flag": bool(ae_scores[i] > self.autoencoder_threshold),
                "note": "Research predictions; no production calibration or live feature extraction",
            }
            for i in range(len(matrix))
        ]
        if self.frozen_fusion is not None:
            for idx, row in enumerate(results):
                predicted = self.label_names[int(classes[idx])]
                row.update({
                    "alert": bool(alerts[idx]),
                    "risk_score": float(risks[idx]),
                    "risk_index": float(indices[idx]),
                    "severity": str(severities[idx]),
                    "reported_label": predicted if alerts[idx] and predicted != "BENIGN" else ("UNKNOWN_ANOMALY" if alerts[idx] else "NO_ALERT"),
                    "isolation_percentile": float(if_percentiles[idx]),
                    "autoencoder_percentile": float(ae_percentiles[idx]),
                    "frozen_threshold": self.frozen_fusion.threshold,
                    "fusion_weights": {"xgboost": 0.95, "autoencoder": 0.05, "isolation_forest": 0.0},
                    "configuration_sha256": self.frozen_fusion.config_sha256,
                    "note": "Frozen Phase 2G offline research fusion; not a calibrated probability or live IDS",
                })
        return results


def load_ensemble(project_root: str | Path, *, require_frozen: bool = False) -> GuardNetworkEnsemble:
    """Load only locally trusted artifacts. Does not access held-out test data."""
    import joblib
    import torch
    import xgboost as xgb

    root = Path(project_root)
    frozen = None
    if require_frozen:
        from ml.risk_engine.frozen_inference import load_frozen_network_fusion
        frozen = load_frozen_network_fusion(root)
    with (root / "configs/feature_config.json").open(encoding="utf-8") as fh:
        config = json.load(fh)
    feature_names = config["selected_features"]
    if len(feature_names) != 70 or len(set(feature_names)) != 70:
        raise ValueError("Expected 70 unique selected features")
    labels = list(joblib.load(root / "models/label_encoder.joblib").classes_)
    if len(labels) != 15 or "BENIGN" not in labels:
        raise ValueError("Expected 15 classes including BENIGN")

    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(str(root / "models/xgboost/xgboost_unweighted.ubj"))
    xgb_model.set_params(device="cpu", n_jobs=2)
    if xgb_model.n_features_in_ != len(feature_names):
        raise ValueError("XGBoost feature count mismatch")
    if xgb_model.get_booster().feature_names is not None and list(xgb_model.get_booster().feature_names) != feature_names:
        raise ValueError("XGBoost feature ordering mismatch")
    if_features = joblib.load(root / "models/anomaly_detection/isolation_forest.joblib")
    if if_features.n_features_in_ != len(feature_names):
        raise ValueError("Isolation Forest feature count mismatch")
    if hasattr(if_features, "feature_names_in_") and list(if_features.feature_names_in_) != feature_names:
        raise ValueError("Isolation Forest feature ordering mismatch")
    scaler = joblib.load(root / "models/autoencoder/autoencoder_scaler.joblib")
    if scaler.n_features_in_ != len(feature_names):
        raise ValueError("Autoencoder scaler feature count mismatch")
    if hasattr(scaler, "feature_names_in_") and list(scaler.feature_names_in_) != feature_names:
        raise ValueError("Autoencoder scaler feature ordering mismatch")
    with (root / "configs/autoencoder_preprocessing.json").open(encoding="utf-8") as fh:
        preprocessing = json.load(fh)
    if preprocessing.get("scaler") != "RobustScaler" or preprocessing.get("quantile_range") != [25, 75] or preprocessing.get("transformation") != "signed_log1p" or preprocessing.get("feature_order") != feature_names:
        raise ValueError("Autoencoder saved preprocessing does not match expected pipeline")
    model = GuardAutoencoder.build(len(feature_names))
    checkpoint = torch.load(root / "models/autoencoder/sentinel_autoencoder.pt", map_location="cpu", weights_only=True)
    model.load_state_dict(unwrap_autoencoder_checkpoint(checkpoint), strict=True)
    model.eval()
    with (root / "configs/anomaly_threshold.json").open(encoding="utf-8") as fh:
        isolation_threshold = float(json.load(fh)["threshold"])
    with (root / "configs/autoencoder_threshold.json").open(encoding="utf-8") as fh:
        autoencoder_threshold = float(json.load(fh)["threshold"])
    if frozen is not None and (tuple(feature_names) != frozen.feature_names or tuple(labels) != frozen.class_names):
        raise ValueError("Frozen feature or class order mismatch")
    return GuardNetworkEnsemble(feature_names, labels, xgb_model, if_features, model, scaler,
                                isolation_threshold, autoencoder_threshold, frozen)
