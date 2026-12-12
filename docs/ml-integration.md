# THE GUARD — network ML integration contract

This document describes what the repository **does and does not** integrate.

## Status

- XGBoost, Isolation Forest and PyTorch Autoencoder loaders exist in `ml/network_inference.py`.
- Training artifacts are stored separately in the user's Google Drive under `THE_GUARD`.
- The API feature endpoint `POST /api/v1/network/analyze` is disabled until both `GUARD_MODEL_ROOT` and `GUARD_DEMO_API_KEY` are explicitly configured.
- This is *not yet* streaming flow processing, supervised fusion calibration, 2G testing or a production-ready IDS.

## Trusted artifact layout

The configured model root must contain:

```text
configs/
  feature_config.json
  autoencoder_preprocessing.json
  anomaly_threshold.json
  autoencoder_threshold.json
models/
  label_encoder.joblib
  xgboost/xgboost_unweighted.ubj
  anomaly_detection/isolation_forest.joblib
  autoencoder/autoencoder_scaler.joblib
  autoencoder/sentinel_autoencoder.pt
```

The loader validates the **ordered 70-feature schema** and the **15-class label encoder**, and verifies that the Phase 2E preprocessing contract specifies `RobustScaler(25,75)` and `signed_log1p`. It accepts both raw PyTorch state dictionaries and common wrapped checkpoint dictionaries.

**Trusted inputs only:** `joblib.load` may execute arbitrary code while deserializing and should never be used on untrusted artifacts.

## Local demo

```bash
python -m pip install -r requirements-api.txt
python -m pip install -r requirements-model.txt
# Set these environment variables in your shell; never commit actual secrets:
# GUARD_MODEL_ROOT=/absolute/path/to/THE_GUARD
# GUARD_DEMO_API_KEY=<long-random-local-development-key>
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

The endpoint accepts up to 10 already-extracted flows per request, as dictionaries whose 70 names exactly match the feature config. It returns the top predicted class, XGBoost benign-complement score, IF score/flag and AE error/flag. **There is no raw packet ingestion or flow extraction.**

The demo key is only an experimental control and is **not** suitable public-facing authentication or rate limiting.

## Reproducibility and validation gates

1. Run the corrected Phase 2F Colab notebook from the beginning. **Cell 25 must confirm row-aligned reconstruction of all saved anomaly scores.** Never disable that assertion just to proceed.
2. Complete candidate selection on the development split; report frozen performance on the validation audit split and record the chosen configuration.
3. Only then run Phase 2G once on the independent test partition. Test data must not be used to tune thresholds or pick fusion schemes.
4. Integrate the frozen configuration and benign normalization reference into the API. At present the API shows individual model evidence, **not** the Phase 2F selected hybrid alert.
5. Validate the same sample through the Colab notebook and local inference and compare all model outputs with tolerances.
6. Add dataset drift, latency, security, calibration and explainability checks before claiming real-world performance.

## Automated integration checks

`tests/test_model_loader_integration.py` builds a **synthetic** 15-class XGBoost model, named-feature Isolation Forest, RobustScaler and Autoencoder. It writes all artifacts into a temporary directory, loads them through the production loader and tests inference and feature-order rejection. It **does not** use CICIDS2017 or verify saved Colab checkpoint compatibility on the real model, which remains a separate gate.

The GitHub Actions `model-integration` job runs on CPU. It is not a GPU benchmark.

## Operational risk scores

Phase 2F fusion scores must be explicitly distinguished from probabilities. Thresholds learned on the validation development set must remain frozen when evaluating audit/test. Preserve model and scaler paths with original historical names until readers are migrated; rebranding is not a reason to retrain or rename checkpoint files.
