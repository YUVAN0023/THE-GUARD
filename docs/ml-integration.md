# THE GUARD — Frozen Phase 2G offline model integration

The backend now supports the **actual frozen Phase 2G research fusion** when the model
assets are explicitly configured. Without a local model bundle it continues to
serve the existing non-ML research dashboard; no model outputs are fabricated.

## What has been evaluated

- Dataset: CICIDS2017, 374,513 untouched test flows in the one-time Phase 2G evaluation.
- Final selected fusion: **95% XGBoost + 5% Autoencoder + 0% Isolation Forest**.
- Frozen strict threshold: `risk > 0.17557879017252656`.
- Observed independent-test FPR: **0.0811%**, below the 0.1% research target.
- Attack recall: **99.9812%** (63,742/63,754). Calibrated XGBoost alone had
  the same attack recall but **one additional false positive**.
- For full metrics, limitations and provenance see
  [Phase 2G final report](phase2g-independent-evaluation.md).

These are **offline benchmark** results, not zero-day, production or modern
financial-network validation. The earlier validation audit was seen and
prompted recalibration; only the subsequent independent test is the final
unbiased measurement. Do not retune based on this test.

## Trusted local model directory

Model assets belong in a directory **outside your Git repository**, referenced
by `GUARD_MODEL_ROOT`. Required layout:

```text
THE_GUARD_FROZEN/
  configs/
    feature_config.json
    autoencoder_preprocessing.json
    anomaly_threshold.json
    autoencoder_threshold.json
    hybrid_risk_config_v2.json
  metrics/hybrid_v2/
    normalization_references.npz
  models/
    label_encoder.joblib
    xgboost/xgboost_unweighted.ubj
    anomaly_detection/isolation_forest.joblib
    autoencoder/autoencoder_scaler.joblib
    autoencoder/sentinel_autoencoder.pt
```

**No CICIDS test or training data is required to run inference.**

The loader enforces the original 70 ordered features, class order, 15 labels,
Phase 2E RobustScaler(25,75) → signed_log1p → float32 preprocessing and
the exact **frozen** model configuration.

The project pins the evaluated config SHA-256:
`0398fb0674b869597fde0c2accd1f5b2e164ac2aec3421930fa71b26a6d055d4`.

The benign normalization array SHA-256 is:
`f1b9ba89c1b174a7747b71b93c05aeeea60de5912c3396da6711549e837818c4`.

If these are changed, the model service fails closed instead of silently
using different model settings. **Only load joblib checkpoints you trust**
because deserializing them can execute code.

## Windows PowerShell quick start (from your project root)

```powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main

# In an existing .venv; install model dependencies once.
.\.venv\Scripts\python.exe -m pip install -r requirements-model.txt

# Extract the private frozen model bundle first into the folder below.
# The directory must directly contain configs/, metrics/ and models/.
$env:GUARD_MODEL_ROOT = "C:\Users\Administrator\Models\THE_GUARD_FROZEN"

# Generate a temporary LOCAL development key. Never commit or publish it.
$keyBytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($keyBytes)
$env:GUARD_DEMO_API_KEY = ([BitConverter]::ToString($keyBytes)).Replace("-", "").ToLower()
Write-Host "Paste this key into the Network Analysis page:" $env:GUARD_DEMO_API_KEY

.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Before starting the server, you can optionally smoke-test the original trusted
checkpoints in the same terminal:

```powershell
.\.venv\Scripts\python.exe -m scripts.verify_frozen_model_bundle $env:GUARD_MODEL_ROOT
```

This validates artifact digests and executes the models on a **synthetic zero
row** (not meaningful traffic). The command does not open the test dataset.

Open <http://127.0.0.1:8000/#network>. Enter the same local key, click
**Check model & schema**, then upload/paste a JSON file with 1–10 records
containing all 70 named features.

A blank JSON **schema template** is downloadable from the interface. Its zeros
are placeholders, **not representative traffic** and are not evidence of
detection accuracy. A real input must come from a separate, trusted
flow-feature extraction process; raw PCAP files are not supported.

The key remains in the browser password input for that page; the interface
does not put it in URLs or persistent browser storage. The demo key is **not**
a production identity/authentication system. Run on localhost only.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Web service liveness, not model health |
| GET | `/readiness` | Whether local model variables are configured (not artifact verification) |
| GET | `/api/v1/network/schema` | Key-protected ordered 70-feature schema and config fingerprint |
| POST | `/api/v1/network/analyze` | Key-protected frozen predictions, at most 10 feature-extracted flows |

Use header `X-Guard-Demo-Key: <local-key>` for both network endpoints.
Example request shape:

```json
{"flows":[{"Destination Port":443,"Flow Duration":1200}]}
```

This abbreviated example is **not a valid flow**: all 70 configured features
must be present with finite numeric values. Missing/extra keys or nonfinite
values are rejected. The response includes XGBoost class/attack score,
Isolation Forest score and percentile, Autoencoder error and percentile,
frozen fusion raw score, strict alert, reported label, heuristic risk index,
severity and configuration fingerprint.

The 0–100 risk index is **not** a calibrated compromise probability.

## Validation performed / next checks

- Real saved model checkpoints were loaded for a CPU synthetic-flow smoke test.
- The frozen fusion reproduced **every stored validation fusion score exactly**
  (374,512 development/validation flows, maximum numerical difference **0**).
- The GitHub CPU integration job builds synthetic 15-class models and checks
  artifact loading, scoring, feature order and tamper rejection.
- No independent-test rows are read by the model-serving layer or CI.
- **Still required**: measured end-to-end latency on the user's hardware, a
  trusted network feature extractor, durable incident/alert persistence,
  rate limiting, real authentication, security testing and temporal/external
  datasets. The development Docker image does not bundle trained models
  or install the optional model runtime dependencies.
