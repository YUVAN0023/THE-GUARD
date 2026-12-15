# THE GUARD — Phase 2F → Phase 2G handoff

## Status

**Phase 2F is implementation-ready, but the saved 374,512-row validation score
reproduction has not yet been executed to completion.** The independent test
partition remains untouched. Phase 2G is prepared but MUST NOT be run until
the frozen Phase 2F audit gate passes.

## Original source artifacts reviewed

- Google Drive: `THE_GUARD/notebooks/07_THE_GUARD_Autoencoder.ipynb`
- Google Drive: `THE_GUARD/notebooks/08_THE_GUARD_Hybrid_Risk_Engine.ipynb`
- `configs/feature_config.json` and `configs/autoencoder_preprocessing.json`
- Trained XGBoost, Isolation Forest, PyTorch Autoencoder, scaler and label encoder
- Saved Phase 2E validation anomaly score file

The original Phase 2E notebook applies `RobustScaler(quantile_range=(25,75))`,
then `signed_log1p` in float64 and finally casts to float32. It uses the
canonical 70-feature order and a benign-only scaler fit.

## Verified checks

Locally, original persisted models loaded and produced finite predictions on
synthetic 70-feature inputs. The 15-class label encoder, 70-feature order,
AE checkpoint tensor shapes, saved preprocessing configuration and saved AE
validation-score file shape were checked. **These are contract checks, not
a validation score agreement run or an evaluation of model effectiveness.**

## Remaining Phase 2F execution

1. Open `notebooks/08_THE_GUARD_Phase_2F_VALIDATION_READY.ipynb` in Colab.
2. Mount Google Drive. The notebook references `/content/drive/MyDrive/THE_GUARD`.
3. Run cells in order, stopping if any assertion fails.
4. **Cell 25:** compare regenerated Isolation Forest and Autoencoder scores
   elementwise against Phase 2D and 2E saved outputs. Do not bypass mismatch.
5. Split validation into 60% fusion development and 40% fusion audit, with
   stratification. Do not select hyperparameters on the audit split.
6. Search candidate fusions on development only under the predefined budget.
7. Evaluate the frozen selection on audit; report both the classifier and
   budget-matched classifier baselines.
8. Export `configs/hybrid_risk_config.json` and frozen development-benign
   normalization references to `metrics/hybrid/normalization_references.npz`.
9. The config's `ready_for_phase_2g` is **true only if the selected frozen
   strategy meets the audit FPR budget**. If false, Phase 2G is blocked.
   Revisit the research design; do not tune on the audit as a workaround.

## Phase 2G gate and outputs

The prepared `notebooks/09_THE_GUARD_Independent_Test_PREPARED.ipynb`
first checks the frozen config, audit FPR and normalization-reference SHA256,
**before any code reads `test.parquet`**.

Once authorized, it loads test data exactly once and evaluates:
- Original XGBoost multiclass decision mapped to attack/benign.
- Threshold-optimized classifier with a *development-selected* threshold.
- Frozen hybrid fusion using original anomaly scalers and *development-fit*
  benign reference distributions.

It exports test metrics, class-level alert rates and provenance to
`metrics/phase_2g/`. It must not train, refit, update candidate weights,
change thresholds or select a superior test-time candidate.

## Important caveats

- The audit is a subset of validation; earlier training choices have used
  validation metrics. The final untouched test is necessary for independent
  measurement.
- The FPR target is an engineering research constraint, not guaranteed
  operational performance.
- A 0–100 risk index is **not** a calibrated probability.
- Joblib artifacts must only be loaded from trusted sources.
- Changes after seeing test results require new training/development splits
  and a **new independent final test** for an unbiased final claim.
- Local score validation could not complete without a Parquet reader in the
  available non-Colab environment; do not claim Phase 2F is finished.

## December 2026 — Phase 2F recalibration v2 (separate artifact)

The original 2F run reproduced all saved model scores but **failed** the 0.1%
false-positive budget on the 40% validation feedback split:

- Frozen selected fusion: weighted, XGBoost 95%, Autoencoder 5%, IF 0%.
- Original feedback: 131 FP among 124,304 benign samples, FPR ~0.1054%.
- Original classifier: 48 FP and 30 FN; original selected fusion: 131 FP and
  3 FN. **The original failed run remains the official history.**

The new `notebooks/08_THE_GUARD_Recalibration_v2.ipynb` is a **deliberate
post-feedback development revision**, not a fresh held-out experiment. It:

1. Does **not** read the independent `test.parquet` partition.
2. Verifies the previous failed config, validation row fingerprint,
   original score arrays and saved normalization reference hash.
3. Retains the **same fusion type and weights**, so model selection is not
   repeated against prior feedback.
4. Selects a new threshold on **the entire existing validation partition**
   with a stricter **0.08% calibration FPR**, while retaining a **0.1%
   research target**. This margin was chosen after seeing the failed audit,
   so there is no new independent validation claim.
5. Saves **versioned outputs**, without overwriting v1:
   `configs/hybrid_risk_config_v2.json` and
   `metrics/hybrid_v2/normalization_references.npz`.
6. Records that the earlier audit was seen and validation used for threshold
   selection. All v2 validation measurements are *development metrics*.

The matching independent `notebooks/09_THE_GUARD_Independent_Test_v2.ipynb`
checks this versioned freeze, target calibration, metadata and normalized
reference fingerprint before reading `test.parquet`. It must be run **once,
after 2F v2 has fully completed**. If the final independent test FPR exceeds
0.1%, report that failure; never use test results to change thresholds.

### Running the revision

Open the **new** 08 v2 notebook in Google Colab and select Runtime → Run all.
Do not rerun 00–07; this notebook uses prior validated model and score
artifacts. Check the final output for `READY FOR ONE INDEPENDENT TEST: True`.
This is an approval to run a genuine independent evaluation, **not a
guarantee of test performance**.

The original 08 Phase 2F notebook and original 09 Phase 2G notebook remain in
the repository as historical, fail-closed artifacts. Use the matching v2
pair; do not mix configs from different revisions.
