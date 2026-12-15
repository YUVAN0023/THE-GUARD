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
