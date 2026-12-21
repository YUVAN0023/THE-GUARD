# THE GUARD Phase 4B — CICFlowMeter compatibility research

**Status: mapping, provenance, and validation tools implemented; raw-PCAP-to-model inference is STILL BLOCKED.**
No trusted independently generated, flow-aligned reference PCAP/CSV pair has
been supplied or verified. Tests use explicitly **synthetic** fixtures.
This work does not alter trained model weights, its frozen 70-feature order,
the independently evaluated 2G threshold, or the SOC alert logic.

## Research findings and source evidence

- The [University of New Brunswick CICIDS2017 dataset page](https://www.unb.ca/cic/datasets/ids-2017.html)
  confirms that CICFlowMeter generated bidirectional flow statistics from
  dataset PCAPs, yielding more than 80 extracted attributes. This does not
  establish the exact Git commit or binary that generated our 2017 CSVs.
- [CICFlowMeter Java FlowFeature.java](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/FlowFeature.java)
  documents current output feature names. These differ from historical
  CICIDS2017 column labels such as `Destination Port` vs `Dst Port`,
  `CWE Flag Count` vs `CWR Flag Count`, and packet-length naming.
- [BasicFlow.java](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java)
  is needed to inspect the actual calculations. It uses transport packet
  payload/header statistics, IATs and active/idle windows; **do not** equate
  an IPv4 total length with a CICFlowMeter payload length.
- The frozen model requires both `Fwd Header Length` and
  `Fwd Header Length.1`, matching the historic duplicated column. The
  Java source explicitly outputs a duplicate in BasicFlow, while the current
  FlowFeature enum comments that the duplicate header was removed. That
  header/payload inconsistency is precisely why the importer insists on
  **two physical columns** and refuses to synthesize one. A CSV without an
  unambiguous mapping must be diagnosed from its generator source, not
  silently reinterpreted.
- The independent [Engelen, Rimmer & Joosen (2021)](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html)
  CICIDS2017 study documents historic flow termination/flag-count bugs and
  offers a **fixed, regenerated** CICFlowMeter/data variant. Their
  [technical notes](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html)
  discuss original 120-second flow termination, FIN behavior, direction
  carryover, and TCP flag issues. The fixed variant is valuable for
  comparison, but **must not be presumed identical** to the old training
  features.

**Version caveat:** The upstream repository currently advertises CICFlowMeter
V4, but that **does not identify** the exact historical extraction binary
used to construct our CICIDS2017 training data. We must record the original
data provenance and compare empirical feature values before claiming parity.

## Frozen 70-feature inventory and numerical-unit risks

Run `python -m scripts.show_feature_inventory --output feature_inventory.json`
to obtain a JSON catalog in the frozen column order. It contains all 70 names,
reviewed Java column aliases, broad units, and version-sensitive warnings;
all features remain `semantic_parity_status: UNVERIFIED`.

| Family | Frozen fields and primary compatibility risks |
|---|---|
| Endpoint/duration (2) | `Destination Port`, `Flow Duration`; flow direction and microsecond timeout boundaries |
| Packet counts and totals (4) | Forward/backward count and length totals; payload-vs-wire-length definitions |
| Directional packet lengths (8) | Fwd/Bwd Max, Min, Mean, Std; empty-direction and population/sample statistics |
| Flow and directional rates (4) | `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`; zero duration and rate denominator |
| Inter-arrival timing (14) | Flow IAT Mean/Std/Max/Min and forward/backward IAT Total/Mean/Std/Max/Min; timestamp ordering/precision |
| Header and directional flags (5) | Fwd PSH/URG, Fwd/Bwd Header Length, duplicated `Fwd Header Length.1`; TCP header widths and historic defects |
| Global packet length statistics (6) | Min, Max, Mean, Std, Variance, Average Packet Size; zero packets and variance convention |
| Aggregate TCP flag counts (8) | FIN, SYN, RST, PSH, ACK, URG, CWE/CWR, ECE; known original-vs-fixed version bugs |
| Ratio and directional segment means (3) | Down/Up Ratio, Avg Fwd/Bwd Segment Size; round/truncation and direction |
| Subflow features (4) | Fwd/Bwd Subflow Packets and Bytes; segmentation algorithms |
| TCP window and forward payload (4) | Initial Fwd/Bwd Window Bytes, act_data_pkt_fwd, min_seg_size_forward; absent TCP direction values |
| Active/idle periods (8) | Active Mean/Std/Max/Min, Idle Mean/Std/Max/Min; activity timeout and timestamp bugs |

Note: These descriptions guide source-code review; exact formula/unit behavior
is **version dependent**. The original 70-feature source file remains
`configs/hybrid_risk_config_v2.json` and is SHA-256 pinned.

## End-to-end reproducible parity protocol

**Keep all real capture/CSV/JAR files outside Git.** Git and Docker ignore
`.pcap`, `.pcapng` and `.cap`; do not use customer traffic without
authorization. Use consented captures or carefully documented public
research files.

1. **Select a reference source.** Locate a credible, contemporary
   CICIDS2017-compatible CSV/PCAP pair and document which CICFlowMeter
   source commit, compiled binary and settings produced it. The original
   dataset provenance is still unresolved. A CSV generated by *the same*
   extractor as the candidate only demonstrates self-consistency.
2. **Select a candidate.** Build/run an explicitly pinned CICFlowMeter
   Java version in a controlled, offline environment using the **same**
   capture, with recorded Java/native-library version, OS, flow timeout,
   activity timeout and CLI settings. CICFlowMeter versions may output
   different column spelling/quantity and incompatible flow segmentation.
3. **Review CSVs before comparison.** The importer requires the six
   metadata fields `Src IP`, `Src Port`, `Dst IP`, `Dst Port`,
   `Protocol`, `Timestamp` (or explicitly reviewed exact aliases)
   plus all 70 physical numeric feature columns. It accepts only the
   reviewed legacy/Java header spelling variants. Both duplicate
   forward-header columns must actually exist. Unsupported columns may
   coexist but missing selected columns, Inf/NaN and ambiguous columns
   **fail closed**.
4. **Align by identity**, never naïve file-row position. The utility
   matches a hash of the exact source/destination IP and ports, protocol,
   and timestamp text. All identity keys must be **unique**. Differing
   direction, timestamp formatting/precision, or repeated same-second
   identities is a block; use separately documented packet-level flow
   alignment before evaluating those captures. No raw IPs are printed
   in the result.
5. **Verify provenance**, not just output values. Record SHA-256 of
   both CSVs, the original capture, each actual executable/JAR,
   and the source's exact full 40-character Git commit. Record
   Java/runtime and timeouts. Manifests are operator-declared and
   are **not cryptographic proof of independent generation**.
6. **Compare each of 70 values** for every matched flow, with explicit
   absolute/relative tolerances and per-feature mismatch counts.
   Exact equal values are preferable; do not silently replace NaN/Inf,
   fabricate duplicate features, or zero-fill unsupported fields.
7. **Repeat across distinct captures and edge cases** (TCP teardown,
   asymmetric directions, zero-duration flows, timeouts, Active/Idle,
   bulk/subflows, UDP, fragmented/unsupported packets). Assess model
   domain shift on a *new* external dataset. The Phase 2G independent
   partition has already been evaluated; **never treat it as new
   untouched external data**.

### Step A — Record provenance for each extractor run

For the reference (example; replace placeholders with real hashes/settings):

```powershell
python -m scripts.record_extractor_provenance `
  --role reference `
  --capture "C:\Research\capture.pcap" `
  --csv "C:\Research\reference.csv" `
  --binary "C:\Research\reference.jar" `
  --source-repository "https://github.com/ahlashkari/CICFlowMeter" `
  --source-commit "<40-hex-actual-commit>" `
  --version-claim "exact-version-from-build-records" `
  --runtime "Windows; Java version; jnetpcap version; execution options" `
  --flow-timeout-us 120000000 `
  --activity-timeout-us 5000000 `
  --independent-run `
  --output "C:\Research\reference-manifest.json"
```

Repeat with `--role candidate`, the actual candidate CSV, executable
binary, commit, flags, and `--output candidate-manifest.json`.
**The timeout values above are examples from the examined Java source,
not proof of settings in your original historical training run.** The
`--independent-run` flag records a claim only; omit it if not justified.

### Step B — Run the aligned comparison

```powershell
python -m scripts.audit_cicflowmeter_reference `
  --capture "C:\Research\capture.pcap" `
  --reference-csv "C:\Research\reference.csv" `
  --candidate-csv "C:\Research\candidate.csv" `
  --reference-binary "C:\Research\reference.jar" `
  --candidate-binary "C:\Research\candidate.jar" `
  --reference-manifest "C:\Research\reference-manifest.json" `
  --candidate-manifest "C:\Research\candidate-manifest.json" `
  --abs-tol 0.00001 --rel-tol 0.00001 `
  --report "C:\Research\numeric-parity-report.json"
```

The report verifies hashes and CSV column/row alignment, then compares
values. It excludes raw endpoint addresses. If both CSVs match perfectly,
the output may show `numeric_comparison_passed: true`—but
`raw_pcap_inference_authorized: false`, `model_inference_permitted: false`
and a `BLOCKED_...` release gate **remain**. This does not change the
Capture Lab parser, feature-upload research workflow, or model-serving API.

### Other useful tools

- `python -m scripts.audit_feature_parity` compares already normalized,
  manually row-aligned 70-feature JSON files; it cannot verify source
  capture identity or provenance.
- `python -m scripts.inspect_pcap` does **header-only observation**, not
  feature extraction. Its synthetic 4-packet fixture has no trusted
  CICFlowMeter reference and must not be used to claim compatibility.

## User-verified original CSV fingerprint (December 21, 2026)

The original `GeneratedLabelledFlows.zip` was inspected locally in PowerShell.
The user extracted `TrafficLabelling/Friday-WorkingHours-Morning.pcap_ISCX.csv`
and reported the following local evidence:

- **Canonical digest:** `c061cd98f39d8054aeaed6244a5129a20b3985983d0d022b860ae8aa07fe8d21`.
- **Header columns:** 85, including flow identifiers and two physical
  `Fwd Header Length` columns.
- **Sampling:** 200 of the first 200 individually tested CSV data rows mapped
  to the 70 frozen names with no importer rejection.
- **Evidence scope:** This hash is supplied by the user's local `Get-FileHash`
  output; the original file bytes are **not** checked into Git or independently
  downloaded by CI. Successful row import is schema compatibility only, **not**
  numerical PCAP-to-CSV extractor parity.

Next: identify a **source-matched original Friday capture** and historical
extractor version, then run the hash-attested, flow-aligned comparison. Do not
infer that current CICFlowMeter versions reproduce these historical fields,
and do not enable raw-PCAP model inference.

## Evidence status and next tasks

| Evidence requirement | Status |
|---|---|
| Exact 70-feature order and fixed evaluated config | **Verified** from frozen repo |
| Source-code differences, version-risk catalog and alias rules | **Reviewed/documented** |
| Synthetic CSV alias/duplicate/row-alignment tests | **Automated** |
| CSV/PCAP/extractor executable hash manifest verification | **Implemented** |
| Actual CICIDS2017-generation Java binary and commit provenance | **Unknown — blocking** |
| Independently trusted reference PCAP + CICFlowMeter CSV pair | **Not provided — blocking** |
| Numerical parity on actual reference captures | **Not run — blocking** |
| External temporal and cross-network performance | **Not evaluated — blocking** |
| Raw PCAP → frozen model endpoint | **Deliberately disabled** |

**Do not** map the header-only inspection statistics onto the frozen model,
claim attack detection from a PCAP, or relax these gates just to get an alert.

## References

- [UNB official CICIDS2017 data page](https://www.unb.ca/cic/datasets/ids-2017.html)
- [CICFlowMeter Java feature inventory](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/FlowFeature.java)
- [CICFlowMeter Java feature computation](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java)
- [CICFlowMeter Java flow reader and timeout](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/ifm/CICFlowMeter.java)
- [Engelen et al., 2021 corrections and regenerated dataset](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html)
- [Engelen et al. extended technical notes](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html)
