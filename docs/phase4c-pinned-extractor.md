# Phase 4C — CICFlowMeter V4 reference compatibility

**Status: runnable pinned candidate on Windows, not a verified historical CICIDS2017 extractor. Raw PCAP model scoring remains BLOCKED.**

## Verified local evidence

| Check | Original CSV | Pinned V4 candidate |
|---|---|---|
| Columns | 85 | 84 |
| Physical forward-header-length columns | 2 | 1 |
| Frozen model features present | 70 | 69 |
| Test | 200 original data rows imported | 4 synthetic packets processed, 1 data flow row |
| Numeric extraction parity | Not proven | Not proven |

The original Friday morning CSV's user-measured SHA-256 is
**c061cd98f39d8054aeaed6244a5129a20b3985983d0d022b860ae8aa07fe8d21**.

Our separately pinned candidate is ahlashkari/CICFlowMeter commit
**98a5ebad0df579cc8b43eedd3421b3ae87699901**.
The [pinned FlowFeature enum](https://github.com/ahlashkari/CICFlowMeter/blob/98a5ebad0df579cc8b43eedd3421b3ae87699901/src/main/java/cic/cs/unb/ca/jnetpcap/FlowFeature.java)
and [BasicFlow CSV writer](https://github.com/ahlashkari/CICFlowMeter/blob/98a5ebad0df579cc8b43eedd3421b3ae87699901/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java)
omit the historical duplicate. **Do not synthesize its value.**

V4's current-flow writer does not output unfinished one-packet flows;
the synthetic UDP packet was therefore excluded, whereas the TCP flow
was included. The console's reported "total 2 flows" counted CSV lines
including the header, not two data rows.

## Step A — Compare layouts now (not flow values)

In PowerShell, from the THE_GUARD project root:

~~~powershell
git pull origin main

$ref = "$env:USERPROFILE\THE_GUARD_reference\Friday-WorkingHours-Morning.pcap_ISCX.csv"
$candidate = "$env:USERPROFILE\THE_GUARD_reference\cfm_test_fixed\synthetic_guard_capture.pcap_Flow.csv"
$report = "$env:USERPROFILE\THE_GUARD_reference\phase4c_schema_report.json"

.\.venv\Scripts\python.exe -m scripts.audit_cicflow_v4 --reference "$ref" --candidate "$candidate" --reference-sha256 c061cd98f39d8054aeaed6244a5129a20b3985983d0d022b860ae8aa07fe8d21 --report "$report"
~~~

Expected: historical 85 columns/70 mapped features, V4 84 columns/69
mapped features, a missing second forward header field, and
numerical_comparison_performed=false. The command samples only 200 rows
(500 maximum), streams the reference hash, and never uses the model.

**These two current CSVs come from different PCAP captures.**
They can never be compared as paired numerical observations.

## Step B — Optionally re-run V4 on an authorized offline PCAP

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_pinned_cicflowmeter.ps1 -PcapPath .\synthetic_guard_capture.pcap
~~~

The runner checks the exact source Git SHA, rejects dirty tracked source
files and writes into a fresh output directory. Windows PowerShell 5.1's
Gradle initialization script is ASCII to avoid the prior UTF-8 BOM error.
It does not touch THE GUARD's model or SOC. The default guard rejects
captures above 100 MiB; authorized large captures require the explicit
-AllowLargeCapture flag.

## Step C — Only with a matching original PCAP/reference CSV pair

When both CSVs were produced from the **same independently verified capture**,
and have unambiguous one-to-one flow identities, inspect up to 1000 rows
and 4 MiB per CSV:

~~~powershell
python -m scripts.audit_cicflow_v4 --reference "C:\Research\matching_historical.csv" --candidate "C:\Research\matching_v4.csv" --same-capture-pair --report "C:\Research\69_shared_fields.json"
~~~

The separate opt-in compares only **69 shared fields**. It refuses
different endpoint/timestamp identities, non-finite numbers and malformed
headers. It will NEVER set full_70_feature_parity_proven or
raw_pcap_inference_authorized to true, even if the shared fields match.

## Blocking evidence

1. Obtain a trustworthy original PCAP matching a historical CICIDS2017
   reference CSV, including capture provenance.
2. Recover the historical extractor version/settings if possible; document
   any unknowns rather than declaring V4 identical.
3. Compare all 70 feature definitions, session boundaries, direction, TCP
   flags, timing, active/idle and numerical values across independent
   reference captures. A missing feature cannot be guessed.
4. Validate newly extracted traffic on **new external data**, not the
   already-consumed Phase 2G final test partition.

See [independent CICIDS2017 tool-correction research](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html).
The frozen hybrid model, research-only 70-feature JSON endpoint, and
SQLite SOC workflow remain unchanged.
