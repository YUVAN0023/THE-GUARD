# THE GUARD — Phase 4 offline ingestion

**Status: implemented research workflow, NOT a CICFlowMeter-equivalent extractor.**

Phase 4 has two intentionally separate entry paths.

| Source | What THE GUARD does | ML inference | SQLite SOC |
|---|---|---|---|
| Offline classic Ethernet PCAP | Parses bounded IPv4 TCP/UDP **header observations**, groups basic bidirectional 5-tuples, and reports counts/progress | **Disabled** (feature parity unverified) | **No alert** |
| Externally extracted complete JSON | Validates the frozen model's **exact 70 named features** and finite numeric values; calls the existing inference API | Enabled for **research**, not a proof of extraction equivalence | Positive detections saved with traceable model evidence |

An uploaded PCAP does **not** secretly become a 70-feature input. The parser
never zero-pads missing features or guesses Active/Idle timings, subflow
statistics, bulk rates, windows, or CICFlowMeter direction/timeout behavior.

## Start locally

Use the existing model bundle and local development API key from
[Phase 3A](ml-integration.md). Pull the current GitHub version:

```powershell
cd C:\Users\Administrator\Projects\THE_GUARD
git pull origin main

# Configure your existing private model path and a strong new local key.
$env:GUARD_MODEL_ROOT = "$env:USERPROFILE\Models\THE_GUARD_FROZEN"
$bytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:GUARD_DEMO_API_KEY = ([BitConverter]::ToString($bytes)).Replace("-", "").ToLower()

.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open [Capture Lab](http://127.0.0.1:8000/#ingestion), enter the key (or select
**Use network key** in the same browser tab), and choose one of two workflows.

### Workflow A — Inspect authorized PCAP

Choose a **classic .pcap** captured with permission from a system you
control. Click **Inspect offline capture**. A real server-side progress
indicator reports parsed bytes, packet count, and observed flow count.

Supported:
- Classic PCAP 2.4, little/big endian, microsecond/nanosecond timestamps.
- Ethernet (DLT_EN10MB), including up to two VLAN tags.
- IPv4, unfragmented TCP and UDP headers only.
- Coarse bidirectional 5-tuple groupings; first observed packet establishes
  the forward direction.
- Counts, approximate duration, IP total length sums, destination port,
  basic SYN/RST flags and flow summary counts.

**Limitations**: no PCAPNG, raw-IP link type, IPv6, IP fragments, non-TCP/UDP,
TCP stream reassembly, retransmission semantics, flow inactivity timeout,
canonical CICFlowMeter packet size or flow segmentation equivalence. These
captures may be rejected or partially skipped, with the skipped count shown.
The 5-tuple grouping can combine multiple connections that reuse identical
endpoints, so it is only a preliminary inspection.

Hard limits: **8 MiB** request, **50,000** packets, **2,500** distinct flows,
up to **100** flow summaries returned, and **2** concurrent inspection jobs.
Jobs and results are memory-only, expire 30 minutes after completion, and are
not durable across restarts. A single-process local server is required for
the in-memory progress registry; do not use multiple Uvicorn workers.

**Privacy**: no PCAP data, packet payload, MAC addresses, source/destination
IP addresses, or extracted raw feature arrays are written to SQLite. Captures
reside in process memory during parsing and are released afterward. Summary
responses omit IPs; destination ports and metadata are still potentially
sensitive, so only upload consented test captures.

### Safe demo capture (no Wireshark or network access needed)

You can generate a tiny **synthetic** classic PCAP with four fake header
records, using the project source only:

```powershell
.\.venv\Scripts\python.exe -m scripts.create_synthetic_capture
```

This writes `synthetic_guard_capture.pcap` into your current folder. Upload it
to Capture Lab. Expect **4 supported packet headers, 2 observed flows, 0
model predictions and no new SOC alerts**. This only checks ingestion wiring;
it is **not** evidence of attack detection or CICFlowMeter compatibility.

### Workflow B — External feature JSON → frozen model → SOC

Only use the second form for records with the **entire frozen set of 70
feature names** generated externally. The same previously validated model
and SQLite persistence engine are called; no alternate threshold or
normalization is introduced.

1. Export JSON in the same shape as Network Analysis:
   `{"flows":[{"Destination Port":443, "...":"..."}]}`.
   The example is abbreviated; each record **must** contain exactly 70
   finite numeric features, not string or boolean substitutes.
2. Choose the JSON file (up to **256 KiB**, 1–10 rows).
3. Check the explicit acknowledgement that extraction provenance and
   CICFlowMeter semantic equivalence have **not** been independently proven.
4. Click **Analyze extracted features**.
5. Open a positive saved alert in the existing SOC. A zero-alert result is
   possible and valid.

A correct set of column names **does not** establish compatibility with
the original CICIDS2017 preprocessing; this is explicitly stated in the
result and metadata.

## API

All API paths below require `X-Guard-Demo-Key`; never put this key in a URL.

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/ingestion/schema` | Hash-checked frozen 70-feature order and raw-PCAP compatibility warning. |
| POST | `/api/v1/ingestion/pcap` | Raw PCAP bytes (not multipart); `Content-Type: application/vnd.tcpdump.pcap`. Returns 202 and a job ID. |
| GET | `/api/v1/ingestion/jobs/{uuid}` | Status: queued, running, completed, failed; actual progress counters and sanitized header observations. |
| POST | `/api/v1/ingestion/features` | External full-feature JSON plus `acknowledged_external_feature_provenance: true`; returns the existing model outputs and saved SOC alert IDs. |

For a capture job, `model_inference_permitted: false` is always returned,
including on successful header inspection.

### Optional terminal inspection

Use the zero-dependency CLI on the same machine, without running the web API:

```powershell
.\.venv\Scripts\python.exe -m scripts.inspect_pcap "C:\path\to\authorized_capture.pcap"
```

It prints a JSON summary and never invokes the trained models or saves
packet data.

**Phase 4B status:** The project now has an explicit [CICFlowMeter
compatibility and provenance audit protocol](phase4b-cicflowmeter-compatibility.md),
including all 70 feature names, a conservative legacy/Java CSV importer,
source/executable/PCAP/CSV hashes and flow-identity-aligned numerical
comparison. No authentic trusted source pair has been verified yet.
The raw-PCAP inference gate remains blocked.

## What must be validated before raw PCAP ML scoring

Raw PCAP scoring is intentionally disabled pending a **separate extractor
parity study**. For every frozen feature, validate:

1. Match the exact CICFlowMeter implementation/version used during training,
   including handling of flow timeouts, forward/reverse direction, active/idle
   windows, TCP flags, retransmissions, packet lengths, windows and bulk rates.
2. Compare per-flow **numerical features and row alignment** against
   independently prepared trusted reference captures, with documented
   tolerances, including zero division, missing directions and malformed
   packets. Do not merely match feature names.
3. Confirm extraction produces all 70 features without silent zeros or
   imputation.
4. Audit error cases, partial captures, different OS/NIC capture configurations,
   clock granularity, IP fragmentation, IPv6, VLANs and tunnels.
5. Validate the model on **new external captures** and document domain shift,
   performance and privacy controls. The previously evaluated Phase 2G test
   set is no longer untouched and cannot establish unbiased performance of a
   revised extractor/model combination.
6. Add backpressure, durable job state, retention controls, per-user
   authentication and rate limits before any non-local deployment.

### Reproducible numerical parity audit scaffold

When two independent tools have produced complete, **manually aligned**
70-feature records from the same consented capture, use:

```powershell
.\.venv\Scripts\python.exe -m scripts.audit_feature_parity `
  --reference "C:\\path\\reference_features.json" `
  --candidate "C:\\path\\candidate_features.json"
```

The command checks the SHA-256-pinned schema, rejects nonnumeric/missing
values, compares every aligned feature with explicit tolerances and prints a
per-feature mismatch report. It exits with a nonzero status on mismatch.

**Even an exact numeric match cannot unlock raw-PCAP inference:** the report
always returns `raw_pcap_inference_authorized: false`. You must separately
document capture-to-flow mapping, endpoint/direction decisions, inactivity
timeouts, edge cases, the original extractor implementation and external
generalization. Do **not** reuse the previously consumed Phase 2G final test
to approve a new extractor.

This project is an offline research tool. It does not detect attacks on your
actual network automatically, block connections, capture packets, submit
incidents or make production-security guarantees.
