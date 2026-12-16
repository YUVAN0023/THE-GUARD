"""Strict CICFlowMeter CSV compatibility importer for frozen 70-feature schema.

This is a research adapter, not a packet-to-feature extractor. No invented
features, automatic imputation, recalibration, label modification or model
calls. Flow identities are used only in memory for strict row alignment.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import math
from collections import Counter
from pathlib import Path

from streaming.parity import ParityInputError, frozen_feature_names

MAX_CSV_BYTES = 4 * 1024 * 1024
MAX_ROWS = 1000

# The historical 2017 CSVs and maintained Java CICFlowMeter do NOT use
# identical column spellings. Only these explicitly reviewed aliases exist.
# Nonlisted names are never guessed, normalized by fuzzy matching, or imputed.
ALIASES = {
    "Destination Port": ("Dst Port",),
    "Total Fwd Packets": ("Total Fwd Packet",),
    "Total Backward Packets": ("Total Bwd packets",),
    "Total Length of Fwd Packets": ("Total Length of Fwd Packet",),
    "Total Length of Bwd Packets": ("Total Length of Bwd Packet",),
    "Min Packet Length": ("Packet Length Min",),
    "Max Packet Length": ("Packet Length Max",),
    "CWE Flag Count": ("CWR Flag Count",),
    "Avg Fwd Segment Size": ("Fwd Segment Size Avg",),
    "Avg Bwd Segment Size": ("Bwd Segment Size Avg",),
    "Init_Win_bytes_forward": ("FWD Init Win Bytes",),
    "Init_Win_bytes_backward": ("Bwd Init Win Bytes",),
    "act_data_pkt_fwd": ("Fwd Act Data Pkts",),
    "min_seg_size_forward": ("Fwd Seg Size Min",),
}
METADATA = {
    "src_ip": ("Src IP", "Source IP"),
    "dst_ip": ("Dst IP", "Destination IP"),
    "src_port": ("Src Port", "Source Port"),
    "dst_port": ("Dst Port", "Destination Port"),
    "protocol": ("Protocol",),
    "timestamp": ("Timestamp",),
}


def _index_column(header: list[str], possible: tuple[str, ...], label: str) -> int:
    # Exact canonical spelling wins over an alias, but duplicate copies of
    # the same canonical name still fail. This matters for historical CSVs
    # with *both* metadata "Dst Port" and model feature "Destination Port".
    exact = [i for i, name in enumerate(header) if name == possible[0]]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise ParityInputError(f"Duplicate canonical '{label}' columns")
    matches = [i for i, name in enumerate(header) if name in possible[1:]]
    if len(matches) != 1:
        raise ParityInputError(f"Expected one unambiguous '{label}' column, found {len(matches)}")
    return matches[0]


def _column_map(header: list[str], features: list[str]):
    if any(not name for name in header):
        raise ParityInputError("CSV contains blank header names")
    # Java V4 has one forward header column (though BasicFlow historically
    # dumps an additional value). The 2017 training schema has two. Reject
    # ambiguous absence; do NOT manufacture a duplicate model input.
    duplicate = [i for i, name in enumerate(header) if name == "Fwd Header Length"]
    explicit_duplicate = [i for i, name in enumerate(header) if name == "Fwd Header Length.1"]
    if len(duplicate) == 2 and not explicit_duplicate:
        forward_first, forward_second = duplicate
    elif len(duplicate) == 1 and len(explicit_duplicate) == 1:
        forward_first, forward_second = duplicate[0], explicit_duplicate[0]
    else:
        raise ParityInputError(
            "Two explicit Fwd Header Length columns are required; no synthetic .1 imputation"
        )
    indexes = {}
    used = set()
    for feature in features:
        if feature == "Fwd Header Length":
            idx = forward_first
        elif feature == "Fwd Header Length.1":
            idx = forward_second
        else:
            idx = _index_column(header, (feature, *ALIASES.get(feature, ())), feature)
        if idx in used:
            raise ParityInputError(f"Column reuse or ambiguous aliases for {feature}")
        used.add(idx)
        indexes[feature] = idx
    meta = {name: _index_column(header, aliases, name) for name, aliases in METADATA.items()}
    # Metadata can legitimately share feature destination port index.
    return indexes, meta


def _identity(row: list[str], indexes: dict[str, int]) -> str:
    try:
        ip1 = str(ipaddress.ip_address(row[indexes["src_ip"]].strip()))
        ip2 = str(ipaddress.ip_address(row[indexes["dst_ip"]].strip()))
        src_port, dst_port = (int(row[indexes[k]].strip()) for k in ("src_port", "dst_port"))
        protocol = int(row[indexes["protocol"]].strip())
    except (ValueError, IndexError) as exc:
        raise ParityInputError("Unusable flow identity metadata; no row alignment possible") from exc
    timestamp = row[indexes["timestamp"]].strip()
    if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535 and 0 <= protocol <= 255 and timestamp):
        raise ParityInputError("Flow identity metadata is incomplete or out of range")
    # Exact source/dest direction + timestamp text, not a guessed session join.
    # Different timezone/format? Fail closed and require an external mapping.
    serialized = "\x1f".join((ip1, str(src_port), ip2, str(dst_port), str(protocol), timestamp))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def load_cicflowmeter_csv(data: bytes, features: list[str]):
    """Parse a *small* trusted-local CSV and return keyed floats in memory.

    Duplicate or missing flow identities, malformed row width, nonfinite
    numbers, or missing second forward-header column all hard fail.
    """
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_CSV_BYTES:
        raise ParityInputError("Feature CSV size limit: <= 4 MiB and nonempty required")
    if len(features) != 70 or len(set(features)) != 70:
        raise ParityInputError("Expected exact pinned 70-feature list")
    try:
        decoded = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParityInputError("Feature CSV must be UTF-8") from exc
    reader = csv.reader(io.StringIO(decoded, newline=""), strict=True)
    try:
        header = [col.strip() for col in next(reader)]
    except (StopIteration, csv.Error) as exc:
        raise ParityInputError("CSV has no readable header") from exc
    feature_positions, meta_positions = _column_map(header, features)
    rows = {}
    count = 0
    for raw in reader:
        count += 1
        if count > MAX_ROWS:
            raise ParityInputError("Feature CSV exceeds 1000-row research limit")
        if len(raw) != len(header):
            raise ParityInputError(f"Row {count}: width mismatch ({len(raw)} != {len(header)})")
        key = _identity(raw, meta_positions)
        if key in rows:
            raise ParityInputError(
                "Duplicate direction+timestamp flow identity; ambiguous alignment, stop"
            )
        values = {}
        for name in features:
            try:
                value = float(raw[feature_positions[name]].strip())
            except (ValueError, IndexError) as exc:
                raise ParityInputError(f"Row {count}: nonnumeric feature '{name}'") from exc
            if not math.isfinite(value):
                raise ParityInputError(f"Row {count}: nonfinite feature '{name}'")
            values[name] = value
        if values["Fwd Header Length"] != values["Fwd Header Length.1"]:
            raise ParityInputError(
                f"Row {count}: duplicated forward-header columns disagree"
            )
        # Historical exports can contain a separate metadata "Dst Port"
        # alongside a model "Destination Port" feature. Never accept a row
        # whose identity refers to a different port than its model input.
        try:
            header_port = int(raw[meta_positions["dst_port"]].strip())
        except ValueError as exc:
            raise ParityInputError("Invalid destination port in flow identity") from exc
        if values["Destination Port"] != header_port:
            raise ParityInputError(f"Row {count}: destination port metadata/feature disagreement")
        rows[key] = values
    if not rows:
        raise ParityInputError("CSV contains no flow rows")
    return {
        "rows_by_identity": rows,
        "row_count": len(rows),
        "csv_sha256": hashlib.sha256(data).hexdigest(),
        "alias_columns": {
            name: header[index]
            for name, index in feature_positions.items()
            if name != header[index]
        },
        "source_has_explicit_duplicate_header": True,
    }


def compare_cicflowmeter_csv(
    reference: bytes, candidate: bytes, *, root: Path | str,
    rel_tol: float = 1e-5, abs_tol: float = 1e-5,
):
    """Exact keyed alignment, then reuse the pinned 70-feature numeric audit."""
    from streaming.parity import compare_feature_batches
    names = frozen_feature_names(root)
    ref = load_cicflowmeter_csv(reference, names)
    cand = load_cicflowmeter_csv(candidate, names)
    ref_keys, candidate_keys = set(ref["rows_by_identity"]), set(cand["rows_by_identity"])
    if ref_keys != candidate_keys:
        return {
            "flow_alignment_passed": False,
            "reference_rows": len(ref_keys),
            "candidate_rows": len(candidate_keys),
            "reference_only_flows": len(ref_keys - candidate_keys),
            "candidate_only_flows": len(candidate_keys - ref_keys),
            "reference_sha256": ref["csv_sha256"],
            "candidate_sha256": cand["csv_sha256"],
            "numeric_comparison_passed": False,
            "raw_pcap_inference_authorized": False,
            "release_gate": "BLOCKED_UNMATCHED_FLOW_IDENTITIES",
            "note": "Source/destination, ports, protocol or exact timestamps differ. No positional comparison was made.",
        }
    keys = sorted(ref_keys)
    expected = {"flows": [ref["rows_by_identity"][key] for key in keys]}
    observed = {"flows": [cand["rows_by_identity"][key] for key in keys]}
    metrics = compare_feature_batches(expected, observed, names, rel_tol=rel_tol, abs_tol=abs_tol)
    return {
        **metrics,
        "flow_alignment_passed": True,
        "reference_sha256": ref["csv_sha256"],
        "candidate_sha256": cand["csv_sha256"],
        "reference_rows": ref["row_count"],
        "candidate_rows": cand["row_count"],
        "reference_alias_columns": ref["alias_columns"],
        "candidate_alias_columns": cand["alias_columns"],
        "row_identity_fields": ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp"],
        "raw_pcap_inference_authorized": False,
        "release_gate": "BLOCKED_REQUIRES_EXTRACTOR_PROVENANCE_EXTERNAL_VALIDATION",
    }
