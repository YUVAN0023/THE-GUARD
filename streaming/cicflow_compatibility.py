"""CICIDS2017 historical vs pinned CICFlowMeter V4 CSV compatibility audit.

This tool has NO inference path and NEVER fabricates the historical duplicate
forward-header-length feature. Schema inspection can safely process very large
CSVs by reading only a small sample; the optional numerical comparison
requires independently verified SAME-CAPTURE aligned flow exports.
"""
from __future__ import annotations

import csv
import hashlib
import io
import math
from pathlib import Path

from streaming.cicflow_csv import ALIASES, METADATA, MAX_CSV_BYTES, MAX_ROWS, _identity
from streaming.parity import ParityInputError, frozen_feature_names

PINNED_V4_COMMIT = "98a5ebad0df579cc8b43eedd3421b3ae87699901"
DUPLICATE = "Fwd Header Length.1"
MAX_SCHEMA_SAMPLE = 500
MAX_CSV_FIELDS = 200


def map_columns(header: list[str], features: list[str]) -> dict:
    """Map only explicit source columns. Report missing/ambiguous without guesses."""
    if not 1 <= len(header) <= MAX_CSV_FIELDS or any(not v for v in header):
        raise ParityInputError("Empty, oversized, or blank CSV header")
    if len(features) != 70 or len(set(features)) != 70:
        raise ParityInputError("Frozen 70-feature contract unavailable")
    map_ = {}
    missing = []
    ambiguous = []
    for name in features:
        if name == DUPLICATE:
            sources = [i for i, text in enumerate(header) if text == "Fwd Header Length"]
            suffixed = [i for i, text in enumerate(header) if text == DUPLICATE]
            if len(sources) == 2 and not suffixed:
                map_[name] = sources[1]
            elif len(sources) == 1 and len(suffixed) == 1:
                map_[name] = suffixed[0]
            elif len(sources) == 1 and not suffixed:
                missing.append(name)
            else:
                ambiguous.append(name)
            continue
        canonical = [i for i, h in enumerate(header) if h == name]
        aliases = [i for i, h in enumerate(header) if h in ALIASES.get(name, ())]
        if len(canonical) == 1:
            # Two equally plausible sources for same feature are ambiguous.
            if aliases:
                ambiguous.append(name)
            else:
                map_[name] = canonical[0]
        elif len(canonical) > 1:
            if name == "Fwd Header Length" and len(canonical) == 2 and DUPLICATE not in header:
                map_[name] = canonical[0]
            else:
                ambiguous.append(name)
        elif len(aliases) == 1:
            map_[name] = aliases[0]
        elif len(aliases) > 1:
            ambiguous.append(name)
        else:
            missing.append(name)
    # Distinct named features cannot share source column indices.
    if len(set(map_.values())) != len(map_):
        raise ParityInputError("Conflicting feature columns detected")
    metadata = {}
    for field, options in METADATA.items():
        found = [i for i, name in enumerate(header) if name == options[0]]
        if len(found) != 1:
            found = [i for i, name in enumerate(header) if name in options[1:]] if not found else found
        if len(found) != 1:
            ambiguous.append("metadata:" + field)
        else:
            metadata[field] = found[0]
    return {"indexes": map_, "missing": sorted(missing), "ambiguous": sorted(set(ambiguous)),
            "metadata_indexes": metadata}


def inspect_csv_schema(path: str | Path, root: str | Path, *, sample_rows: int = 200) -> dict:
    """Read headers and at most 500 rows; never emit addresses or raw flow data."""
    if not 1 <= sample_rows <= MAX_SCHEMA_SAMPLE:
        raise ParityInputError("Invalid schema sample size")
    file = Path(path)
    if not file.is_file() or file.stat().st_size == 0:
        raise ParityInputError("Feature CSV is missing or empty")
    if file.stat().st_size > 5 * 1024**3:
        raise ParityInputError("CSV exceeds 5 GiB research safety limit")
    features = frozen_feature_names(root)
    sampled = malformed = nonfinite = 0
    with file.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        try:
            header = [x.strip() for x in next(reader)]
        except (StopIteration, csv.Error) as exc:
            raise ParityInputError("Unreadable CSV header") from exc
        mapping = map_columns(header, features)
        for row in reader:
            if sampled >= sample_rows:
                break
            sampled += 1
            if len(row) != len(header):
                malformed += 1
                continue
            for idx in mapping["indexes"].values():
                try:
                    value = float(row[idx].strip())
                except (ValueError, IndexError):
                    nonfinite += 1
                    continue
                if not math.isfinite(value):
                    nonfinite += 1
    dup_count = sum(h == "Fwd Header Length" for h in header)
    duplicate_type = ("historical_duplicate" if dup_count == 2
                      else "explicit_suffix" if "Fwd Header Length.1" in header
                      else "single_v4_column" if dup_count == 1
                      else "missing_or_ambiguous")
    full_map = not mapping["missing"] and not mapping["ambiguous"]
    return {
        "filename": file.name,
        "size_bytes": file.stat().st_size,
        "header_columns": len(header),
        "sampled_rows": sampled,
        "sampled_malformed_width_rows": malformed,
        "sampled_invalid_numeric_cells": nonfinite,
        "feature_columns_mapped": len(mapping["indexes"]),
        "missing_frozen_features": mapping["missing"],
        "ambiguous_columns": mapping["ambiguous"],
        "forward_header_layout": duplicate_type,
        "full_70_feature_schema_present": full_map,
        "model_input_authorized": False,
        "raw_pcap_inference_authorized": False,
        "notice": "Structural inspection only; no matching capture or feature-value parity proven.",
    }


def compare_layouts(reference: dict, candidate: dict) -> dict:
    """Compare CSV structure, not records from unrelated PCAP captures."""
    unmatched = sorted(set(candidate["missing_frozen_features"]) | set(candidate["ambiguous_columns"]))
    return {
        "reference_columns": reference["header_columns"],
        "candidate_columns": candidate["header_columns"],
        "reference_mapped_features": reference["feature_columns_mapped"],
        "candidate_mapped_features": candidate["feature_columns_mapped"],
        "candidate_unavailable_or_ambiguous": unmatched,
        "feature_count_required": 70,
        "matched_capture_proven": False,
        "numerical_comparison_performed": False,
        "raw_pcap_inference_authorized": False,
        "release_gate": "BLOCKED_NEEDS_SAME_CAPTURE_REFERENCE_AND_FULL_70_FEATURE_PARITY",
    }


def _read_bounded_rows(data: bytes, names: list[str], *, allow_missing_duplicate: bool):
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_CSV_BYTES:
        raise ParityInputError("Audit CSV must be nonempty and <= 4 MiB")
    try:
        reader = csv.reader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
        header = [x.strip() for x in next(reader)]
    except (ValueError, StopIteration, UnicodeError, csv.Error) as exc:
        raise ParityInputError("Unreadable UTF-8 CSV header") from exc
    layout = map_columns(header, names)
    expected_missing = [DUPLICATE] if allow_missing_duplicate else []
    if layout["ambiguous"] or layout["missing"] != expected_missing:
        raise ParityInputError("Ambiguous or unexpected missing frozen feature columns")
    rows = {}
    for n, row in enumerate(reader, 1):
        if n > MAX_ROWS:
            raise ParityInputError("Audit is limited to 1000 flow rows")
        if len(row) != len(header):
            raise ParityInputError("CSV row width mismatch")
        key = _identity(row, layout["metadata_indexes"])
        if key in rows:
            raise ParityInputError("Ambiguous duplicate flow identity")
        values = {}
        for name, index in layout["indexes"].items():
            try:
                val = float(row[index])
            except ValueError as exc:
                raise ParityInputError("Nonnumeric feature: " + name) from exc
            if not math.isfinite(val):
                raise ParityInputError("Nonfinite feature: " + name)
            values[name] = val
        if not allow_missing_duplicate and values[DUPLICATE] != values["Fwd Header Length"]:
            raise ParityInputError("Historical duplicate header values disagree")
        if values["Destination Port"] != int(row[layout["metadata_indexes"]["dst_port"]]):
            raise ParityInputError("Model destination port disagrees with metadata")
        rows[key] = values
    if not rows:
        raise ParityInputError("No CSV flows present")
    return rows


def compare_same_capture_v4(reference: bytes, candidate: bytes, root: str | Path,
                             *, rel_tol: float = 1e-5, abs_tol: float = 1e-5) -> dict:
    """Compare 69 shared values ONLY, after strict identity alignment.

    Even a perfect 69-feature match is NOT full 70-feature parity and
    can NEVER authorize raw-PCAP inference. Caller must verify the same
    original PCAP produced both CSVs; this function cannot verify that fact.
    """
    if any(not math.isfinite(v) or v < 0 or v > 1 for v in (rel_tol, abs_tol)):
        raise ParityInputError("Tolerances must be finite and between 0 and 1")
    names = frozen_feature_names(root)
    a = _read_bounded_rows(reference, names, allow_missing_duplicate=False)
    b = _read_bounded_rows(candidate, names, allow_missing_duplicate=True)
    if set(a) != set(b):
        return {
            "flow_alignment_passed": False, "reference_flows": len(a), "candidate_flows": len(b),
            "reference_only_flows": len(set(a)-set(b)),
            "candidate_only_flows": len(set(b)-set(a)),
            "shared_feature_count": 69, "numerical_comparison_performed": False,
            "full_70_feature_parity_proven": False, "raw_pcap_inference_authorized": False,
            "release_gate": "BLOCKED_UNMATCHED_FLOW_IDENTITY",
        }
    differences = {}
    sample = []
    for key in sorted(a):
        for name in names:
            if name == DUPLICATE:
                continue
            expected, actual = a[key][name], b[key][name]
            if not math.isclose(expected, actual, rel_tol=rel_tol, abs_tol=abs_tol):
                differences[name] = differences.get(name, 0) + 1
                if len(sample) < 20:
                    delta = abs(expected - actual)
                    sample.append({"feature": name, "absolute_difference":
                                   delta if math.isfinite(delta) else None})
    return {
        "flow_alignment_passed": True,
        "aligned_flows": len(a),
        "shared_feature_count": 69,
        "missing_historical_feature": DUPLICATE,
        "compared_feature_values": len(a) * 69,
        "numeric_parity_on_69_shared_features": not differences,
        "feature_mismatch_counts": differences,
        "first_20_mismatches": sample,
        "numerical_comparison_performed": True,
        "full_70_feature_parity_proven": False,
        "same_capture_proven_by_utility": False,
        "raw_pcap_inference_authorized": False,
        "release_gate": "BLOCKED_REQUIRES_HISTORICAL_DUPLICATE_AND_INDEPENDENT_EXTERNAL_VALIDATION",
        "notice": (
            "Comparison is a research diagnostic, not model certification. "
            "The missing second header field was NOT filled; flow hashes alone "
            "cannot prove both exports came from the same capture."
        ),
    }
