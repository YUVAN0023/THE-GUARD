"""Phase 4C historical 85-column vs pinned V4 84-column compatibility tests.

Synthetic CSVs only. No genuine original PCAP or live network is used.
"""
import csv
import hashlib
import io
import json
from pathlib import Path

import pytest

from streaming.cicflow_csv import ALIASES
from streaming.cicflow_compatibility import (
    PINNED_V4_COMMIT, compare_layouts, compare_same_capture_v4,
    inspect_csv_schema, map_columns,
)
from streaming.parity import ParityInputError, frozen_feature_names

ROOT = Path(__file__).resolve().parents[1]
FEATURES = frozen_feature_names(ROOT)
EXTRA = ["Bwd PSH Flags", "Bwd URG Flags", "Fwd Bytes/Bulk Avg",
         "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bytes/Bulk Avg",
         "Bwd Packet/Bulk Avg", "Bwd Bulk Rate Avg"]


def make_csv(*, v4: bool, flows=2, diff=None, ip_change=False, nonfinite=False):
    prefix = (
        ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
        if v4 else
        ["Flow ID", "Source IP", "Source Port", "Destination IP",
         "Destination Port", "Protocol", "Timestamp"]
    )
    header = prefix[:]
    for name in FEATURES:
        if name == "Destination Port" or (v4 and name == "Fwd Header Length.1"):
            continue
        if name == "Fwd Header Length.1":
            header.append("Fwd Header Length")
        else:
            header.append(ALIASES.get(name, (name,))[0] if v4 else name)
    header += EXTRA + ["Label"]
    assert len(header) == (84 if v4 else 85)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    for n in range(flows):
        src = "10.0.0.1" if not ip_change else "10.0.0.9"
        cells = {
            "Flow ID": "synthetic-flow-%d" % n,
            "Source IP": src, "Src IP": src,
            "Source Port": "50001", "Src Port": "50001",
            "Destination IP": "10.0.0.2", "Dst IP": "10.0.0.2",
            "Destination Port": "443", "Dst Port": "443",
            "Protocol": "6",
            "Timestamp": "03/07/2017 10:00:%02d" % n,
            "Label": "NeedManualLabel",
        }
        values = {name: float(i + n) for i, name in enumerate(FEATURES)}
        values["Destination Port"] = 443
        values["Fwd Header Length"] = values["Fwd Header Length.1"] = 24.0
        if diff is not None and n == 0:
            values[diff] += 10
        if nonfinite:
            values["Flow Duration"] = float("nan")
        row = []
        count_header = 0
        for h in header:
            if h in cells:
                row.append(cells[h])
            elif h == "Fwd Header Length":
                count_header += 1
                row.append(str(values["Fwd Header Length"]))
            else:
                reverse_name = next((name for name in FEATURES
                                     if h in ALIASES.get(name, ())), h)
                row.append(str(values.get(reverse_name, 0.0)))
        writer.writerow(row)
    return buffer.getvalue().encode()


def test_detect_source_shapes_without_fabricating_70th_feature(tmp_path):
    historical = tmp_path / "original.csv"
    candidate = tmp_path / "candidate.csv"
    historical.write_bytes(make_csv(v4=False))
    candidate.write_bytes(make_csv(v4=True, flows=1))
    ref = inspect_csv_schema(historical, ROOT)
    v4 = inspect_csv_schema(candidate, ROOT)
    assert ref["header_columns"] == 85
    assert v4["header_columns"] == 84
    assert ref["feature_columns_mapped"] == 70
    assert v4["feature_columns_mapped"] == 69
    assert ref["missing_frozen_features"] == []
    assert v4["missing_frozen_features"] == ["Fwd Header Length.1"]
    assert ref["forward_header_layout"] == "historical_duplicate"
    assert v4["forward_header_layout"] == "single_v4_column"
    assert ref["full_70_feature_schema_present"] is True
    assert v4["full_70_feature_schema_present"] is False
    assert v4["sampled_rows"] == 1
    assert v4["model_input_authorized"] is False
    comparison = compare_layouts(ref, v4)
    assert comparison["candidate_unavailable_or_ambiguous"] == ["Fwd Header Length.1"]
    assert comparison["numerical_comparison_performed"] is False
    assert comparison["raw_pcap_inference_authorized"] is False


def test_69_shared_fields_match_but_never_unlock_frozen_70_schema():
    r = compare_same_capture_v4(make_csv(v4=False), make_csv(v4=True), ROOT)
    assert r["flow_alignment_passed"]
    assert r["aligned_flows"] == 2
    assert r["compared_feature_values"] == 138
    assert r["numeric_parity_on_69_shared_features"] is True
    assert r["full_70_feature_parity_proven"] is False
    assert r["raw_pcap_inference_authorized"] is False
    assert "BLOCKED" in r["release_gate"]
    assert "10.0.0." not in json.dumps(r)


def test_shared_value_mismatch_cannot_be_suppressed():
    r = compare_same_capture_v4(
        make_csv(v4=False), make_csv(v4=True, diff="Flow Duration"), ROOT
    )
    assert r["numeric_parity_on_69_shared_features"] is False
    assert r["feature_mismatch_counts"] == {"Flow Duration": 1}
    assert r["raw_pcap_inference_authorized"] is False


def test_different_flow_identity_blocks_numbers():
    r = compare_same_capture_v4(
        make_csv(v4=False), make_csv(v4=True, ip_change=True), ROOT
    )
    assert r["flow_alignment_passed"] is False
    assert r["numerical_comparison_performed"] is False
    assert "UNMATCHED" in r["release_gate"]


def test_rejects_nonfinite_and_unexpected_missing_columns():
    with pytest.raises(ParityInputError, match="Nonfinite feature"):
        compare_same_capture_v4(make_csv(v4=False), make_csv(v4=True, nonfinite=True), ROOT)
    source = make_csv(v4=True)
    header = next(csv.reader(io.StringIO(source.decode())))
    mapping = map_columns(header, FEATURES)
    assert mapping["missing"] == ["Fwd Header Length.1"]
    assert mapping["ambiguous"] == []
    header.remove("Flow Duration")
    assert "Flow Duration" in map_columns(header, FEATURES)["missing"]
    with pytest.raises(ParityInputError, match="Invalid schema sample size"):
        inspect_csv_schema(__file__, ROOT, sample_rows=0)


def test_cli_layout_audit_without_capture_claim(tmp_path, capsys):
    from scripts.audit_cicflow_v4 import main
    original = tmp_path / "historic.csv"
    v4 = tmp_path / "v4.csv"
    report = tmp_path / "comparison.json"
    original.write_bytes(make_csv(v4=False))
    v4.write_bytes(make_csv(v4=True))
    digest = hashlib.sha256(original.read_bytes()).hexdigest()
    status = main(["--reference", str(original), "--candidate", str(v4),
                   "--reference-sha256", digest, "--report", str(report)])
    assert status == 0
    result = json.loads(report.read_text())
    assert result["source_commit"] == PINNED_V4_COMMIT
    assert not result["same_capture_verified"]
    assert not result["layout_comparison"]["numerical_comparison_performed"]
    assert not result["raw_pcap_inference_authorized"]
    assert "10.0.0." not in capsys.readouterr().out
    assert "10.0.0." not in report.read_text()


def test_cli_rejects_bad_reference_hash_and_unpinned_candidate(tmp_path):
    from scripts.audit_cicflow_v4 import main
    original = tmp_path / "historic.csv"
    v4 = tmp_path / "v4.csv"
    original.write_bytes(make_csv(v4=False))
    v4.write_bytes(make_csv(v4=True))
    args = ["--reference", str(original), "--candidate", str(v4)]
    with pytest.raises(SystemExit) as e:
        main(args + ["--reference-sha256", "0" * 64])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        main(args + ["--candidate-commit", "0" * 40])
    assert e.value.code == 2
