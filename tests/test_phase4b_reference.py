"""Phase 4B: extractor provenance and flow-level feature parity tests.

Synthetic self-comparison is NEVER trusted CICFlowMeter reference evidence.
No private captures, CICIDS2017 test rows, or trained model are accessed.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path

import pytest

from scripts.create_synthetic_capture import synthetic_pcap
from streaming.cicflow_csv import (
    ALIASES,
    MAX_CSV_BYTES,
    compare_cicflowmeter_csv,
    load_cicflowmeter_csv,
)
from streaming.parity import ParityInputError, frozen_feature_names
from streaming.reference_audit import evaluate_attested_pair

ROOT = Path(__file__).resolve().parents[1]
FEATURES = frozen_feature_names(ROOT)
META = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]


def csv_fixture(*, mode="legacy", reverse=False, altered=None, duplicates=False,
                bad_identity=False, omit_double=False):
    """Produce controlled CSVs with actual legacy or Java alias headings."""
    if mode == "java":
        columns = ["Src IP", "Src Port", "Dst IP", "Protocol", "Timestamp"]
        names = []
        for name in FEATURES:
            if name == "Fwd Header Length.1":
                if not omit_double:
                    names.append("Fwd Header Length")
            else:
                names.append(ALIASES.get(name, (name,))[0])
        columns += names
    else:
        columns = META + [name for name in FEATURES if not omit_double or name != "Fwd Header Length.1"]
    row_ids = [
        ("10.0.0.1", "10001", "10.0.0.2", "443", "6", "03/07/2017 10:00:00"),
        ("10.0.0.3", "20002", "10.0.0.4", "53", "17", "03/07/2017 10:00:01"),
    ]
    if duplicates:
        row_ids[1] = row_ids[0]
    if bad_identity:
        row = list(row_ids[1])
        row[2] = "10.0.0.9"
        row_ids[1] = tuple(row)
    contents = []
    for idx, fields in enumerate(row_ids):
        data = {name: float(pos + idx) for pos, name in enumerate(FEATURES)}
        data["Destination Port"] = int(fields[3])
        data["Fwd Header Length"] = 24.0
        data["Fwd Header Length.1"] = 24.0
        if altered and idx == altered[0]:
            data[altered[1]] = altered[2]
        if mode == "java":
            meta = [fields[0], fields[1], fields[2], fields[4], fields[5]]
        else:
            meta = list(fields)
        values = [str(data[name]) for name in FEATURES
                  if not omit_double or name != "Fwd Header Length.1"]
        contents.append(meta + values)
    if reverse:
        contents.reverse()
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(columns)
    writer.writerows(contents)
    return output.getvalue().encode("utf-8")


def test_strict_java_aliases_match_historical_names_when_values_equal():
    reference = csv_fixture()
    candidate = csv_fixture(mode="java", reverse=True)
    parsed = load_cicflowmeter_csv(candidate, FEATURES)
    assert parsed["row_count"] == 2
    assert parsed["alias_columns"]["Destination Port"] == "Dst Port"
    assert parsed["alias_columns"]["Total Fwd Packets"] == "Total Fwd Packet"
    assert parsed["alias_columns"]["Fwd Header Length.1"] == "Fwd Header Length"
    report = compare_cicflowmeter_csv(reference, candidate, root=ROOT)
    assert report["flow_alignment_passed"] is True
    assert report["numeric_comparison_passed"] is True
    assert report["rows_compared"] == 2
    assert report["values_compared"] == 140
    assert report["raw_pcap_inference_authorized"] is False
    assert "BLOCKED" in report["release_gate"]


def test_mismatch_is_reported_without_leaking_ip_addresses():
    original = csv_fixture()
    different = csv_fixture(mode="java", altered=(1, "Flow Duration", 123456.0))
    report = compare_cicflowmeter_csv(original, different, root=ROOT)
    assert report["flow_alignment_passed"] is True
    assert report["numeric_comparison_passed"] is False
    assert report["mismatch_counts_by_feature"] == {"Flow Duration": 1}
    assert "10.0.0." not in json.dumps(report)
    assert report["first_20_mismatches"][0]["row_index"] in (0, 1)
    assert report["raw_pcap_inference_authorized"] is False


def test_mismatched_direction_does_not_fall_back_to_row_order():
    report = compare_cicflowmeter_csv(csv_fixture(), csv_fixture(bad_identity=True), root=ROOT)
    assert report["flow_alignment_passed"] is False
    assert report["reference_only_flows"] == report["candidate_only_flows"] == 1
    assert report["raw_pcap_inference_authorized"] is False
    assert "first_20_mismatches" not in report


@pytest.mark.parametrize("mode", ["java", "legacy"])
def test_missing_duplicate_forward_header_must_hard_fail(mode):
    with pytest.raises(ParityInputError, match="Two explicit Fwd Header Length"):
        load_cicflowmeter_csv(csv_fixture(mode=mode, omit_double=True), FEATURES)


def test_duplicate_forward_header_disagreement_is_error():
    bad = csv_fixture(altered=(0, "Fwd Header Length.1", 99.0))
    with pytest.raises(ParityInputError, match="duplicated forward-header"):
        load_cicflowmeter_csv(bad, FEATURES)


def test_nonfinite_invalid_width_duplicate_identity_bad_encoding():
    for bad in [
        csv_fixture(altered=(1, "Flow Bytes/s", "Infinity")),
        csv_fixture(altered=(0, "Flow Duration", "NaN")),
    ]:
        with pytest.raises(ParityInputError, match="nonfinite"):
            load_cicflowmeter_csv(bad, FEATURES)
    with pytest.raises(ParityInputError, match="Duplicate direction"):
        load_cicflowmeter_csv(csv_fixture(duplicates=True), FEATURES)
    with pytest.raises(ParityInputError, match="width mismatch"):
        load_cicflowmeter_csv(csv_fixture() + b"bad,row\n", FEATURES)
    with pytest.raises(ParityInputError, match="UTF-8"):
        load_cicflowmeter_csv(b"\xff\xff", FEATURES)
    with pytest.raises(ParityInputError, match="size limit"):
        load_cicflowmeter_csv(b"x" * (MAX_CSV_BYTES + 1), FEATURES)


def build_attested_case(tmp_path, *, candidate=None):
    capture = tmp_path / "fixture.pcap"
    capture.write_bytes(synthetic_pcap())
    reference = tmp_path / "reference.csv"
    observed = tmp_path / "candidate.csv"
    reference.write_bytes(csv_fixture())
    observed.write_bytes(candidate if candidate is not None else csv_fixture(mode="java", reverse=True))
    bins = [tmp_path / "reference-tool.jar", tmp_path / "candidate-tool.jar"]
    for index, path in enumerate(bins):
        path.write_bytes(b"synthetic-not-a-jar-" + bytes([index]))
    manifests = []
    for role, file, binary, commit in zip(
        ("reference", "candidate"), (reference, observed), bins, ("a" * 40, "b" * 40)
    ):
        m = tmp_path / f"{role}.json"
        payload = {
            "manifest_version": 1,
            "role": role,
            "capture_sha256": hashlib.sha256(capture.read_bytes()).hexdigest(),
            "csv_sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "source_commit": commit,
            "source_repository": "https://github.com/ahlashkari/CICFlowMeter",
            "extractor_version_claim": "synthetic-test-only",
            "runtime_environment": "synthetic-test-no-executable-run",
            "flow_timeout_microseconds": 120_000_000,
            "activity_timeout_microseconds": 5_000_000,
            "reference_run_is_independent": True,
            "notes": "Not a trusted reference. Test fixtures only.",
        }
        m.write_text(json.dumps(payload), encoding="utf-8")
        manifests.append(m)
    return {
        "project_root": ROOT,
        "capture_path": capture,
        "reference_csv_path": reference,
        "candidate_csv_path": observed,
        "reference_binary_path": bins[0],
        "candidate_binary_path": bins[1],
        "reference_manifest_path": manifests[0],
        "candidate_manifest_path": manifests[1],
    }


def test_attested_pair_reports_hashes_and_never_certifies(tmp_path):
    kwargs = build_attested_case(tmp_path)
    report = evaluate_attested_pair(**kwargs)
    assert report["artifact_hashes_verified"] is True
    assert report["numeric_comparison_passed"] is True
    assert report["different_binary_observed"] is True
    assert report["operator_declares_independent_runs"] is True
    assert report["sufficient_trusted_parity_cases"] is False
    assert report["raw_pcap_inference_authorized"] is False
    assert report["model_inference_permitted"] is False
    assert "BLOCKED" in report["release_gate"]
    json.dumps(report, allow_nan=False)
    assert "10.0.0." not in json.dumps(report)


def test_tampered_csv_capture_binary_or_manifest_fails_closed(tmp_path):
    params = build_attested_case(tmp_path)
    for key, mutation in [
        ("reference_csv_path", b"bad"),
        ("capture_path", b"tamper"),
        ("candidate_binary_path", b"tamper"),
    ]:
        path = params[key]
        previous = path.read_bytes()
        path.write_bytes(previous + mutation)
        with pytest.raises(ParityInputError, match="fingerprint|different capture"):
            evaluate_attested_pair(**params)
        path.write_bytes(previous)

    manifest = params["reference_manifest_path"]
    payload = json.loads(manifest.read_text())
    payload["source_commit"] = "main"
    manifest.write_text(json.dumps(payload))
    with pytest.raises(ParityInputError, match="source_commit"):
        evaluate_attested_pair(**params)


def test_manifest_role_and_type_validation(tmp_path):
    params = build_attested_case(tmp_path)
    manifest = params["candidate_manifest_path"]
    original = json.loads(manifest.read_text())
    for change in [{"role": "reference"}, {"reference_run_is_independent": 1},
                   {"activity_timeout_microseconds": -1}, {"extra": "unapproved"}]:
        manifest.write_text(json.dumps({**original, **change}))
        with pytest.raises(ParityInputError):
            evaluate_attested_pair(**params)


def test_feature_inventory_covers_exact_frozen_order_without_claiming_parity():
    from streaming.feature_inventory import GROUPS, feature_inventory
    items = feature_inventory(ROOT)
    assert len(items) == 70
    assert [item["name"] for item in items] == FEATURES
    assert sum(len(group) for group in GROUPS.values()) == 70
    assert all(item["semantic_parity_status"] == "UNVERIFIED" for item in items)
    assert not any(item["header_only_inspector_verified_for_model"] for item in items)
    assert items[0]["name"] == "Destination Port"
    duplicate = next(item for item in items if item["name"] == "Fwd Header Length.1")
    assert "duplicate" in duplicate["semantic_warning"].lower()
    assert next(item for item in items if item["name"] == "CWE Flag Count")["source_aliases_reviewed"] == ["CWR Flag Count"]


def test_attested_pair_same_binary_is_not_independent(tmp_path):
    params = build_attested_case(tmp_path)
    path = params["candidate_binary_path"]
    manifest = params["candidate_manifest_path"]
    path.write_bytes(params["reference_binary_path"].read_bytes())
    payload = json.loads(manifest.read_text())
    payload["binary_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(payload))
    report = evaluate_attested_pair(**params)
    assert report["numeric_comparison_passed"]
    assert report["different_binary_observed"] is False
    assert report["sufficient_trusted_parity_cases"] is False
    assert report["raw_pcap_inference_authorized"] is False


def test_port_metadata_cannot_contradict_model_feature():
    payload = csv_fixture(altered=(0, "Destination Port", 9999))
    with pytest.raises(ParityInputError, match="destination port metadata/feature"):
        load_cicflowmeter_csv(payload, FEATURES)
