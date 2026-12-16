"""Phase 4 offline ingestion tests with synthetic classic Ethernet PCAPs.

No real capture, sensitive traffic, saved CICIDS2017 test flows, or live network.
"""
from __future__ import annotations

import ipaddress
import json
import struct
import time

import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.services import network_service
from ml.risk_engine.frozen_inference import PHASE2G_CONFIG_SHA256
from streaming.pcap_inspector import PcapInputError, inspect_classic_pcap

KEY = "local-key-for-offline-ingestion-tests-only"
HEADERS = {"X-Guard-Demo-Key": KEY}
INGESTION = "/api/v1/ingestion"


def tcp_frame(src="10.1.2.3", dst="10.9.8.7", sport=53210, dport=443, flags=0x02):
    ip_src = ipaddress.IPv4Address(src).packed
    ip_dst = ipaddress.IPv4Address(dst).packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 12, 0, 64, 6, 0, ip_src, ip_dst)
    tcp = struct.pack("!HHIIHHHH", sport, dport, 0, 0, (5 << 12) | flags, 1024, 0, 0)
    return b"\0" * 12 + b"\x08\x00" + ip + tcp


def udp_frame(src="10.2.0.1", dst="10.2.0.2", sport=1000, dport=53):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 8, 0, 64, 17, 0,
                     ipaddress.IPv4Address(src).packed,
                     ipaddress.IPv4Address(dst).packed)
    udp = struct.pack("!HHHH", sport, dport, 8, 0)
    return b"\0" * 12 + b"\x08\x00" + ip + udp


def pcap(frames, endian="<", nanos=False, linktype=1):
    magic = (
        b"\x4d\x3c\xb2\xa1" if nanos and endian == "<" else
        b"\xa1\xb2\x3c\x4d" if nanos else
        b"\xd4\xc3\xb2\xa1" if endian == "<" else
        b"\xa1\xb2\xc3\xd4"
    )
    result = bytearray(magic + struct.pack(endian + "HHiiII", 2, 4, 0, 0, 65535, linktype))
    for index, frame in enumerate(frames):
        fraction = 200000000 if nanos else 200000
        result.extend(struct.pack(endian + "IIII", 1700000000 + index, fraction, len(frame), len(frame)))
        result.extend(frame)
    return bytes(result)


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", KEY)
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    monkeypatch.setenv("GUARD_DB_PATH", str(tmp_path / "alerts.sqlite3"))
    return TestClient(app)


def wait_for_job(client, ident):
    for _ in range(100):
        result = client.get(INGESTION + "/jobs/" + ident, headers=HEADERS)
        assert result.status_code == 200
        if result.json()["status"] in ("completed", "failed"):
            return result.json()
        time.sleep(0.01)
    pytest.fail("PCAP inspection did not reach terminal status")


def test_synthetic_bidirectional_tcp_and_udp_flow_observations():
    samples = [tcp_frame(), tcp_frame("10.9.8.7", "10.1.2.3", 443, 53210, 0x10), udp_frame()]
    marks = []
    output = inspect_classic_pcap(pcap(samples), lambda b, p, f: marks.append((b, p, f)))
    assert output["packets_seen"] == 3
    assert output["packets_supported"] == 3
    assert output["distinct_observed_flows"] == 2
    assert output["model_inference_permitted"] is False
    assert output["required_model_feature_count"] == 70
    assert output["verified_model_feature_count"] == 0
    tcp = output["flow_summaries"][0]
    assert tcp["protocol"] == "TCP"
    assert tcp["destination_port"] == 443
    assert tcp["packets_observed"] == 2
    assert tcp["forward_packets_observed"] == 1
    assert tcp["backward_packets_observed"] == 1
    assert tcp["tcp_syn_count_observed"] == 1
    assert tcp["ipv4_total_bytes_observed"] == 80
    assert round(tcp["duration_ms_observed"]) == 1000
    assert output["flow_summaries"][1]["protocol"] == "UDP"
    assert marks[-1] == (len(pcap(samples)), 3, 2)
    output_json = json.dumps(output)
    assert "10.1.2.3" not in output_json
    assert "10.9.8.7" not in output_json


@pytest.mark.parametrize("endian,nanos", [("<", False), (">", False), ("<", True), (">", True)])
def test_supported_endianness_and_timestamp_precision(endian, nanos):
    output = inspect_classic_pcap(pcap([udp_frame()], endian=endian, nanos=nanos))
    assert output["packets_seen"] == 1
    assert output["packets_supported"] == 1


@pytest.mark.parametrize("bad,part", [
    (b"", "between 24"),
    (b"\x0a\x0d\x0d\x0a" + b"\x00" * 20, "PCAPNG"),
    (b"invalid" + b"\0" * 20, "magic"),
    (pcap([tcp_frame()], linktype=101), "Ethernet"),
    (pcap([tcp_frame()])[:-1], "record length"),
    (pcap([]) + b"\0" * 4, "record header"),
])
def test_fail_closed_malformed_or_unsupported_capture(bad, part):
    with pytest.raises(PcapInputError, match=part):
        inspect_classic_pcap(bad)


def test_unsupported_ethernet_content_does_not_produce_model_features():
    ipv6_eth = b"\0" * 12 + b"\x86\xdd" + b"\0" * 40
    result = inspect_classic_pcap(pcap([ipv6_eth]))
    assert result["packets_seen"] == 1
    assert result["packets_supported"] == 0
    assert result["packets_skipped"] == 1
    assert result["flow_summaries"] == []
    assert result["model_inference_permitted"] is False


def test_protected_capture_jobs_progress_and_no_soc_alerts(client):
    sample = pcap([tcp_frame(), tcp_frame("10.9.8.7", "10.1.2.3", 443, 53210, 0x10)])
    assert client.post(INGESTION + "/pcap", data=sample,
                       headers={"Content-Type": "application/vnd.tcpdump.pcap"}).status_code == 401
    resp = client.post(INGESTION + "/pcap", content=sample,
                       headers={**HEADERS, "Content-Type": "application/vnd.tcpdump.pcap"})
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["model_inference_permitted"] is False
    job = wait_for_job(client, body["job_id"])
    assert job["status"] == "completed"
    assert job["progress_percent"] == 100
    assert job["bytes_processed"] == len(sample)
    assert job["result"]["packets_seen"] == 2
    assert job["result"]["distinct_observed_flows"] == 1
    assert client.get("/api/v1/soc/stats", headers=HEADERS).json()["total"] == 0
    assert client.get(INGESTION + "/jobs/" + body["job_id"]).status_code == 401


def test_broken_capture_becomes_failed_job_without_exposing_payload(client):
    corrupt = pcap([tcp_frame()])[:-2]
    response = client.post(INGESTION + "/pcap", content=corrupt,
                           headers={**HEADERS, "Content-Type": "application/octet-stream"})
    assert response.status_code == 202
    status = wait_for_job(client, response.json()["job_id"])
    assert status["status"] == "failed"
    assert status["result"] is None
    assert "record length" in status["error"]
    assert "10.1.2.3" not in status["error"]


def test_size_mime_job_id_and_key_validation(client):
    assert client.post(INGESTION + "/pcap", content=b"hello",
                       headers={**HEADERS, "Content-Type": "application/json"}).status_code == 415
    assert client.post(INGESTION + "/pcap", content=b"hi",
                       headers={**HEADERS, "Content-Type": "application/octet-stream"}).status_code == 422
    assert client.post(INGESTION + "/pcap", content=b"x" * (8 * 1024 * 1024 + 1),
                       headers={**HEADERS, "Content-Type": "application/octet-stream"}).status_code == 413
    assert client.get(INGESTION + "/jobs/not-a-uuid", headers=HEADERS).status_code == 422
    assert client.get(INGESTION + "/jobs/00000000-0000-0000-0000-000000000000",
                      headers=HEADERS).status_code == 404


def test_ingestion_schema_is_exact_frozen_schema(client):
    response = client.get(INGESTION + "/schema", headers=HEADERS)
    assert response.status_code == 200, response.text
    d = response.json()
    assert len(d["ordered_features"]) == 70
    assert d["required_feature_count"] == 70
    assert d["raw_pcap_compatible"] is False
    assert d["configuration_sha256"] == PHASE2G_CONFIG_SHA256
    assert client.get(INGESTION + "/schema").status_code == 401


def test_external_feature_bridge_uses_real_detector_path_and_soc(client, monkeypatch):
    # Tests only synthetic model evidence. The production loader enforces 70 names.
    class SyntheticEngine:
        feature_names = ["a", "b"]
        def analyze(self, matrix):
            return [{
                "alert": True, "predicted_class": "DDOS",
                "reported_label": "DDOS", "severity": "HIGH",
                "risk_score": 0.9, "risk_index": 95,
                "xgboost_attack_score": 0.95,
                "autoencoder_percentile": 0.5, "isolation_percentile": 0.3,
                "configuration_sha256": "a" * 64,
            } for _ in matrix]
    monkeypatch.setattr(network_service, "_ensemble_for", lambda _: SyntheticEngine())
    payload = {"flows": [{"a": 1.0, "b": 2.0}],
               "acknowledged_external_feature_provenance": True}
    response = client.post(INGESTION + "/features", json=payload, headers=HEADERS)
    assert response.status_code == 200, response.text
    assert response.json()["saved_alert_count"] == 1
    assert response.json()["ingestion_source"] == "externally_extracted_70_feature_json"
    assert response.json()["compatibility_evidence"] == "not_provided_or_independently_validated"
    assert client.get("/api/v1/soc/stats", headers=HEADERS).json()["total"] == 1
    payload["acknowledged_external_feature_provenance"] = False
    assert client.post(INGESTION + "/features", json=payload, headers=HEADERS).status_code == 422
    payload["acknowledged_external_feature_provenance"] = 1
    assert client.post(INGESTION + "/features", json=payload, headers=HEADERS).status_code == 422
    payload["acknowledged_external_feature_provenance"] = True
    payload["flows"] = [{"a": True, "b": 2}]
    assert client.post(INGESTION + "/features", json=payload, headers=HEADERS).status_code == 422


def test_documented_synthetic_capture_fixture_is_parsable():
    from scripts.create_synthetic_capture import synthetic_pcap
    parsed = inspect_classic_pcap(synthetic_pcap())
    assert parsed["packets_seen"] == 4
    assert parsed["packets_supported"] == 4
    assert parsed["distinct_observed_flows"] == 2
    assert parsed["model_inference_permitted"] is False
    assert parsed["flow_summaries"][0]["forward_packets_observed"] == 2
    assert parsed["flow_summaries"][0]["backward_packets_observed"] == 1


def test_frozen_feature_parity_audit_is_numeric_only_and_fail_closed():
    from pathlib import Path
    from streaming.parity import compare_feature_batches, frozen_feature_names, ParityInputError
    features = frozen_feature_names(Path(__file__).resolve().parents[1])
    assert len(features) == 70
    first = {name: float(i) for i, name in enumerate(features)}
    reference = {"flows": [first, first]}
    matched = compare_feature_batches(reference, reference, features)
    assert matched["numeric_comparison_passed"] is True
    assert matched["values_compared"] == 140
    assert matched["raw_pcap_inference_authorized"] is False
    assert "BLOCKED" in matched["release_gate"]

    broken = {"flows": [dict(first), dict(first)]}
    broken["flows"][1][features[1]] += 2.0
    result = compare_feature_batches(reference, broken, features)
    assert result["numeric_comparison_passed"] is False
    assert result["features_with_mismatches"] == 1
    assert result["mismatch_counts_by_feature"][features[1]] == 1
    assert result["first_20_mismatches"][0]["row_index"] == 1
    assert result["raw_pcap_inference_authorized"] is False

    with pytest.raises(ParityInputError, match="row counts"):
        compare_feature_batches(reference, {"flows": [first]}, features)
    with pytest.raises(ParityInputError, match="wrong feature"):
        compare_feature_batches(reference, {"flows": [{}, {}]}, features)
    with pytest.raises(ParityInputError, match="finite"):
        bad = dict(first)
        bad[features[0]] = True
        compare_feature_batches(reference, {"flows": [bad, first]}, features)
    with pytest.raises(ParityInputError, match="tolerance"):
        compare_feature_batches(reference, reference, features, rel_tol=-1)

    extreme_ref = {name: 0.0 for name in features}
    extreme_other = dict(extreme_ref)
    extreme_ref[features[0]] = 1e308
    extreme_other[features[0]] = -1e308
    overflow = compare_feature_batches(
        {"flows": [extreme_ref]}, {"flows": [extreme_other]}, features
    )
    assert overflow["numeric_comparison_passed"] is False
    assert overflow["maximum_abs_difference_by_feature"][features[0]] is None
    json.dumps(overflow, allow_nan=False)


def test_authenticated_phase4b_gate_is_explicitly_blocked(client):
    response = client.get(INGESTION + "/compatibility", headers=HEADERS)
    assert response.status_code == 200, response.text
    gate = response.json()
    assert gate["status"] == "BLOCKED_UNVERIFIED_EXTRACTOR_PARITY"
    assert gate["features_inventoried"] == 70
    assert gate["features_semantically_verified"] == 0
    assert gate["independent_reference_cases_verified"] == 0
    assert gate["raw_pcap_inference_authorized"] is False
    assert gate["compatibility_scoring_enabled"] is False
    assert len(gate["feature_inventory"]) == 70
    assert all(r["semantic_parity_status"] == "UNVERIFIED" for r in gate["feature_inventory"])
    assert client.get(INGESTION + "/compatibility").status_code == 401
