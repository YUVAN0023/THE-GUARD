"""Artifact-attested, privacy-preserving CICFlowMeter comparison case.

Provenance and numerical agreement are necessary, not sufficient, conditions
for a verified 70-feature extractor. NEVER unlock raw-PCAP model inference.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from streaming.cicflow_csv import compare_cicflowmeter_csv, MAX_CSV_BYTES
from streaming.parity import ParityInputError

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
MAX_CAPTURE = 8 * 1024 * 1024
MAX_BINARY = 128 * 1024 * 1024

MANIFEST_FIELDS = {
    "manifest_version", "role", "capture_sha256", "csv_sha256",
    "binary_sha256", "source_commit", "source_repository",
    "extractor_version_claim", "runtime_environment",
    "flow_timeout_microseconds", "activity_timeout_microseconds",
    "reference_run_is_independent", "notes",
}


def digest_file(path: Path | str, *, limit: int) -> str:
    """Hash a bounded file in a streaming manner without persisting bytes."""
    path = Path(path)
    if not path.is_file():
        raise ParityInputError("Required local artifact is missing")
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            count += len(chunk)
            if count > limit:
                raise ParityInputError("Artifact exceeds local research size limit")
            h.update(chunk)
    if count == 0:
        raise ParityInputError("Empty artifact is not acceptable")
    return h.hexdigest()


def _manifest(raw: bytes, role: str) -> dict:
    if len(raw) > 8192:
        raise ParityInputError("Provenance manifest too large")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ParityInputError("Manifest must be valid UTF-8 JSON") from exc
    if not isinstance(parsed, dict) or set(parsed) != MANIFEST_FIELDS:
        raise ParityInputError("Manifest fields must match the documented schema exactly")
    if parsed["manifest_version"] != 1 or parsed["role"] != role:
        raise ParityInputError("Wrong manifest role or schema version")
    for key in ("capture_sha256", "csv_sha256", "binary_sha256"):
        if not isinstance(parsed[key], str) or not HEX64.fullmatch(parsed[key]):
            raise ParityInputError(f"Invalid {key}")
    if not isinstance(parsed["source_commit"], str) or not HEX40.fullmatch(parsed["source_commit"]):
        raise ParityInputError("Extractor source_commit must be a pinned 40-digit Git SHA")
    if not isinstance(parsed["source_repository"], str) or not parsed["source_repository"].startswith("https://github.com/") or len(parsed["source_repository"]) > 200:
        raise ParityInputError("Explicit HTTPS GitHub source URL required")
    if any(not isinstance(parsed[k], str) or not 1 <= len(parsed[k]) <= 200 for k in (
        "extractor_version_claim", "runtime_environment",
    )):
        raise ParityInputError("Extractor version and runtime must be identified")
    if not isinstance(parsed["notes"], str) or len(parsed["notes"]) > 500:
        raise ParityInputError("Manifest notes too long")
    for key in ("flow_timeout_microseconds", "activity_timeout_microseconds"):
        value = parsed[key]
        if type(value) is not int or not 0 < value < 10**10:
            raise ParityInputError(f"Invalid {key}")
    if type(parsed["reference_run_is_independent"]) is not bool:
        raise ParityInputError("reference_run_is_independent must be a JSON boolean")
    return parsed


def evaluate_attested_pair(*, project_root: Path | str, capture_path: Path | str,
                           reference_csv_path: Path | str, candidate_csv_path: Path | str,
                           reference_binary_path: Path | str, candidate_binary_path: Path | str,
                           reference_manifest_path: Path | str, candidate_manifest_path: Path | str,
                           rel_tol: float = 1e-5, abs_tol: float = 1e-5) -> dict:
    """Evidence checks plus exact identity matching and 70-feature numeric audit."""
    capture_sha = digest_file(capture_path, limit=MAX_CAPTURE)
    csv_paths = (Path(reference_csv_path), Path(candidate_csv_path))
    csv_bytes = []
    for path in csv_paths:
        if path.stat().st_size > MAX_CSV_BYTES:
            raise ParityInputError("Feature CSV too large")
        raw = path.read_bytes()
        if not raw:
            raise ParityInputError("Feature CSV is empty")
        csv_bytes.append(raw)
    manifests = [
        _manifest(Path(reference_manifest_path).read_bytes(), "reference"),
        _manifest(Path(candidate_manifest_path).read_bytes(), "candidate"),
    ]
    binary_shas = [
        digest_file(reference_binary_path, limit=MAX_BINARY),
        digest_file(candidate_binary_path, limit=MAX_BINARY),
    ]
    for i, manifest in enumerate(manifests):
        if manifest["capture_sha256"] != capture_sha:
            raise ParityInputError("Manifest references a different capture")
        if manifest["csv_sha256"] != hashlib.sha256(csv_bytes[i]).hexdigest():
            raise ParityInputError("Feature CSV fingerprint mismatch")
        if manifest["binary_sha256"] != binary_shas[i]:
            raise ParityInputError("Extractor binary fingerprint mismatch")

    result = compare_cicflowmeter_csv(
        csv_bytes[0], csv_bytes[1], root=project_root, rel_tol=rel_tol, abs_tol=abs_tol,
    )
    independent_binary = binary_shas[0] != binary_shas[1]
    independent_source = (
        manifests[0]["source_commit"] != manifests[1]["source_commit"]
        or manifests[0]["source_repository"] != manifests[1]["source_repository"]
    )
    # Self-reported independence is only an operator assertion, not proof.
    source_independence_declared = (
        manifests[0]["reference_run_is_independent"]
        and manifests[1]["reference_run_is_independent"]
    )
    return {
        **result,
        "capture_sha256": capture_sha,
        "reference_provenance": {
            "source_repository": manifests[0]["source_repository"],
            "source_commit": manifests[0]["source_commit"],
            "binary_sha256": binary_shas[0],
            "version_claim": manifests[0]["extractor_version_claim"],
            "flow_timeout_microseconds": manifests[0]["flow_timeout_microseconds"],
            "activity_timeout_microseconds": manifests[0]["activity_timeout_microseconds"],
        },
        "candidate_provenance": {
            "source_repository": manifests[1]["source_repository"],
            "source_commit": manifests[1]["source_commit"],
            "binary_sha256": binary_shas[1],
            "version_claim": manifests[1]["extractor_version_claim"],
            "flow_timeout_microseconds": manifests[1]["flow_timeout_microseconds"],
            "activity_timeout_microseconds": manifests[1]["activity_timeout_microseconds"],
        },
        "artifact_hashes_verified": True,
        "different_binary_observed": independent_binary,
        "different_source_observed": independent_source,
        "operator_declares_independent_runs": source_independence_declared,
        "sufficient_trusted_parity_cases": False,
        "model_inference_permitted": False,
        "raw_pcap_inference_authorized": False,
        "release_gate": "BLOCKED_NEEDS_INDEPENDENT_REFERENCE_CASES_AND_EXTERNAL_GENERALIZATION",
        "caution": (
            "Source and file hashes prove only local artifact consistency. "
            "Run provenance is self-declared; comparing one capture, even with "
            "exact numeric parity, does not establish a reliable extractor or "
            "authorize frozen model scoring. No test data was opened."
        ),
    }
