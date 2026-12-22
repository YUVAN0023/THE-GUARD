"""Offline verification of downloaded THE GUARD research JSON evidence.

Verifies internal file checksum and locally linked SHA-256 audit entries.
Does NOT authenticate the server, human analyst, time, model, source capture,
or independently establish legal chain of custody.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from backend.database.soc_audit import GENESIS, MODEL_FIELDS, _hash_entry, note_digest, model_evidence_digest

MAX_EVIDENCE_BYTES = 4 * 1024 * 1024


class EvidenceVerificationError(ValueError):
    pass


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def verify_evidence_export(envelope: dict) -> dict:
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
        raise EvidenceVerificationError("Not a THE GUARD evidence envelope")
    payload = envelope["payload"]
    check = hashlib.sha256(_canonical(payload)).hexdigest()
    if check != envelope.get("payload_sha256"):
        raise EvidenceVerificationError("Evidence payload SHA-256 mismatch")
    if payload.get("schema_version") != 1:
        raise EvidenceVerificationError("Unsupported case evidence schema")
    case = payload.get("alert")
    history = payload.get("history")
    chain = payload.get("audit_events")
    integrity = payload.get("audit_integrity")
    if not isinstance(case, dict) or not isinstance(history, list) or not isinstance(chain, list) or not isinstance(integrity, dict):
        raise EvidenceVerificationError("Missing evidence or audit record")
    identifier = case.get("id")
    if not isinstance(identifier, str) or not identifier:
        raise EvidenceVerificationError("Missing alert identifier")
    try:
        digest = model_evidence_digest(case)
    except (KeyError, ValueError, TypeError) as exc:
        raise EvidenceVerificationError("Missing or invalid immutable model evidence") from exc
    if digest != integrity.get("model_evidence_seal_sha256"):
        raise EvidenceVerificationError("Original model evidence no longer matches local seal")
    if integrity.get("model_evidence_seal_origin") not in ("recorded", "legacy_import"):
        raise EvidenceVerificationError("Unknown model seal provenance")
    if not chain:
        raise EvidenceVerificationError("No audit entries to verify")
    previous = GENESIS
    legacy = 0
    for index, event in enumerate(chain, 1):
        if not isinstance(event, dict):
            raise EvidenceVerificationError("Malformed audit entry")
        if (event.get("alert_id") != identifier or event.get("sequence") != index
                or event.get("previous_hash") != previous
                or event.get("entry_hash") != _hash_entry(event)):
            raise EvidenceVerificationError("Audit chain mismatch in evidence file")
        if event.get("origin") == "legacy_import":
            legacy += 1
        previous = event["entry_hash"]
    if (integrity.get("verified") is not True or integrity.get("event_count") != len(chain)
            or integrity.get("head_sha256") != previous
            or integrity.get("legacy_events") != legacy):
        raise EvidenceVerificationError("Exported audit checkpoint mismatch")
    if chain[-1].get("new_status") != case.get("status"):
        raise EvidenceVerificationError("Exported status inconsistent with audit chain")
    linked = [item for item in chain if item.get("source_event_id") is not None]
    if len(linked) != len(history):
        raise EvidenceVerificationError("Activity timeline length does not match audit chain")
    include_notes = envelope.get("notes_included") is True
    if not include_notes and "analyst_note" in case:
        raise EvidenceVerificationError("Redacted export unexpectedly includes current note")
    for item, source in zip(history, linked):
        if not isinstance(item, dict):
            raise EvidenceVerificationError("Malformed activity row")
        for field in ("occurred_at", "action", "previous_status", "new_status", "note_sha256"):
            if item.get(field) != source.get(field):
                raise EvidenceVerificationError("Activity row not consistent with sealed audit")
        if include_notes:
            if not isinstance(item.get("note"), str) or note_digest(item["note"]) != item["note_sha256"]:
                raise EvidenceVerificationError("Analyst note does not match recorded digest")
        elif "note" in item:
            raise EvidenceVerificationError("Redacted evidence contains a note body")
    if include_notes and case.get("analyst_note") != history[-1].get("note"):
        raise EvidenceVerificationError("Current analyst note does not match last activity")
    return {
        "local_checksum_verified": True,
        "local_audit_chain_verified": True,
        "alert_id": identifier,
        "entries": len(chain),
        "legacy_imports": legacy,
        "head_sha256": previous,
        "authenticated": False,
        "warning": "Internal checksums only; no trusted signature, timestamp or independent chain of custody.",
    }


def verify_file(path: str | Path) -> dict:
    file = Path(path)
    if not file.is_file() or file.stat().st_size > MAX_EVIDENCE_BYTES or file.stat().st_size == 0:
        raise EvidenceVerificationError("Evidence file missing, empty or over the 4 MiB limit")
    try:
        parsed = json.loads(
            file.read_text(encoding="utf-8-sig"),
            parse_constant=lambda token: (_ for _ in ()).throw(ValueError("Nonfinite JSON value")),
        )
    except (OSError, UnicodeError, ValueError) as exc:
        raise EvidenceVerificationError("Unreadable or invalid evidence JSON") from exc
    return verify_evidence_export(parsed)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify local checksum/audit, not source authenticity")
    parser.add_argument("evidence_file", type=Path)
    args = parser.parse_args(argv)
    try:
        result = verify_file(args.evidence_file)
    except (EvidenceVerificationError, KeyError, TypeError, ValueError) as exc:
        parser.exit(2, "LOCAL EVIDENCE CHECK FAILED: " + str(exc) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
