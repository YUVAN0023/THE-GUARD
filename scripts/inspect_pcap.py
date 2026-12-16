"""Offline classic-PCAP inspection CLI. Never scores raw captures.

    python -m scripts.inspect_pcap path/to/authorized_capture.pcap

A deliberately conservative header-only inspection. Does not save packets,
source/destination IP addresses, credentials or CICIDS2017 feature matrices.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from streaming.pcap_inspector import MAX_PCAP_BYTES, PcapInputError, inspect_classic_pcap


def main() -> int:
    parser = argparse.ArgumentParser(description="THE GUARD: local, header-only classic PCAP inspection")
    parser.add_argument("capture", type=Path, help="Classic Ethernet PCAP from an authorized source")
    args = parser.parse_args()
    with args.capture.open("rb") as file:
        data = file.read(MAX_PCAP_BYTES + 1)
    if len(data) > MAX_PCAP_BYTES:
        parser.error("Capture exceeds 8 MiB limit")
    try:
        summary = inspect_classic_pcap(data)
    except PcapInputError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
