"""Create a tiny *synthetic* Ethernet capture for checking Capture Lab wiring.

No network interface is read. Addresses are documentation-only RFC1918 hosts.
This file must never be treated as realistic attack or benign test evidence.

Run from project root:
    python -m scripts.create_synthetic_capture
"""
from __future__ import annotations

import argparse
import ipaddress
import struct
from pathlib import Path


def _tcp(src, dst, src_port, dst_port, flags):
    sip = ipaddress.IPv4Address(src).packed
    dip = ipaddress.IPv4Address(dst).packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, sip, dip)
    transport = struct.pack("!HHIIHHHH", src_port, dst_port, 0, 0,
                            (5 << 12) | flags, 4096, 0, 0)
    return b"\x00" * 12 + b"\x08\x00" + ip + transport


def _udp():
    sip = ipaddress.IPv4Address("192.168.10.10").packed
    dip = ipaddress.IPv4Address("192.168.10.53").packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 2, 0, 64, 17, 0, sip, dip)
    transport = struct.pack("!HHHH", 51201, 53, 8, 0)
    return b"\x00" * 12 + b"\x08\x00" + ip + transport


def synthetic_pcap() -> bytes:
    frames = [
        _tcp("192.168.10.10", "192.168.10.11", 50000, 443, 0x02),
        _tcp("192.168.10.11", "192.168.10.10", 443, 50000, 0x12),
        _tcp("192.168.10.10", "192.168.10.11", 50000, 443, 0x10),
        _udp(),
    ]
    file = bytearray(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        file.extend(struct.pack("<IIII", 1700000000 + index, 100000, len(frame), len(frame)))
        file.extend(frame)
    return bytes(file)


def main() -> int:
    parser = argparse.ArgumentParser(description="Create offline SYNTHETIC inspection fixture")
    parser.add_argument("--output", type=Path, default=Path("synthetic_guard_capture.pcap"))
    args = parser.parse_args()
    args.output.write_bytes(synthetic_pcap())
    print(f"SYNTHETIC capture created: {args.output}")
    print("No real packet capture, model inference, or detection evidence.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
