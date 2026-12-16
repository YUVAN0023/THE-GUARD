"""Strict, bounded classic-PCAP offline inspector (not a CICFlowMeter clone).

Supports Ethernet -> IPv4 -> unfragmented TCP/UDP. Collects coarse,
packet-header-derived flow *observations* only. It intentionally NEVER emits a
70-feature model vector or infers missing/ambiguous CICIDS2017 features.
No payload content or source/destination IP address is returned or persisted.
"""
from __future__ import annotations

import io
import ipaddress
import math
import struct
from collections import defaultdict
from datetime import datetime, timezone

MAX_PCAP_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 50000
MAX_FLOWS = 2500
MAX_RESULTS = 100
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class PcapInputError(ValueError):
    """Unsupported or corrupt capture; never auto-repair missing packets."""


def _decode_packet(data: bytes):
    """Return a supported IP transport header tuple or None."""
    if len(data) < 14:
        return None
    ethertype = struct.unpack_from("!H", data, 12)[0]
    offset = 14
    for _ in range(2):  # common 802.1Q / 802.1ad stacked VLAN tags
        if ethertype not in (0x8100, 0x88A8, 0x9100):
            break
        if len(data) < offset + 4:
            return None
        ethertype = struct.unpack_from("!H", data, offset + 2)[0]
        offset += 4
    if ethertype != 0x0800 or len(data) < offset + 20:
        return None
    first = data[offset]
    version, ihl = first >> 4, (first & 15) * 4
    if version != 4 or ihl < 20 or len(data) < offset + ihl:
        return None
    total = struct.unpack_from("!H", data, offset + 2)[0]
    if total < ihl:
        return None
    flags_frag = struct.unpack_from("!H", data, offset + 6)[0]
    if flags_frag & 0x3FFF:  # any fragment offset or MF bit
        return None
    proto = data[offset + 9]
    if proto not in (6, 17):
        return None
    src = data[offset + 12:offset + 16]
    dst = data[offset + 16:offset + 20]
    l4 = offset + ihl
    if proto == 6:
        if total < ihl + 20 or len(data) < l4 + 20:
            return None
        source_port, destination_port = struct.unpack_from("!HH", data, l4)
        tcp_len = ((data[l4 + 12] >> 4) & 15) * 4
        if tcp_len < 20 or total < ihl + tcp_len or len(data) < l4 + tcp_len:
            return None
        flags = data[l4 + 13]
    else:
        if total < ihl + 8 or len(data) < l4 + 8:
            return None
        source_port, destination_port = struct.unpack_from("!HH", data, l4)
        flags = 0
    # IP total_length is a header-derived proxy; it is NOT guaranteed to match
    # CICFlowMeter packet-length definitions or bidirectional session rules.
    return src, dst, source_port, destination_port, proto, total, flags


def inspect_classic_pcap(payload: bytes, on_progress=None):
    if not isinstance(payload, bytes) or not 24 <= len(payload) <= MAX_PCAP_BYTES:
        raise PcapInputError("Capture must be a classic PCAP file between 24 bytes and 8 MiB")
    if payload[:4] == b"\x0a\x0d\x0d\x0a":
        raise PcapInputError("PCAPNG is not supported; export classic Ethernet PCAP first")
    format_spec = MAGIC.get(payload[:4])
    if format_spec is None:
        raise PcapInputError("Unsupported classic PCAP magic")
    endian, timestamp_divisor = format_spec
    major, minor, zone, precision, snaplen, network = struct.unpack_from(endian + "HHiiII", payload, 4)
    if major != 2 or minor != 4:
        raise PcapInputError("Unsupported PCAP version (requires 2.4)")
    if network != 1:
        raise PcapInputError("Only Ethernet (DLT_EN10MB) classic PCAP is supported")
    if snaplen < 14 or snaplen > 262144:
        raise PcapInputError("Unsupported PCAP snap length")

    flows = {}
    unsupported = defaultdict(int)
    total_packets = 0
    accepted = 0
    position = 24
    if on_progress:
        on_progress(position, total_packets, len(flows))
    while position < len(payload):
        if len(payload) - position < 16:
            raise PcapInputError("Truncated PCAP record header")
        sec, fraction, caplen, original_length = struct.unpack_from(endian + "IIII", payload, position)
        position += 16
        total_packets += 1
        if total_packets > MAX_PACKETS:
            raise PcapInputError("Packet limit exceeded (max 50,000)")
        if fraction >= timestamp_divisor:
            raise PcapInputError("Invalid PCAP timestamp fraction")
        if caplen > snaplen or caplen > original_length or caplen > len(payload) - position:
            raise PcapInputError("Truncated or invalid PCAP record length")
        packet = _decode_packet(payload[position:position + caplen])
        position += caplen
        if packet is None:
            unsupported["unsupported_or_truncated_packets"] += 1
        else:
            src, dst, sport, dport, proto, ip_length, flags = packet
            forward = (src, sport, dst, dport, proto)
            reverse = (dst, dport, src, sport, proto)
            if forward in flows:
                key, direction = forward, "fwd"
            elif reverse in flows:
                key, direction = reverse, "bwd"
            else:
                if len(flows) >= MAX_FLOWS:
                    raise PcapInputError("Distinct-flow limit exceeded (max 2,500)")
                key, direction = forward, "fwd"
                flows[key] = {
                    "first": sec + fraction / timestamp_divisor,
                    "last": sec + fraction / timestamp_divisor,
                    "packet_count": 0,
                    "fwd_packets": 0, "bwd_packets": 0,
                    "ip_length_sum": 0, "tcp_syn_count": 0, "tcp_rst_count": 0,
                    "protocol": "TCP" if proto == 6 else "UDP",
                    "destination_port": dport,
                }
            item = flows[key]
            stamp = sec + fraction / timestamp_divisor
            item["first"] = min(item["first"], stamp)
            item["last"] = max(item["last"], stamp)
            item["packet_count"] += 1
            item[direction + "_packets"] += 1
            item["ip_length_sum"] += ip_length
            if flags & 0x02:
                item["tcp_syn_count"] += 1
            if flags & 0x04:
                item["tcp_rst_count"] += 1
            accepted += 1
        if on_progress and (total_packets % 100 == 0 or position == len(payload)):
            on_progress(position, total_packets, len(flows))

    # Output deliberately omits IPs, timestamps, payload, MACs, and feature rows.
    samples = []
    for n, item in enumerate(flows.values()):
        if n >= MAX_RESULTS:
            break
        samples.append({
            "flow_id": f"flow-{n + 1:04d}",
            "protocol": item["protocol"],
            "destination_port": item["destination_port"],
            "packets_observed": item["packet_count"],
            "forward_packets_observed": item["fwd_packets"],
            "backward_packets_observed": item["bwd_packets"],
            "duration_ms_observed": round(max(0.0, item["last"] - item["first"]) * 1000, 3),
            "ipv4_total_bytes_observed": item["ip_length_sum"],
            "tcp_syn_count_observed": item["tcp_syn_count"],
            "tcp_rst_count_observed": item["tcp_rst_count"],
        })
    if on_progress:
        on_progress(len(payload), total_packets, len(flows))
    return {
        "capture_format": "classic_pcap_ethernet",
        "compatibility": "unverified_header_observations_only",
        "model_inference_permitted": False,
        "required_model_feature_count": 70,
        "verified_model_feature_count": 0,
        "packets_seen": total_packets,
        "packets_supported": accepted,
        "packets_skipped": total_packets - accepted,
        "skipped_reasons": dict(unsupported),
        "distinct_observed_flows": len(flows),
        "flow_summaries": samples,
        "flow_summaries_truncated": len(flows) > MAX_RESULTS,
        "notice": (
            "These are coarse header observations, NOT CICFlowMeter-compatible 70-feature vectors. "
            "No ML prediction or SOC alert was generated. Comparing against a separately validated "
            "extractor and trusted feature data is required before enabling raw-PCAP inference."
        ),
    }
