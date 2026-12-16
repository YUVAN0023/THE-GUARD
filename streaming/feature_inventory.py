"""Reviewed inventory for all 70 pinned CICIDS2017 flow feature names.

Grouping and units guide reference audits; they are NOT proof of semantic
compatibility and are not used to fabricate feature values.
"""
from __future__ import annotations

from pathlib import Path

from streaming.cicflow_csv import ALIASES
from streaming.parity import ParityInputError, frozen_feature_names

GROUPS = {
    "endpoint": ("Destination Port",),
    "timing_duration": ("Flow Duration",),
    "directional_packet_counts": ("Total Fwd Packets", "Total Backward Packets"),
    "directional_total_lengths": ("Total Length of Fwd Packets", "Total Length of Bwd Packets"),
    "forward_packet_lengths": ("Fwd Packet Length Max", "Fwd Packet Length Min",
                               "Fwd Packet Length Mean", "Fwd Packet Length Std"),
    "backward_packet_lengths": ("Bwd Packet Length Max", "Bwd Packet Length Min",
                                "Bwd Packet Length Mean", "Bwd Packet Length Std"),
    "flow_rates": ("Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"),
    "inter_arrival": (
        "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
        "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    ),
    "directional_headers": (
        "Fwd PSH Flags", "Fwd URG Flags", "Fwd Header Length",
        "Bwd Header Length", "Fwd Header Length.1",
    ),
    "global_packet_lengths": ("Min Packet Length", "Max Packet Length",
                              "Packet Length Mean", "Packet Length Std",
                              "Packet Length Variance", "Average Packet Size"),
    "tcp_flags": ("FIN Flag Count", "SYN Flag Count", "RST Flag Count",
                  "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
                  "CWE Flag Count", "ECE Flag Count"),
    "down_up_ratio": ("Down/Up Ratio",),
    "segment_lengths": ("Avg Fwd Segment Size", "Avg Bwd Segment Size"),
    "subflows": ("Subflow Fwd Packets", "Subflow Fwd Bytes",
                 "Subflow Bwd Packets", "Subflow Bwd Bytes"),
    "tcp_initial_window": ("Init_Win_bytes_forward", "Init_Win_bytes_backward"),
    "forward_payload_and_min_header": ("act_data_pkt_fwd", "min_seg_size_forward"),
    "activity_idle": (
        "Active Mean", "Active Std", "Active Max", "Active Min",
        "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
    ),
}

KEY_SEMANTIC_WARNINGS = {
    "Flow Duration": "Microsecond time unit; flow boundaries/timeout affect value.",
    "Fwd Header Length.1": "Historical duplicate column; must physically exist, not be invented.",
    "CWE Flag Count": "Historical spelling; Java FlowFeature calls this CWR Flag Count.",
    "Flow Bytes/s": "Zero-duration division can produce Inf; reject, do not silently impute.",
    "Flow Packets/s": "Zero-duration division can produce Inf; reject, do not silently impute.",
    "Fwd PSH Flags": "Historical CICFlowMeter flag-count bugs can change values.",
    "FIN Flag Count": "FIN termination/flag-count bugs differ by implementation/version.",
    "Init_Win_bytes_forward": "TCP initial-window semantics and absent TCP directions must match.",
    "Down/Up Ratio": "Known implementation/version differences; do not assume formula parity.",
    "Active Mean": "Active/idle threshold and timestamp calculations are version-sensitive.",
    "Idle Mean": "Active/idle threshold and timestamp calculations are version-sensitive.",
    "Total Length of Fwd Packets": "May use transport payload rather than IPv4 total length; inspect source.",
    "Total Length of Bwd Packets": "May use transport payload rather than IPv4 total length; inspect source.",
}


def _unit(feature: str, group: str) -> str:
    if group in ("timing_duration", "inter_arrival", "activity_idle"):
        return "microseconds_or_microsecond_statistics"
    if feature == "Flow Bytes/s":
        return "bytes_per_second"
    if feature.endswith("Packets/s"):
        return "packets_per_second"
    if feature == "Packet Length Variance":
        return "bytes_squared"
    if group in ("directional_total_lengths", "forward_packet_lengths",
                 "backward_packet_lengths", "global_packet_lengths",
                 "directional_headers", "segment_lengths",
                 "tcp_initial_window", "forward_payload_and_min_header"):
        return "bytes_or_count_as_named"
    if group == "subflows":
        return "packets_or_bytes_as_named"
    if group in ("down_up_ratio", "endpoint"):
        return "dimensionless_or_port"
    return "count"


def feature_inventory(root: str | Path) -> list[dict]:
    names = frozen_feature_names(root)
    observed = [name for group in GROUPS.values() for name in group]
    if len(observed) != 70 or len(set(observed)) != 70 or set(observed) != set(names):
        raise ParityInputError("Feature inventory no longer matches pinned 70-feature schema")
    lookup = {name: group for group, members in GROUPS.items() for name in members}
    return [
        {
            "index": index,
            "name": feature,
            "group": lookup[feature],
            "unit_guidance": _unit(feature, lookup[feature]),
            "source_aliases_reviewed": list(ALIASES.get(feature, ())),
            "semantic_warning": KEY_SEMANTIC_WARNINGS.get(
                feature,
                "Verify calculation, units, flow segmentation and special cases against pinned Java source.",
            ),
            "header_only_inspector_verified_for_model": False,
            "semantic_parity_status": "UNVERIFIED",
        }
        for index, feature in enumerate(names)
    ]
