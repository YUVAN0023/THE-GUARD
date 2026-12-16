"""Show machine-readable 70-feature frozen CICFlowMeter compatibility inventory.

    python -m scripts.show_feature_inventory
    python -m scripts.show_feature_inventory --output feature_inventory.json

This is feature-definition guidance, not a validated PCAP extractor.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from streaming.feature_inventory import feature_inventory


def main(argv=None):
    parser = argparse.ArgumentParser(description="List all frozen model features and semantic parity risks")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    inventory = feature_inventory(root)
    document = {
        "feature_count": len(inventory),
        "model_compatibility_verified": False,
        "raw_pcap_inference_authorized": False,
        "features": inventory,
        "note": "A complete feature list is not numerical or semantic compatibility evidence.",
    }
    content = json.dumps(document, indent=2, allow_nan=False) + "\n"
    if args.output is not None:
        args.output.write_text(content, encoding="utf-8")
    else:
        print(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
