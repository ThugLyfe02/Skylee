#!/usr/bin/env python3
"""Explicit offline LoRA/steering worker. All input files remain local."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from skylee.sovereign.training import (OfflineConfig, directory_digest, evaluate_steering, extract_contrastive_vectors,
                                        train_preferences)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    digest = commands.add_parser("digest", help="Hash a materialized local safetensors model tree")
    digest.add_argument("model", type=Path)
    for name in ("train", "extract-steering", "evaluate-steering"):
        command = commands.add_parser(name)
        command.add_argument("--dataset", required=True, type=Path)
        command.add_argument("--config", required=True, type=Path)
        command.add_argument("--output", required=True, type=Path)
        if name == "extract-steering":
            command.add_argument("--layers", nargs="+", required=True, type=int)
            command.add_argument("--max-pairs", type=int, default=32)
        if name == "evaluate-steering":
            command.add_argument("--manifest", required=True, type=Path)
            command.add_argument("--artifact-sha256", required=True)
            command.add_argument("--layer", required=True, type=int)
            command.add_argument("--multiplier", type=float, default=1.0)
            command.add_argument("--norm-cap", type=float, default=0.05)
            command.add_argument("--max-cases", type=int, default=16)
            command.add_argument("--max-new-tokens", type=int, default=256)
    args = parser.parse_args()
    if args.command == "digest":
        print(directory_digest(args.model, model=True))
        return
    if args.config.stat().st_size > 64000:
        parser.error("configuration exceeds 64 KiB")
    config = OfflineConfig.model_validate_json(args.config.read_text())
    if args.command == "train":
        manifest = train_preferences(args.dataset, config, args.output)
    elif args.command == "extract-steering":
        manifest = extract_contrastive_vectors(args.dataset, config, args.output, args.layers, args.max_pairs)
    else:
        manifest = evaluate_steering(args.dataset, config, args.output, args.manifest, args.artifact_sha256,
                                     args.layer, args.multiplier, args.norm_cap, args.max_cases, args.max_new_tokens)
    print(json.dumps({"state": manifest["state"], "manifest": str((args.output / "manifest.json").resolve()),
                      "activation_allowed": False}))


if __name__ == "__main__":
    main()
