#!/usr/bin/env python3
"""Verify a software-signed competence certificate offline with a pinned key."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"backend"))
from skylee.sovereign.credentials import verify_certificate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--trusted-signer", required=True)
    parser.add_argument("--audience", required=True)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(300001)
    if len(raw) > 300000:
        raise ValueError("Credential bundle exceeds 300 KiB")
    value = json.loads(raw)
    result = verify_certificate(value.get("certificate", value), args.trusted_signer, args.audience, value.get("disclosures", []))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
