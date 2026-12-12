#!/usr/bin/env python3
"""Offline device keys, portable context opening and signed edit proposals.

This utility has no network calls and never sends a private key to Skylee.
Use private encrypted storage for the key directory and opened plaintext.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"backend"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from skylee.crypto import b64
from skylee.sovereign.credentials import decode64
from skylee.sovereign.documents import canonical
from skylee.sovereign.frontier_common import sha
from skylee.sovereign.portable import Delta, VERSION, decrypt_snapshot


def read(path, maximum):
    with path.open("rb") as stream:
        raw = stream.read(maximum+1)
    if len(raw) > maximum:
        raise ValueError("Input exceeds its bounded format")
    return json.loads(raw)


def write_private(path, value):
    # Exclusive creation and restrictive mode: never clobber a key or user file.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(canonical(value)+b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("keys"); create.add_argument("--directory", type=Path, required=True)
    opening = commands.add_parser("open")
    opening.add_argument("--package", type=Path, required=True); opening.add_argument("--keys", type=Path, required=True)
    opening.add_argument("--trusted-signer", required=True); opening.add_argument("--out", type=Path, required=True)
    signing = commands.add_parser("sign-edits")
    signing.add_argument("--snapshot", type=Path, required=True); signing.add_argument("--edits", type=Path, required=True)
    signing.add_argument("--keys", type=Path, required=True); signing.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "keys":
        args.directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        receiver, signer = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        private = {"recipient_private_key": b64(receiver.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())),
                   "device_signing_private_key": b64(signer.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))}
        public = {"recipient_public_key": b64(receiver.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
                  "device_signing_public_key": b64(signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))}
        write_private(args.directory/"device.private.json", private)
        write_private(args.directory/"device.public.json", public)
        print("Created separate private and public device key files. Submit only device.public.json fields.")
        return
    keys = read(args.keys, 1024)
    if args.action == "open":
        value = read(args.package, 240_000); package = value.get("package", value)
        snapshot = decrypt_snapshot(package, decode64(keys["recipient_private_key"], 32), args.trusted_signer)
        write_private(args.out, {"package_sha256": sha(package), "snapshot": snapshot,
                                "device_signing_public_key": package["header"]["device_signing_public_key"]})
        print("Opened and authenticated the selected context. The output contains private plaintext.")
        return
    exported = read(args.snapshot, 180_000); edits = read(args.edits, 144_000)
    if not isinstance(edits, dict) or set(edits) != {"changes"} or not isinstance(edits["changes"], list):
        raise ValueError("Edits must contain a changes array of item_id and text")
    items = {item["id"]: item for item in exported["snapshot"]["items"]}
    changes = []
    for item in edits["changes"]:
        if set(item) != {"item_id", "text"} or item["item_id"] not in items:
            raise ValueError("Edit is not bound to an exported item")
        changes.append({**item, "base_sha256": items[item["item_id"]]["base_sha256"]})
    delta = Delta.model_validate({"version": VERSION, "package_sha256": exported["package_sha256"],
                                 "snapshot_id": exported["snapshot"]["snapshot_id"], "changes": changes})
    signer = Ed25519PrivateKey.from_private_bytes(decode64(keys["device_signing_private_key"], 32))
    if b64(signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)) != exported["device_signing_public_key"]:
        raise ValueError("Wrong signing device for this snapshot")
    body = delta.model_dump(mode="json")
    write_private(args.out, {"delta": body, "signature": b64(signer.sign(canonical(body)))})
    print("Signed offline edits. Review current source bindings before submitting portable.merge.")


if __name__ == "__main__":
    main()
