"""Recipient-encrypted context snapshots and signed, conflict-preserving returns.

Private device keys stay in the offline client. Imported changes become new
reviewed notes; no retained source, model weight, operating system or key policy
is overwritten. This package format is not a boot image or TPM attestation.
"""
from __future__ import annotations

from datetime import datetime, timezone
from difflib import SequenceMatcher
import hashlib
import os
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import StrictBool, Field

from ..crypto import b64
from .credentials import decode64
from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha
from .provenance import ReceiptSigner


VERSION = "skylee-offline-context-v1"


class Seal(Request):
    title: str = Field(min_length=3, max_length=200)
    sources: list[Quote] = Field(min_length=1, max_length=16)
    recipient_public_key: str = Field(min_length=44, max_length=44)
    device_signing_public_key: str = Field(min_length=44, max_length=44)
    owner_approved_export: StrictBool


class Change(Request):
    item_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    base_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    text: str = Field(max_length=8000)


class Delta(Request):
    version: str = Field(pattern=r"^skylee-offline-context-v1$")
    package_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    snapshot_id: UUID
    changes: list[Change] = Field(min_length=1, max_length=16)


class Current(Request):
    item_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    evidence: Quote


class Merge(Request):
    package_id: UUID
    delta: Delta
    signature: str = Field(min_length=88, max_length=88)
    current_sources: list[Current] = Field(min_length=1, max_length=16)
    owner_reviewed_current_bindings: StrictBool


OPERATIONS = {"portable.seal": Seal, "portable.merge": Merge}
CONSENTS = {name: "desktop_sync" for name in OPERATIONS}


def _key(private, peer, salt, header):
    shared = private.exchange(X25519PublicKey.from_public_bytes(peer))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"skylee-offline-context-v1\x00"+canonical(header)).derive(shared)


def encrypt_snapshot(snapshot, recipient, device_signer, signer):
    raw = canonical(snapshot)
    if len(raw) > 144_000:
        raise ValueError("Portable context is limited to 144 KiB of canonical plaintext")
    peer = decode64(recipient, 32); decode64(device_signer, 32)
    ephemeral = X25519PrivateKey.generate()
    header = {"version": VERSION, "snapshot_id": snapshot["snapshot_id"],
              "recipient_public_key": recipient, "device_signing_public_key": device_signer,
              "ephemeral_public_key": b64(ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
              "salt": b64(os.urandom(32)), "nonce": b64(os.urandom(12)),
              "algorithm": "X25519-HKDF-SHA256-AES256GCM", "hardware_attested": False}
    key = _key(ephemeral, peer, decode64(header["salt"], 32), header)
    ciphertext = AESGCM(key).encrypt(decode64(header["nonce"], 12), raw, canonical(header))
    body = {"header": header, "ciphertext": b64(ciphertext)}
    return {**body, "signing_public_key": signer.public, "signature": b64(signer.key.sign(canonical(body)))}


def decrypt_snapshot(package, recipient_private_key, trusted_signer):
    import json
    if len(canonical(package)) > 220_000 or set(package) != {"header", "ciphertext", "signing_public_key", "signature"}:
        raise ValueError("Invalid portable package")
    if package["signing_public_key"] != trusted_signer:
        raise ValueError("The package signer must be pinned independently")
    header = package["header"]
    expected = {"version", "snapshot_id", "recipient_public_key", "device_signing_public_key", "ephemeral_public_key", "salt", "nonce", "algorithm", "hardware_attested"}
    if set(header) != expected or header["version"] != VERSION or header["algorithm"] != "X25519-HKDF-SHA256-AES256GCM" or header["hardware_attested"] is not False:
        raise ValueError("Unsupported portable header")
    try:
        Ed25519PublicKey.from_public_bytes(decode64(trusted_signer, 32)).verify(decode64(package["signature"], 64), canonical({"header": header, "ciphertext": package["ciphertext"]}))
    except InvalidSignature as error:
        raise ValueError("Invalid portable package signature") from error
    private = X25519PrivateKey.from_private_bytes(recipient_private_key)
    if b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)) != header["recipient_public_key"]:
        raise ValueError("Wrong portable recipient")
    key = _key(private, decode64(header["ephemeral_public_key"], 32), decode64(header["salt"], 32), header)
    plaintext = AESGCM(key).decrypt(decode64(header["nonce"], 12), decode64(package["ciphertext"], maximum=144_016), canonical(header))
    if len(plaintext) > 144_000:
        raise ValueError("Portable plaintext exceeds limit")
    snapshot = json.loads(plaintext)
    if canonical(snapshot) != plaintext or snapshot["snapshot_id"] != header["snapshot_id"] or snapshot["version"] != VERSION:
        raise ValueError("Snapshot binding mismatch")
    if not isinstance(snapshot.get("items"), list) or not 1 <= len(snapshot["items"]) <= 16:
        raise ValueError("Malformed snapshot items")
    return snapshot


def merge_text(base, current, proposed):
    """Conservative three-way line merge: conflicting edits preserve all branches."""
    texts = (base, current, proposed)
    if any(not isinstance(text, str) or len(text) > 8000 or len(text.splitlines()) > 400 for text in texts):
        raise ValueError("Three-way merge is bounded to 8,000 characters / 400 lines")
    if current == proposed:
        return {"status": "identical", "text": current, "conflicts": []}
    if current == base:
        return {"status": "offline_only", "text": proposed, "conflicts": []}
    if proposed == base:
        return {"status": "server_only", "text": current, "conflicts": []}
    original = base.splitlines(keepends=True)
    def edits(text):
        other = text.splitlines(keepends=True)
        return [(a, b, other[c:d]) for op, a, b, c, d in SequenceMatcher(a=original, b=other, autojunk=False).get_opcodes() if op != "equal"]
    left, right = edits(current), edits(proposed)
    conflicts = []
    for a, b, replacement in left:
        for c, d, other in right:
            overlaps = max(a, c) < min(b, d) or a == b and c <= a <= d or c == d and a <= c <= b
            if overlaps and (a, b, replacement) != (c, d, other):
                conflicts.append({"current_lines": [a, b], "offline_lines": [c, d]})
    if conflicts:
        return {"status": "conflict", "base": base, "current": current, "proposed": proposed, "conflicts": conflicts}
    combined = {(a, b, tuple(lines)) for a, b, lines in left+right}
    result = list(original)
    for a, b, lines in sorted(combined, reverse=True):
        result[a:b] = lines
    merged = "".join(result)
    if len(merged) > 8000:
        raise ValueError("Merged note exceeds limit")
    return {"status": "merged_nonoverlapping", "text": merged, "conflicts": []}


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("desktop_sync")
    sources = Sources(ctx)
    if isinstance(request, Seal):
        if not request.owner_approved_export:
            raise ValueError("An explicit private export approval is required")
        bindings = [await sources.quote(q) for q in request.sources]
        items = [{"id": sha(q.model_dump(mode="json")), "binding": binding, "text": q.text,
                  "base_sha256": hashlib.sha256(q.text.encode()).hexdigest()}
                 for q, binding in zip(request.sources, bindings, strict=True)]
        if len({i["id"] for i in items}) != len(items):
            raise ValueError("Duplicate export span")
        snapshot = {"version": VERSION, "snapshot_id": str(uuid4()), "title": request.title,
                    "created_at": datetime.now(timezone.utc).isoformat(), "items": items,
                    "scope": "selected_owner_context", "includes_model_weights": False, "bootable_image": False}
        package = encrypt_snapshot(snapshot, request.recipient_public_key, request.device_signing_public_key, ReceiptSigner(ctx.settings))
        # The server records the source bindings; only the client can decrypt the export.
        value = {"package": package, "request": request.model_dump(mode="json"), "snapshot_sha256": sha(snapshot),
                 "item_ids": [i["id"] for i in items], "package_sha256": sha(package)}
        await sources.revalidate()
        rid = await save_replay_record(ctx, "portable.package", value, [q.source_id for q in request.sources])
        return {"record_id": str(rid), "kind": "portable.package", "package_sha256": sha(package), "package": package,
                "limits": "Recipient-encrypted selected context, not a model export, bootable OS, hardware seal or remote deletion guarantee."}
    if not request.owner_reviewed_current_bindings:
        raise ValueError("The owner must review the exact current source bindings")
    descriptor = await ctx.store.describe(request.package_id, "portable.package")
    if descriptor["metadata"].get("encrypted_bytes", 0) > 300_000:
        raise ValueError("Portable record exceeds its private read bound")
    value = (await ctx.store.get(request.package_id, "portable.package"))["payload"]
    package = value["package"]
    delta = request.delta
    if delta.package_sha256 != sha(package) or str(delta.snapshot_id) != package["header"]["snapshot_id"]:
        raise ValueError("Offline delta is bound to another package")
    try:
        Ed25519PublicKey.from_public_bytes(decode64(package["header"]["device_signing_public_key"], 32)).verify(
            decode64(request.signature, 64), canonical(delta.model_dump(mode="json")))
    except InvalidSignature as error:
        # A device-signature rejection is a permanent input error, not a
        # transient provider or infrastructure failure that should be retried.
        raise ValueError("Invalid offline delta signature") from error
    original = Seal.model_validate(value["request"])
    base = {sha(q.model_dump(mode="json")): q for q in original.sources}
    current = {row.item_id: row.evidence for row in request.current_sources}
    if len({c.item_id for c in delta.changes}) != len(delta.changes) or len(current) != len(request.current_sources) or set(current) != {c.item_id for c in delta.changes}:
        raise ValueError("Each unique offline change needs exactly one current source")
    outputs, parents = [], [request.package_id]
    for change in delta.changes:
        if change.item_id not in base:
            raise ValueError("Unknown offline snapshot item")
        old = base[change.item_id]
        await sources.quote(old)
        if hashlib.sha256(old.text.encode()).hexdigest() != change.base_sha256:
            raise ValueError("Offline change's base digest differs from the exported text")
        binding = await sources.quote(current[change.item_id])
        merged = merge_text(old.text, current[change.item_id].text, change.text)
        outputs.append({"item_id": change.item_id, "current_binding": binding, **merged})
        parents.append(current[change.item_id].source_id)
    result = {"package_id": str(request.package_id), "delta_sha256": sha(delta.model_dump(mode="json")),
              "device_signature_valid": True, "notes": outputs, "overwritten_sources": 0,
              "automatic_model_updates": False, "current_source_relationship": "owner_reviewed_mapping"}
    await sources.revalidate()
    rid = await save_replay_record(ctx, "portable.notes", result, parents)
    # Duplicate signed deltas fail atomically at the existing publication fence.
    await ctx.crypto_claim("portable.delta", UUID(bytes=bytes.fromhex(result["delta_sha256"])[:16]), result["delta_sha256"], rid)
    return {"record_id": str(rid), "kind": "portable.notes", "payload_sha256": sha(result), **result}
