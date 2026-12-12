"""Explicit recipient canaries: signed, inspectable and deliberately removable.

Original numbers/clauses are not rewritten. A recovered canary is evidence of a
variant token, not proof that its intended recipient caused a disclosure.
"""
from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import json
import re
import textwrap
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field, StrictBool, model_validator

from ..crypto import b64, canonical, un64
from .documents import Request, source_pages
from .frontier_common import Sources, bounded_file, sha
from .provenance import ReceiptSigner

MAX_INPUT = 1024 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
PREFIX = "SKYLEE-CANARY-v1:"
TOKEN = re.compile(r"\[SKYLEE-CANARY-v1:([A-Za-z0-9_=-]{50,1500})\.([A-Za-z0-9_=-]{86,88})\]")


class Recipient(Request):
    reference: str = Field(min_length=1, max_length=200)


class Issue(Request):
    file_id: UUID
    file_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    recipients: list[Recipient] = Field(min_length=1, max_length=4)
    owner_authorized: StrictBool

    @model_validator(mode="after")
    def acknowledged(self):
        if not self.owner_authorized or len({x.reference for x in self.recipients}) != len(self.recipients):
            raise ValueError("Each distinct recipient variant needs explicit owner authorization")
        return self


class Inspect(Request):
    candidate_file_id: UUID
    issuance_ids: list[UUID] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def distinct(self):
        if len(set(self.issuance_ids)) != len(self.issuance_ids):
            raise ValueError("Duplicate issuance")
        return self


OPERATIONS = {"canary.issue": Issue, "canary.inspect": Inspect}
CONSENTS = {}


def token_for(signer, document_sha256, recipient_reference, batch_id):
    salt = b64(__import__("os").urandom(32))
    claims = {"version": "skylee-recipient-canary-v1", "canary_id": str(uuid4()),
              "batch_id": str(batch_id), "source_sha256": document_sha256,
              "recipient_commitment": sha([salt, recipient_reference]),
              "issued_at": datetime.now(timezone.utc).isoformat()}
    body = canonical(claims)
    token = f"[{PREFIX}{b64(body)}.{b64(signer.key.sign(b'skylee-canary-v1\x00' + body))}]"
    return token, {"claims": claims, "recipient_reference": recipient_reference,
                   "recipient_salt": salt, "public_key": signer.public, "token": token}


def check_token(token, public_key):
    match = TOKEN.fullmatch(token)
    if not match:
        raise ValueError("Invalid canary framing")
    body, signature = un64(match[1]), un64(match[2])
    if len(body) > 1100 or len(signature) != 64:
        raise ValueError("Canary exceeds protocol limits")
    Ed25519PublicKey.from_public_bytes(un64(public_key)).verify(signature, b"skylee-canary-v1\x00" + body)
    claims = json.loads(body)
    if canonical(claims) != body or claims.get("version") != "skylee-recipient-canary-v1":
        raise ValueError("Invalid canary claims")
    return claims


def apply_canary(data, mime, token):
    receipt = "Recipient copy verification\nThis copy carries an owner-issued canary.\n" + token
    if mime in {"text/plain", "text/markdown"}:
        # Validate UTF-8, preserve all original bytes (including exact figures).
        data.decode("utf-8", errors="strict")
        return data + ("\n\n" + receipt + "\n").encode(), ".txt", "text/plain"
    if mime != "application/pdf":
        raise ValueError("Canary issuing supports UTF-8 text, Markdown and PDF")
    import pymupdf
    # Reject hidden-layer/redaction risk before issuing an apparently clean copy.
    source_pages(data)
    with pymupdf.open(stream=data, filetype="pdf") as doc:
        if doc.is_encrypted or not 1 <= len(doc) <= 40:
            raise ValueError("Canary PDF exceeds page/encryption policy")
        page = doc.new_page(width=595, height=842)
        wrapped = "\n".join(textwrap.wrap(receipt, 85, replace_whitespace=False))
        remaining = page.insert_textbox(pymupdf.Rect(40, 50, 555, 792), wrapped, fontsize=8, fontname="cour")
        if remaining < 0:
            raise ValueError("Canary receipt does not fit the appended page")
        return doc.tobytes(garbage=4, deflate=True), ".pdf", "application/pdf"


def candidate_text(data, mime):
    if mime == "application/pdf":
        # Only current visible page evidence, never historical xref extraction.
        return "\n".join(source_pages(data).values())
    if mime in {"text/plain", "text/markdown"}:
        return data.decode("utf-8", errors="strict")
    raise ValueError("Canary inspection supports text and current visible PDF text")


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown canary operation")
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Issue):
        data, metadata = await bounded_file(ctx, request.file_id, request.file_sha256, MAX_INPUT)
        signer, batch_id = ReceiptSigner(ctx.settings), uuid4()
        variants, artifacts, total = [], [], 0
        for index, recipient in enumerate(request.recipients, start=1):
            token, manifest = token_for(signer, metadata["sha256"], recipient.reference, batch_id)
            artifact, extension, mime = await asyncio.to_thread(apply_canary, data, metadata["mime_type"], token)
            total += len(artifact)
            if total > MAX_OUTPUT:
                raise ValueError("Recipient variants exceed the aggregate artifact budget")
            digest = hashlib.sha256(artifact).hexdigest()
            path = f"recipient-copy-{index}{extension}"
            variants.append({**manifest, "artifact_sha256": digest, "artifact_bytes": len(artifact), "path": path})
            artifacts.append({"path": path, "mime_type": mime, "bytes": len(artifact), "sha256": digest,
                              "content_base64": base64.b64encode(artifact).decode("ascii")})
        result = {"version": "recipient-copy-issuance-v1", "batch_id": str(batch_id),
                  "source_id": str(request.file_id), "source_sha256": metadata["sha256"], "variants": variants,
                  "method": "visible signed appended receipt; original clauses and numeric text unchanged",
                  "network_callbacks": False, "active_content_sanitized": False,
                  "robust_to_removal_or_paraphrase": False,
                  "limits": ["A canary can be removed or copied into another file.",
                      "A screenshot or OCR detects only markers retained in its visible region.",
                      "Cryptographic authentication cannot prove who disclosed a file."]}
        rid = await ctx.store.create("canary.issuance", result, parents=[request.file_id])
        return {"record_id": str(rid), "status": "completed", **result, "artifacts": artifacts}
    sources = Sources(ctx)
    manifests = [(await sources.get(x, "canary.issuance"))["payload"] for x in request.issuance_ids]
    data, metadata = await bounded_file(ctx, request.candidate_file_id, maximum=MAX_OUTPUT)
    text = await asyncio.to_thread(candidate_text, data, metadata["mime_type"])
    tokens = {m.group() for m in TOKEN.finditer(re.sub(r"[\t\r\n ]", "", text))}
    if len(tokens) > 64:
        raise ValueError("Candidate contains too many canary markers")
    matches = []
    for issuance_id, manifest in zip(request.issuance_ids, manifests):
        for variant in manifest["variants"]:
            if variant["token"] not in tokens:
                continue
            claims = check_token(variant["token"], variant["public_key"])
            if claims != variant["claims"] or sha([variant["recipient_salt"], variant["recipient_reference"]]) != claims["recipient_commitment"]:
                raise ValueError("Canary manifest commitment mismatch")
            matches.append({"issuance_id": str(issuance_id), "canary_id": claims["canary_id"],
                            "recipient_reference": variant["recipient_reference"],
                            "signature_valid": True,
                            "exact_issued_artifact": metadata["sha256"] == variant["artifact_sha256"],
                            "recipient_caused_disclosure_proven": False})
    await sources.revalidate()
    result = {"version": "recipient-canary-inspection-v1", "candidate_sha256": metadata["sha256"],
              "matches": matches, "markers_observed": len(tokens), "searched_issuances": len(manifests),
              "negative_result_means_no_leak": False, "cross_owner_search_performed": False,
              "interpretation": "A match authenticates an owner-issued variant token, not the actor or path of disclosure."}
    rid = await ctx.store.create("canary.inspection", result, parents=[request.candidate_file_id, *request.issuance_ids])
    return {"record_id": str(rid), **result}
