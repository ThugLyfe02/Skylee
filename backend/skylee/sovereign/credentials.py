"""Source-replayed, software-signed competence receipts with selective disclosure.

This is an authenticated assertion by the configured gateway signer. Merkle
membership hides undisclosed salted values but is not a zero-knowledge proof
of execution. No zkVM, hardware attestation or factual-truth claim is emitted.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import math
import os
import re
from typing import Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import StrictBool, Field, model_validator

from ..crypto import b64
from .documents import Request, canonical
from .frontier_common import save_replay_record, sha, pointer_value
from .provenance import ReceiptSigner
# Freeze the disclosure schema independently from the expanding Studio allowlist.
class Computation(Request):
    record_id: UUID
    family: Literal["geometry", "transition", "belief", "interrogation", "abstraction", "trajectory", "tournament", "artifact", "structural", "mechanism", "tensor", "immune", "market", "jurisdiction", "goal", "dialect", "survival", "spectral", "conjecture", "automata", "prior_art", "chaos", "hardware", "structuring", "governor", "voice", "spatial", "consolidation", "adaptive", "royalty", "shield", "compute", "axiom_world", "axiom_glue", "axiom_fork", "axiom_match", "axiom_premises", "axiom_negotiate", "axiom_meta", "axiom_protocol", "axiom_defense", "axiom_factory", "axiom_audio"]



def decode64(value: str, length=None, maximum=300_000):
    if not isinstance(value, str) or len(value) > (maximum+2)//3*4 or not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", value):
        raise ValueError("Invalid bounded base64url value")
    try:
        raw = base64.b64decode(value, altchars=b"-_", validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("Invalid base64url encoding") from error
    if b64(raw) != value or len(raw) > maximum or length is not None and len(raw) != length:
        raise ValueError("Noncanonical base64url or invalid size")
    return raw


class Assertion(Request):
    id: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,47}$")
    label: str = Field(min_length=4, max_length=240)
    computation_index: int = Field(strict=True, ge=0, le=3)
    pointer: str = Field(min_length=1, max_length=200, pattern=r"^/")
    comparison: Literal["equal", "at_most", "at_least"]
    expected: bool | float | str

    @model_validator(mode="after")
    def bounded(self):
        if isinstance(self.expected, str) and len(self.expected) > 200:
            raise ValueError("Expected scalar exceeds limit")
        return self


class Issue(Request):
    # The compiled adapter validates each family before decrypting the record.
    computations: list[Computation] = Field(min_length=1, max_length=4)
    assertions: list[Assertion] = Field(min_length=1, max_length=32)
    audience: str = Field(min_length=3, max_length=160)
    title: str = Field(min_length=4, max_length=240)
    expires_in_hours: int = Field(strict=True, ge=1, le=2160)
    owner_approved_disclosure: StrictBool


class Disclose(Request):
    credential_id: UUID
    credential_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    assertion_ids: list[str] = Field(min_length=1, max_length=32)
    owner_approved_disclosure: StrictBool


class Verify(Request):
    certificate: dict
    trusted_public_key: str = Field(min_length=44, max_length=44)
    expected_audience: str = Field(min_length=3, max_length=160)
    disclosures: list[dict] = Field(default_factory=list, max_length=32)


OPERATIONS = {"credential.issue": Issue, "credential.disclose": Disclose, "credential.verify": Verify}
CONSENTS = {}
CONDITIONAL_CONSENTS = {"credential.issue": {"computations": "consent scope of each selected replay family"}}


def required_consents(operation, payload):
    if operation != "credential.issue":
        return []
    from .discovery import scopes
    return scopes([Computation.model_validate(x) for x in payload.get("computations", [])])


def predicate(assertion, computation):
    observed = pointer_value(computation, assertion.pointer)
    if isinstance(observed, bool):
        if type(assertion.expected) is not bool or assertion.comparison != "equal":
            raise ValueError("Boolean assertions require equality to a boolean")
        return observed is assertion.expected, observed
    if isinstance(observed, str):
        if not isinstance(assertion.expected, str) or assertion.comparison != "equal" or len(observed) > 200:
            raise ValueError("Text assertions require bounded literal equality")
        return hmac.compare_digest(observed.encode(), assertion.expected.encode()), observed
    if type(observed) not in (int, float) or not math.isfinite(observed) or isinstance(assertion.expected, (bool, str)):
        raise ValueError("Assertion must select a finite numeric, boolean or short text scalar")
    expected = assertion.expected
    return {"equal": observed == expected, "at_most": observed <= expected, "at_least": observed >= expected}[assertion.comparison], observed


def leaf(index, salt, value):
    return hashlib.sha256(b"skylee-v6-credential-leaf\x00"+index.to_bytes(4, "big")+salt+canonical(value)).digest()


def tree(leaves):
    if not 1 <= len(leaves) <= 32 or any(len(v) != 32 for v in leaves):
        raise ValueError("Credential tree must contain 1..32 digests")
    layers = [leaves]
    while len(layers[-1]) > 1:
        values = layers[-1]
        layers.append([hashlib.sha256(b"skylee-v6-credential-node\x00"+values[i]+values[min(i+1, len(values)-1)]).digest()
                       for i in range(0, len(values), 2)])
    return layers


def proof_for(layers, index):
    proof = []
    for values in layers[:-1]:
        sibling = index-1 if index % 2 else min(index+1, len(values)-1)
        proof.append(values[sibling].hex()); index //= 2
    return proof


def verify_certificate(certificate, trusted, audience, disclosures=(), now=None):
    if len(canonical(certificate)) > 48_000 or set(certificate) != {"claims", "public_key", "signature"}:
        raise ValueError("Invalid certificate envelope")
    if certificate["public_key"] != trusted:
        raise ValueError("Certificate signer is not the pinned trust root")
    claims = certificate["claims"]
    try:
        Ed25519PublicKey.from_public_bytes(decode64(trusted, 32)).verify(decode64(certificate["signature"], 64), canonical(claims))
    except InvalidSignature as error:
        # An untrusted signature cannot become valid through a worker retry.
        raise ValueError("Invalid credential signature") from error
    required = {"version", "credential_id", "title", "audience", "issued_at", "expires_at", "nonce", "root", "checks", "passed", "total", "assurance"}
    if set(claims) != required or claims["version"] != "skylee-competence-v1" or claims["audience"] != audience:
        raise ValueError("Certificate version, audience or claims mismatch")
    issued, expires = (datetime.fromisoformat(claims[key]) for key in ("issued_at", "expires_at"))
    clock = now or datetime.now(timezone.utc)
    if issued.tzinfo is None or expires.tzinfo is None or not issued <= clock < expires or expires-issued > timedelta(days=90):
        raise ValueError("Certificate outside its validity interval")
    decode64(claims["nonce"], 32)
    if not re.fullmatch(r"[0-9a-f]{64}", claims["root"]) or type(claims["total"]) is not int or not 1 <= claims["total"] <= 32:
        raise ValueError("Invalid credential root/count")
    checks = claims["checks"]
    if not isinstance(checks, list) or len(checks) != claims["total"] or any(set(x) != {"id", "label", "passed"} or type(x["passed"]) is not bool for x in checks):
        raise ValueError("Malformed public check list")
    if len({x["id"] for x in checks}) != len(checks) or sum(x["passed"] for x in checks) != claims["passed"]:
        raise ValueError("Certificate check count mismatch")
    if claims["assurance"] != assurance():
        raise ValueError("Unsupported assurance scope")
    seen = set()
    for item in disclosures:
        if set(item) != {"index", "salt", "value", "siblings"} or type(item["index"]) is not int:
            raise ValueError("Invalid selective disclosure")
        index = item["index"]
        if index in seen or not 0 <= index < claims["total"]:
            raise ValueError("Duplicate or out-of-range disclosed index")
        seen.add(index)
        count, cursor, digest = claims["total"], index, leaf(index, decode64(item["salt"], 32), item["value"])
        if not isinstance(item["siblings"], list) or len(item["siblings"]) > 5:
            raise ValueError("Merkle path exceeds the tree height")
        for encoded in item["siblings"]:
            if count <= 1 or not isinstance(encoded, str) or not re.fullmatch(r"[0-9a-f]{64}", encoded):
                raise ValueError("Invalid Merkle sibling")
            sibling = bytes.fromhex(encoded)
            if cursor % 2 == 0 and cursor+1 == count and sibling != digest:
                raise ValueError("Invalid duplicated terminal leaf")
            left, right = (sibling, digest) if cursor % 2 else (digest, sibling)
            digest = hashlib.sha256(b"skylee-v6-credential-node\x00"+left+right).digest()
            cursor //= 2; count = (count+1)//2
        if count != 1 or not hmac.compare_digest(digest.hex(), claims["root"]):
            raise ValueError("Selective disclosure is not a member of this certificate")
        if item["value"].get("public") != checks[index]:
            raise ValueError("Disclosed check differs from the signed public assertion")
    return {"signature_valid": True, "passed": claims["passed"], "total": claims["total"],
            "disclosed_indices": sorted(seen), "assurance": assurance(), "revocation_status": "offline_not_checked"}


def assurance():
    return {"issuer": "gateway_software", "verification": "source_replay_and_declared_scalar_predicates",
            "zero_knowledge_execution_proof": False, "hardware_attested": False,
            "real_world_truth_proven": False, "upstream_retention_proven": False,
            "public_labels_are_owner_supplied": True, "predicate_semantics_verified": False}


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Verify):
        if sum(len(canonical(x)) for x in request.disclosures) > 256_000:
            raise ValueError("Disclosure payload is too large")
        return verify_certificate(request.certificate, request.trusted_public_key, request.expected_audience, request.disclosures)
    if isinstance(request, Issue):
        if not request.owner_approved_disclosure or len({a.id for a in request.assertions}) != len(request.assertions):
            raise ValueError("Unique assertions and explicit approval of the public fields are required")
        from .discovery import analysis_context
        references = request.computations
        computations = [await analysis_context(ctx, ref) for ref in references]
        private, public, digests = [], [], []
        for i, assertion in enumerate(request.assertions):
            if assertion.computation_index >= len(computations):
                raise ValueError("Unknown computation index")
            computation = computations[assertion.computation_index]
            passed, observed = predicate(assertion, computation)
            check = {"id": assertion.id, "label": assertion.label, "passed": passed}
            value = {"public": check, "predicate": assertion.model_dump(mode="json"), "observed": observed,
                     "computation_sha256": sha(computation), "source_record": request.computations[assertion.computation_index].model_dump(mode="json")}
            salt = os.urandom(32)
            private.append({"salt": b64(salt), "value": value}); public.append(check); digests.append(leaf(i, salt, value))
        issued = datetime.now(timezone.utc); layers = tree(digests)
        claims = {"version": "skylee-competence-v1", "credential_id": str(uuid4()), "title": request.title,
                  "audience": request.audience, "issued_at": issued.isoformat(),
                  "expires_at": (issued+timedelta(hours=request.expires_in_hours)).isoformat(),
                  "nonce": b64(os.urandom(32)), "root": layers[-1][0].hex(), "checks": public,
                  "passed": sum(c["passed"] for c in public), "total": len(public), "assurance": assurance()}
        signer = ReceiptSigner(ctx.settings)
        certificate = {"claims": claims, "public_key": signer.public, "signature": b64(signer.key.sign(canonical(claims)))}
        value = {"certificate": certificate, "private_disclosures": private, "request": request.model_dump(mode="json")}
        rid = await save_replay_record(ctx, "credential.private", value, [r.record_id for r in references])
        return {"record_id": str(rid), "kind": "credential.private", "payload_sha256": sha(value), "certificate": certificate}
    if not request.owner_approved_disclosure:
        raise ValueError("Explicit disclosure selection is required")
    # Private certificate material is never a model evidence source.
    descriptor = await ctx.store.describe(request.credential_id, "credential.private")
    if descriptor["metadata"].get("encrypted_bytes", 0) > 300_000:
        raise ValueError("Credential exceeds the private read bound")
    value = (await ctx.store.get(request.credential_id, "credential.private"))["payload"]
    if sha(value) != request.credential_sha256 or len(set(request.assertion_ids)) != len(request.assertion_ids):
        raise ValueError("Credential digest or disclosure selection mismatch")
    certificate = value["certificate"]
    verify_certificate(certificate, ReceiptSigner(ctx.settings).public, certificate["claims"]["audience"])
    selected = set(request.assertion_ids); available = {c["id"] for c in certificate["claims"]["checks"]}
    if not selected <= available:
        raise ValueError("Unknown assertion requested for disclosure")
    private = value["private_disclosures"]
    layers = tree([leaf(i, decode64(x["salt"], 32), x["value"]) for i, x in enumerate(private)])
    disclosed = [{"index": i, **x, "siblings": proof_for(layers, i)} for i, x in enumerate(private) if x["value"]["public"]["id"] in selected]
    return {"certificate": certificate, "disclosures": disclosed, "warning": "Disclosed predicates, observations and source identifiers become visible to their recipient."}
