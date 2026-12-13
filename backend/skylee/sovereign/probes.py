"""Owner-authorized, visible challenge documents for controlled exercises.

There are no callbacks, hidden tracking pixels, fabricated factual clauses, or
delivery actions. A matching marker establishes copying of a variant only.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import re
from uuid import UUID, uuid4
from xml.sax.saxutils import escape
import zipfile

from pydantic import Field, StrictBool, model_validator

from .belief_design import Approval, SHA, bind_approval, parents
from .documents import Request
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "visible-controlled-challenge-v1"
SCOPE = {"network_callbacks": False, "external_delivery": False,
         "recipient_identity_or_intent_proven": False, "covert_surveillance": False}


def safe_text(value: str) -> str:
    if not value.strip() or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]", value):
        raise ValueError("Document text must be nonempty XML-safe Unicode")
    return value


class Question(Request):
    key: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
    question: str = Field(min_length=4, max_length=1000)
    source_index: int = Field(ge=0, le=15)
    requested_evidence: str = Field(min_length=4, max_length=1000)


class Prepare(Approval):
    title: str = Field(min_length=4, max_length=200)
    recipient_reference: str = Field(min_length=1, max_length=160)
    exercise_purpose: str = Field(min_length=12, max_length=1200)
    questions: list[Question] = Field(min_length=1, max_length=12)
    controlled_exercise_authorized: StrictBool
    visible_notice_accepted: StrictBool

    @model_validator(mode="after")
    def approved(self):
        if not self.controlled_exercise_authorized or not self.visible_notice_accepted:
            raise ValueError("A controlled exercise and its visible notice must be authorized")
        if len({q.key for q in self.questions}) != len(self.questions):
            raise ValueError("Question identifiers must be distinct")
        for text in [self.title, self.recipient_reference, self.exercise_purpose,
                     *(q.question for q in self.questions), *(q.requested_evidence for q in self.questions)]:
            safe_text(text)
        if any(q.source_index >= len(self.sources) for q in self.questions):
            raise ValueError("Question source index is outside the approved evidence")
        return self


class Inspect(Request):
    preparation_id: UUID
    preparation_sha256: str = Field(pattern=SHA)
    observed_document: Quote
    owned_or_authorized_observation: StrictBool

    @model_validator(mode="after")
    def approved(self):
        if not self.owned_or_authorized_observation:
            raise ValueError("Inspection requires an authorized observation")
        return self


OPERATIONS = {"probe.prepare": Prepare, "probe.inspect": Inspect}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def document(request: Prepare, nonce: str) -> str:
    UUID(nonce)
    marker = f"[SKYLEE-EXERCISE:{nonce}]"
    lines = [request.title, "CONTROLLED EXERCISE — visible recipient copy identifier", marker,
             "This document contains review questions, not assertions about its recipient.",
             "It contains no network callback or hidden tracking mechanism.",
             "Recipient reference: " + request.recipient_reference,
             "Purpose: " + request.exercise_purpose]
    for index, question in enumerate(request.questions, 1):
        lines.extend([f"{index}. [{question.key}] {question.question}",
                      "Requested support: " + question.requested_evidence,
                      "Source locator: " + str(request.sources[question.source_index].source_id)])
    return "\n\n".join(lines) + "\n"


def docx(text: str) -> bytes:
    """Fixed OOXML package: escaped text, no macros, fields or external rels."""
    safe_text(text)
    body = "".join('<w:p><w:r><w:t xml:space="preserve">'+escape(line)+"</w:t></w:r></w:p>" for line in text.splitlines())
    files = {
        "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="document" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'+body+"<w:sectPr/></w:body></w:document>",
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, value in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'+value)
    return output.getvalue()


async def read_preparation(sources, identifier, digest):
    payload = (await sources.get(identifier, "probe.preparation"))["payload"]
    if payload.get("version") != VERSION or sha(payload) != digest:
        raise ValueError("Challenge preparation digest/version changed")
    request = Prepare.model_validate(payload["request"])
    bindings = await bind_approval(sources, request)
    if bindings != payload["source_bindings"] or document(request, payload["nonce"]) != payload["text"]:
        raise ValueError("Challenge preparation does not replay")
    if hashlib.sha256(payload["text"].encode()).hexdigest() != payload["document_sha256"]:
        raise ValueError("Challenge document commitment changed")
    return payload


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown challenge operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    artifacts = []
    if isinstance(request, Prepare):
        nonce = str(uuid4())
        text = document(request, nonce)
        result = {"version": VERSION, "request": request.model_dump(mode="json"), "nonce": nonce,
                  "text": text, "document_sha256": hashlib.sha256(text.encode()).hexdigest(),
                  "source_bindings": await bind_approval(sources, request), "scope": SCOPE,
                  "status": "prepared_for_owner_review", "sent": False,
                  "marker_is_cryptographic_identity_proof": False}
        data = await asyncio.to_thread(docx, text)
        artifacts = [{"path": "controlled-challenge.docx", "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                      "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                      "content_base64": base64.b64encode(data).decode("ascii")}]
        kind, dependencies = "probe.preparation", parents(request)
    else:
        prepared = await read_preparation(sources, request.preparation_id, request.preparation_sha256)
        observed = await sources.quote(request.observed_document)
        marker = f"[SKYLEE-EXERCISE:{prepared['nonce']}]"
        result = {"version": "visible-challenge-inspection-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": [*prepared["source_bindings"], observed],
                  "marker_occurrences": request.observed_document.text.count(marker),
                  "exact_complete_document": request.observed_document.text == prepared["text"],
                  "scope": SCOPE, "absence_proves_no_copy": False,
                  "interpretation": "A marker match is an observed copy identifier; it does not identify a discloser or establish deception."}
        kind, dependencies = "probe.inspection", [request.preparation_id, request.observed_document.source_id]
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, result, dependencies)
    return {"record_id": str(identifier), "payload_sha256": sha(result), **result, "artifacts": artifacts}
