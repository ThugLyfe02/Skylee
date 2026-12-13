"""Finite two-part dictionary coding with exact byte reconstruction.

The objective is measured serialized bytes within a stated finite candidate
family. It is neither Kolmogorov complexity nor a proof of a discovered law.
"""
from __future__ import annotations

import asyncio
import base64
from collections import Counter
import hashlib
import re
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, sha, save_replay_record

VERSION = "bounded-dictionary-mdl-v1"
MAGIC = b"SKYMDL1\x00"
MAX_TEXT = 64000
MAX_ARCHIVE = 131072
SCOPE = "Measured two-part byte cost over finite dictionary candidates; exact reconstruction does not establish semantic laws or a shortest possible program."


class Compress(Request):
    passages: list[Quote] = Field(min_length=1, max_length=16)
    assumptions: str = Field(min_length=20, max_length=2000)
    owner_approved: StrictBool
    max_entries: StrictInt = Field(default=8, ge=0, le=16)
    max_candidates: StrictInt = Field(default=32, ge=1, le=64)
    max_ngram: StrictInt = Field(default=5, ge=1, le=8)

    @model_validator(mode="after")
    def bounded(self):
        lengths = [len(p.text.encode("utf-8")) for p in self.passages]
        if not self.owner_approved or sum(lengths) > MAX_TEXT or max(lengths) > 32000:
            raise ValueError("Owner approval and bounded exact source text are required")
        if len({(p.source_id, p.pointer, p.start, p.text) for p in self.passages}) != len(self.passages):
            raise ValueError("Duplicate evidence passages would inflate apparent compression support")
        return self


class Reconstruct(Request):
    archive_id: UUID


OPERATIONS = {"abstraction.compress": Compress, "abstraction.reconstruct": Reconstruct}
CONSENTS = {name: "memory" for name in OPERATIONS}


def varint(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 2**28:
        raise ValueError("Integer outside the archive encoding")
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def _read_varint(raw: bytes, offset: int) -> tuple[int, int]:
    start, value = offset, 0
    for shift in range(0, 28, 7):
        if offset >= len(raw):
            raise ValueError("Truncated archive integer")
        part = raw[offset]
        value |= (part & 127) << shift
        offset += 1
        if part < 128:
            if raw[start:offset] != varint(value):
                raise ValueError("Noncanonical archive integer")
            return value, offset
    raise ValueError("Oversized archive integer")


def encode(documents: list[str], dictionary: list[bytes]) -> tuple[bytes, dict]:
    if not 1 <= len(documents) <= 16 or len(dictionary) > 16 or len(set(dictionary)) != len(dictionary):
        raise ValueError("Invalid dictionary archive shape")
    raw_documents = [text.encode("utf-8") for text in documents]
    if sum(map(len, raw_documents)) > MAX_TEXT or any(len(x) > 32000 for x in raw_documents):
        raise ValueError("Source text limit exceeded")
    if any(not isinstance(word, bytes) or not 4 <= len(word) <= 256 for word in dictionary):
        raise ValueError("Dictionary entry limit exceeded")
    indices = {word: i for i, word in enumerate(dictionary)}
    # Every alternative is an escaped literal. No user regex, recursion,
    # lookaround, executable expression or backreference is generated.
    pattern = re.compile(b"|".join(re.escape(x) for x in sorted(dictionary, key=lambda word: (-len(word), word)))) if dictionary else None
    table = b"".join(varint(len(word)) + word for word in dictionary)
    header_bytes = len(MAGIC) + len(varint(len(dictionary))) + len(varint(len(documents)))
    streams, references = [], 0
    for raw in raw_documents:
        stream, offset = bytearray(), 0
        for match in pattern.finditer(raw) if pattern else ():
            if match.start() > offset:
                literal = raw[offset:match.start()]
                stream.extend(b"\x00" + varint(len(literal)) + literal)
            stream.extend(b"\x01" + varint(indices[match.group()]))
            references += 1
            offset = match.end()
        if offset < len(raw):
            literal = raw[offset:]
            stream.extend(b"\x00" + varint(len(literal)) + literal)
        streams.append(varint(len(stream)) + stream)
    packet = MAGIC + varint(len(dictionary)) + table + varint(len(documents)) + b"".join(streams)
    if len(packet) > MAX_ARCHIVE:
        raise ValueError("Encoded archive exceeds limit")
    report = {"header_bytes": header_bytes, "dictionary_bytes": len(table), "data_bytes": sum(map(len, streams)),
        "total_codec_bytes": len(packet), "raw_utf8_bytes": sum(map(len, raw_documents)), "reference_tokens": references}
    if report["header_bytes"] + report["dictionary_bytes"] + report["data_bytes"] != len(packet):
        raise ValueError("Archive cost accounting does not match the serialized bytes")
    return packet, report


def decode(packet: bytes) -> list[str]:
    if not isinstance(packet, bytes) or len(packet) > MAX_ARCHIVE or not packet.startswith(MAGIC):
        raise ValueError("Invalid dictionary archive")
    offset = len(MAGIC)
    count, offset = _read_varint(packet, offset)
    if count > 16:
        raise ValueError("Dictionary is too large")
    words = []
    for _ in range(count):
        length, offset = _read_varint(packet, offset)
        if not 4 <= length <= 256 or offset + length > len(packet):
            raise ValueError("Invalid dictionary entry")
        words.append(packet[offset:offset + length])
        offset += length
    if len(set(words)) != len(words):
        raise ValueError("Duplicate dictionary entries")
    count, offset = _read_varint(packet, offset)
    if not 1 <= count <= 16:
        raise ValueError("Invalid document count")
    documents, total = [], 0
    for _ in range(count):
        length, offset = _read_varint(packet, offset)
        if offset + length > len(packet):
            raise ValueError("Truncated document stream")
        end, text = offset + length, bytearray()
        while offset < end:
            opcode = packet[offset]
            offset += 1
            number, offset = _read_varint(packet, offset)
            if offset > end:
                raise ValueError("Token crosses its document boundary")
            if opcode == 0:
                if number < 1 or offset + number > end:
                    raise ValueError("Invalid literal length")
                part, offset = packet[offset:offset + number], offset + number
            elif opcode == 1 and number < len(words):
                part = words[number]
            else:
                raise ValueError("Unknown token or dictionary reference")
            if len(text) + len(part) > 32000 or total + len(text) + len(part) > MAX_TEXT:
                raise ValueError("Reconstruction exceeds declared byte budget")
            text.extend(part)
        total += len(text)
        documents.append(bytes(text).decode("utf-8", errors="strict"))
    if offset != len(packet):
        raise ValueError("Trailing bytes in archive")
    return documents


def candidates(documents: list[str], maximum: int, max_ngram: int) -> list[bytes]:
    counts = Counter()
    tokens_seen = 0
    for text in documents:
        tokens = list(re.finditer(r"\S+\s*", text))
        tokens_seen += len(tokens)
        if tokens_seen > 8192:
            raise ValueError("Dictionary candidate token budget exceeded")
        for start in range(len(tokens)):
            for n in range(1, min(max_ngram, len(tokens)-start)+1):
                word = text[tokens[start].start():tokens[start+n-1].end()].encode("utf-8")
                if 4 <= len(word) <= 256:
                    counts[word] += 1
    eligible = [word for word, count in counts.items() if count >= 2]
    eligible.sort(key=lambda word: (-((len(word)-2)*counts[word]-len(word)-len(varint(len(word)))), word))
    return eligible[:maximum]


def compress(request: Compress) -> dict:
    documents = [p.text for p in request.passages]
    baseline, baseline_cost = encode(documents, [])
    selected, evaluated, packet, cost = [], 0, baseline, baseline_cost
    pool = candidates(documents, request.max_candidates, request.max_ngram)
    improvements = []
    for _ in range(request.max_entries):
        best = None
        for word in pool:
            if word in selected:
                continue
            trial, trial_cost = encode(documents, selected + [word])
            evaluated += 1
            if len(trial) < len(packet) and (best is None or (len(trial), word) < (len(best[1]), best[0])):
                best = word, trial, trial_cost
        if best is None:
            break
        word, packet, cost = best
        selected.append(word)
        improvements.append(len(packet))
    reconstructed = decode(packet)
    if reconstructed != documents:
        raise ValueError("Exact reconstruction check failed")
    encoded = base64.b64encode(packet).decode("ascii")
    return {"content_base64": encoded, "archive_sha256": hashlib.sha256(packet).hexdigest(),
        "document_sha256": [hashlib.sha256(text.encode()).hexdigest() for text in documents],
        "dictionary": [word.decode("utf-8") for word in selected], "cost": cost,
        "baseline_codec_bytes": len(baseline), "saved_codec_bytes": len(baseline)-len(packet),
        "json_base64_value_bytes": len(canonical(encoded)), "candidate_count": len(pool), "candidate_evaluations": evaluated,
        "accepted_codec_sizes": improvements, "exact_reconstruction_verified": True,
        "optimality": "Greedy selection within the finite generated candidate family; global optimum is not claimed."}


async def replay(sources: Sources, record_id: UUID) -> dict:
    record = await sources.get(record_id, "abstraction.archive")
    request = Compress.model_validate(record["payload"]["request"])
    bindings = [await sources.quote(q) for q in request.passages]
    result = await asyncio.to_thread(compress, request)
    expected = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
        "result": result, "scope": SCOPE}
    if canonical(expected) != canonical(record["payload"]):
        raise ValueError("Archive differs from exact source-bound reconstruction and selection replay")
    return expected


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown abstraction operation")
    await ctx.require_consent("memory")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Compress):
        bindings = [await sources.quote(q) for q in request.passages]
        result = await asyncio.to_thread(compress, request)
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
            "result": result, "scope": SCOPE}
        parents, kind = [q.source_id for q in request.passages], "abstraction.archive"
    else:
        archive = await replay(sources, request.archive_id)
        result = archive["result"]
        documents = decode(base64.b64decode(result["content_base64"], validate=True))
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "archive_payload_sha256": sha(archive),
            "documents": documents, "document_sha256": result["document_sha256"],
            "source_bindings": archive["source_bindings"], "exact_reconstruction_verified": True, "scope": SCOPE}
        parents, kind = [request.archive_id], "abstraction.reconstruction"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    archive = await replay(sources, UUID(str(record_id)))
    await sources.revalidate()
    result = {k: v for k, v in archive["result"].items() if k != "content_base64"}
    return {"record_id": str(record_id), "kind": "abstraction.archive", "result": result,
        "assumptions": archive["request"]["assumptions"], "source_bindings": archive["source_bindings"],
        "scope": SCOPE, "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
