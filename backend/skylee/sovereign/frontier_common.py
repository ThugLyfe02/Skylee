"""Exact source bindings shared by V4 operations; text is data, never authority."""
from __future__ import annotations

import hashlib
import re
from uuid import UUID

from pydantic import Field

from .documents import Request, canonical

OPAQUE_KINDS = ("exchange.", "threshold.", "privacy.raw_", "privacy.shard_", "bounty.approval", "portable.package", "credential.private")


class Quote(Request):
    source_id: UUID
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    pointer: str = Field(min_length=1, max_length=512, pattern=r"^/")
    start: int = Field(ge=0, le=2_000_000)
    text: str = Field(min_length=1, max_length=8000)


def sha(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


async def save_replay_record(ctx, kind, value, parents):
    """Leave room for encryption overhead under Reader's 512 KiB admission cap."""
    if len(canonical(value)) > 256 * 1024:
        raise ValueError("Complete replay record exceeds 256 KiB; reduce the model or source spans")
    return await ctx.store.create(kind, value, parents=parents)


def pointer_value(payload, pointer: str):
    from .evidence import OMIT_KEYS
    value = payload
    for encoded in pointer.split("/")[1:]:
        if re.search(r"~(?![01])", encoded):
            raise ValueError("Invalid JSON pointer escape")
        key = encoded.replace("~1", "/").replace("~0", "~")
        if key.lower() in OMIT_KEYS:
            raise ValueError("Operational secrets and opaque data cannot become evidence")
        if isinstance(value, dict):
            if key not in value:
                raise ValueError("Evidence pointer does not exist")
            value = value[key]
        elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]{0,6}", key):
            index = int(key)
            if index >= len(value):
                raise ValueError("Evidence pointer does not exist")
            value = value[index]
        else:
            raise ValueError("Evidence pointer cannot traverse this value")
    return value


class Sources:
    def __init__(self, ctx):
        from .evidence import Reader
        self.ctx = ctx
        self.reader = Reader(ctx, {"oversized_optional_sources": 0})

    async def get(self, source_id, kind=None):
        from .store import RecordUnavailable
        description = await self.reader.describe(source_id)
        if description["kind"].startswith(OPAQUE_KINDS):
            raise ValueError("Cryptographic artifacts are not language-model evidence")
        if kind is not None and description["kind"] != kind:
            raise RecordUnavailable("Record unavailable")
        return await self.reader.get(source_id)

    async def quote(self, quote: Quote) -> dict:
        record = await self.get(quote.source_id)
        if sha(record["payload"]) != quote.payload_sha256:
            raise ValueError("Evidence payload digest mismatch")
        value = pointer_value(record["payload"], quote.pointer)
        if not isinstance(value, str) or not quote.text.strip() or value[quote.start:quote.start + len(quote.text)] != quote.text:
            raise ValueError("Evidence must be an exact, nonempty source span")
        binding = quote.model_dump(mode="json")
        binding["citation"] = f"[Record:{quote.source_id}:{sha(binding)[:16]}]"
        binding["source_kind"] = record["kind"]
        binding["exact_quote_verified"] = True
        binding["claim_entailment_verified"] = False
        return binding

    async def revalidate(self):
        await self.reader.revalidate()


async def bounded_file(ctx, file_id, expected: str | None = None, maximum=2 * 1024 * 1024):
    from .store import RecordUnavailable
    description = await ctx.store.describe(file_id, "source.file")
    metadata = description["metadata"]
    if type(metadata.get("size_bytes")) is not int or not 0 < metadata["size_bytes"] <= maximum:
        raise ValueError("File exceeds this operation's byte limit")
    if expected is not None and expected != metadata["sha256"]:
        raise ValueError("File digest mismatch")
    data = await ctx.file_bytes(file_id)
    if len(data) != metadata["size_bytes"] or hashlib.sha256(data).hexdigest() != metadata["sha256"]:
        raise ValueError("File bytes differ from their committed identity")
    current = await ctx.store.describe(file_id, "source.file")
    if current != description:
        raise RecordUnavailable("File changed during reading")
    return data, metadata
