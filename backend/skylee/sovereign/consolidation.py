"""Owner-only reviewed memory consolidation with reversible source retention.

The proposal solves a finite byte-budget selection problem. It neither invents
cross-document truths nor deletes the unselected originals. Exact source spans
and all parent lineage remain available to every subsequent replay.
"""
from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "reviewed-owner-memory-consolidation-v1"
NAME = r"^[A-Za-z][A-Za-z0-9_]{0,47}$"


class Item(Request):
    key: str = Field(pattern=NAME)
    evidence: Quote
    observed_at: datetime
    importance: float = Field(default=.5, ge=0, le=1)
    helpful_count: int = Field(default=0, ge=0, le=10000)
    unhelpful_count: int = Field(default=0, ge=0, le=10000)
    foundational: StrictBool = False

    @model_validator(mode="after")
    def dated(self):
        if self.observed_at.tzinfo is None:
            raise ValueError("Memory observations require timezone-aware timestamps")
        return self


class Propose(Request):
    items: list[Item] = Field(min_length=1, max_length=64)
    reference_time: datetime
    half_life_days: float = Field(default=90, ge=1, le=3650)
    byte_budget: int = Field(default=8192, ge=256, le=32768)
    owner_confirmed_signals: StrictBool
    assumptions: str = Field(min_length=20, max_length=2000)

    @model_validator(mode="after")
    def bounded(self):
        if not self.owner_confirmed_signals or self.reference_time.tzinfo is None:
            raise ValueError("Explicit signal confirmation and a dated reference are required")
        if len({item.key for item in self.items}) != len(self.items):
            raise ValueError("Memory item keys must be unique")
        if any(item.observed_at > self.reference_time for item in self.items):
            raise ValueError("An observation cannot occur after the declared reference time")
        return self


class Review(Request):
    proposal_id: UUID
    proposal_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    selected_keys: list[str] = Field(min_length=1, max_length=64)
    owner_approved: StrictBool
    expires_at: datetime
    note: str = Field(min_length=10, max_length=1000)

    @model_validator(mode="after")
    def reviewed(self):
        if not self.owner_approved or self.expires_at.tzinfo is None:
            raise ValueError("Explicit review and timezone-aware expiry are required")
        if len(set(self.selected_keys)) != len(self.selected_keys):
            raise ValueError("Reviewed memory keys must be unique")
        return self


class Recall(Request):
    memory_id: UUID
    memory_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    query: str = Field(min_length=1, max_length=1000)
    limit: int = Field(default=5, ge=1, le=12)


OPERATIONS = {"consolidation.propose": Propose, "consolidation.review": Review, "consolidation.recall": Recall}
CONSENTS = {name: "memory" for name in OPERATIONS}


def terms(text):
    return set(re.findall(r"[^\W_]{2,}", text.casefold(), re.UNICODE))


def select(request: Propose):
    rows, duplicate_of, groups = [], {}, {}
    for item in sorted(request.items, key=lambda row: row.key):
        digest = sha(item.evidence.text)
        age = (request.reference_time-item.observed_at).total_seconds()/86400
        decay = 1. if item.foundational else 2 ** (-age/request.half_life_days)
        utility = decay * (.6 * item.importance + .4 * (item.helpful_count + 1)/(item.helpful_count + item.unhelpful_count + 2))
        # Admission accounts for each exact UTF-8 span and a conservative citation
        # envelope. The DP quantizes upward, so it never exceeds the byte budget.
        byte_cost = len(item.evidence.text.encode("utf-8")) + 128
        row = {"key": item.key, "utility": utility, "utility_micro": round(utility * 1_000_000),
                     "age_days": age, "decay": decay, "byte_cost": byte_cost,
                     "units": (byte_cost + 31)//32}
        groups.setdefault(digest, []).append(row)
    for group in groups.values():
        winner = min(group, key=lambda row: (-row["utility_micro"], row["key"]))
        rows.append(winner)
        duplicate_of.update({row["key"]: winner["key"] for row in group if row["key"] != winner["key"]})
    rows.sort(key=lambda row: row["key"])
    capacity = request.byte_budget//32
    best = [(0, ()) for _ in range(capacity + 1)]
    for row in rows:
        weight, value = row["units"], row["utility_micro"]
        for room in range(capacity, weight-1, -1):
            score, chosen = best[room-weight]
            candidate = (score + value, chosen + (row["key"],))
            current = best[room]
            if candidate[0] > current[0] or (candidate[0] == current[0] and candidate[1] < current[1]):
                best[room] = candidate
    score, chosen = best[capacity]
    selected = set(chosen)
    return {"selected_keys": list(chosen), "scores": rows, "duplicate_of": duplicate_of,
            "total_accounted_bytes": sum(row["units"] * 32 for row in rows if row["key"] in selected),
            "total_utility_micro": score, "byte_budget": request.byte_budget,
            "method": "exact_0_1_knapsack_over_32_byte_upward_rounded_costs_and_integer_utilities",
            "discarded_originals": False, "automatic_memory_activation": False,
            "source_truth_verified": False, "cross_owner_pooling": False}


async def _proposal(sources, request):
    bindings = [await sources.quote(item.evidence) for item in request.items]
    return {"version": VERSION, "request": request.model_dump(mode="json"),
            "source_bindings": bindings, "result": select(request)}


async def load_proposal(sources, identifier, digest):
    value = (await sources.get(identifier, "consolidation.proposal"))["payload"]
    if sha(value) != digest:
        raise ValueError("Memory proposal digest mismatch")
    expected = await _proposal(sources, Propose.model_validate(value["request"]))
    if canonical(expected) != canonical(value):
        raise ValueError("Memory proposal replay mismatch")
    return value


def review_value(request, proposal):
    allowed = set(proposal["result"]["selected_keys"])
    if not set(request.selected_keys) <= allowed:
        raise ValueError("Review may accept a subset of the computed memory proposal")
    by_key = {row["key"]: (row, binding) for row, binding in zip(proposal["request"]["items"], proposal["source_bindings"])}
    spans = [{"key": key, "text": by_key[key][1]["text"], "citation": by_key[key][1]["citation"]}
             for key in sorted(request.selected_keys)]
    return {"version": VERSION, "request": request.model_dump(mode="json"),
            "proposal_sha256": sha(proposal), "source_bindings": [by_key[key][1] for key in sorted(request.selected_keys)],
            "spans": spans, "scope": "owner_reviewed_verbatim_memory", "discarded_originals": False}


async def load_memory(ctx, sources, identifier, digest):
    value = (await sources.get(identifier, "consolidation.memory"))["payload"]
    if sha(value) != digest:
        raise ValueError("Memory snapshot digest mismatch")
    request = Review.model_validate(value["request"])
    proposal = await load_proposal(sources, request.proposal_id, request.proposal_sha256)
    if canonical(review_value(request, proposal)) != canonical(value):
        raise ValueError("Reviewed memory replay mismatch")
    ctx.require_valid_until(request.expires_at)
    return value


def recall(request, memory):
    tokens = terms(request.query)
    if not tokens:
        raise ValueError("Recall query needs at least one alphanumeric term of two characters")
    corpus = [terms(row["text"]) for row in memory["spans"]]
    n = len(corpus)
    idf = {term: math.log1p(n/(1 + sum(term in values for values in corpus))) for term in tokens}
    ranked = []
    for row, values in zip(memory["spans"], corpus):
        overlap = tokens & values
        if not overlap:
            continue
        ranked.append({**row, "lexical_score": sum(idf[t] for t in sorted(overlap))/math.sqrt(max(1, len(values))),
                       "matched_terms": sorted(overlap)})
    ranked.sort(key=lambda row: (-row["lexical_score"], row["key"]))
    return {"matches": ranked[:request.limit], "query": request.query,
            "method": "owner_reviewed_exact_span_lexical_retrieval", "semantic_entailment_verified": False}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown consolidation operation")
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Propose):
        value = await _proposal(sources, request)
        parents, kind = sorted({item.evidence.source_id for item in request.items}, key=str), "consolidation.proposal"
    elif isinstance(request, Review):
        proposal = await load_proposal(sources, request.proposal_id, request.proposal_sha256)
        if request.expires_at > datetime.now(timezone.utc) + timedelta(days=90):
            raise ValueError("Memory review may last at most 90 days")
        ctx.require_valid_until(request.expires_at)
        value = review_value(request, proposal)
        parents, kind = [request.proposal_id], "consolidation.memory"
    else:
        memory = await load_memory(ctx, sources, request.memory_id, request.memory_sha256)
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
                 "source_bindings": memory["source_bindings"], "result": recall(request, memory)}
        parents, kind = [request.memory_id], "consolidation.recall"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "kind": kind, "payload_sha256": sha(value), **value}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(identifier)
    value = record["payload"]
    if record["kind"] == "consolidation.memory":
        memory = await load_memory(ctx, sources, identifier, sha(value))
        result = {"spans": memory["spans"], "scope": memory["scope"]}
    elif record["kind"] == "consolidation.recall":
        request = Recall.model_validate(value["request"])
        memory = await load_memory(ctx, sources, request.memory_id, request.memory_sha256)
        result = recall(request, memory)
        expected = {"version": VERSION, "request": request.model_dump(mode="json"),
                    "source_bindings": memory["source_bindings"], "result": result}
        if canonical(expected) != canonical(value):
            raise ValueError("Memory recall replay mismatch")
    else:
        raise ValueError("Select a reviewed memory or its recall result")
    await sources.revalidate()
    return {"kind": "owner_reviewed_source_memory", "result": result,
            "source_bindings": memory["source_bindings"], "computation_replayed": True,
            "source_truth_verified": False, "pruning_means_deletion": False}
