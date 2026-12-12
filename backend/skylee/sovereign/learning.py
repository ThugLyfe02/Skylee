"""Owner-private memory, explicit preferences, corrections and workflow prediction.

All durable payloads flow through the encrypted, lineage-aware SovereignStore.
There is deliberately no clipboard reader, global training pool or automatic
promotion of an asserted preference into a factual correctness label.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator


class Store(Protocol):
    async def create(self, kind: str, payload: dict, *, parents: list[UUID], metadata: dict) -> UUID: ...
    async def get(self, identifier: UUID, kind: str | None = None) -> dict: ...
    async def list(self, kind: str, limit: int = 100, payloads: bool = False) -> list[dict]: ...
    async def erase(self, identifier: UUID) -> Any: ...


class Context(Protocol):
    tenant: UUID
    owner: UUID
    store: Store
    settings: Any
    models: Any
    router: Any
    async def require_consent(self, scope: str) -> None: ...


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class Remember(Input):
    text: str = Field(min_length=1, max_length=16000)
    source_ids: list[UUID] = Field(default_factory=list, max_length=64)
    citations: list[str] = Field(default_factory=list, max_length=128)
    kind: Literal["episode", "principle"] = "episode"
    pinned: StrictBool = False
    pin_acknowledged: StrictBool = False
    observed_at: datetime | None = None
    expires_after_days: int = Field(default=90, ge=1, le=3650)
    half_life_days: float = Field(default=30, ge=1, le=3650, allow_inf_nan=False)
    importance: float = Field(default=0.5, ge=0, le=1, allow_inf_nan=False)

    @field_validator("text")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("memory cannot be blank")
        return value

    @field_validator("citations")
    @classmethod
    def exact_citation_form(cls, values: list[str]) -> list[str]:
        if any(not re.fullmatch(r"\[[A-Za-z0-9_-]{1,80}:\d{1,6}:\d{1,6}\]", x) for x in values):
            raise ValueError("citations must retain exact [DocID:Page:Paragraph] form")
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def explicit_pin(self) -> Remember:
        if self.pinned != (self.kind == "principle") or (self.pinned and not self.pin_acknowledged):
            raise ValueError("a stable principle requires an explicit acknowledged user pin")
        if self.observed_at is not None and self.observed_at.tzinfo is None:
            raise ValueError("observed_at requires a timezone")
        return self


class Recall(Input):
    query: str = Field(min_length=1, max_length=4000)
    limit: int = Field(default=8, ge=1, le=32)
    scan_limit: int = Field(default=256, ge=1, le=1000)
    min_similarity: float = Field(default=0.15, ge=0, le=1, allow_inf_nan=False)


class Forget(Input):
    memory_id: UUID


class Compress(Input):
    memory_ids: list[UUID] = Field(min_length=2, max_length=128)
    max_summary_chars: int = Field(default=6000, ge=512, le=16000)
    fanout: int = Field(default=4, ge=2, le=16)


class Preference(Input):
    source_id: UUID
    prompt: str = Field(min_length=1, max_length=24000)
    rejected: str = Field(min_length=1, max_length=32000)
    chosen: str = Field(min_length=1, max_length=32000)
    reason: str = Field(default="", max_length=2000)
    explicitly_submitted: StrictBool
    training_use_acknowledged: StrictBool

    @model_validator(mode="after")
    def meaningful_edit(self) -> Preference:
        if not self.explicitly_submitted or not self.training_use_acknowledged:
            raise ValueError("preference must be explicitly submitted for private training use")
        if self.chosen.strip() == self.rejected.strip():
            raise ValueError("chosen and rejected responses must differ")
        if not self.prompt.strip() or not self.chosen.strip() or not self.rejected.strip():
            raise ValueError("preference texts cannot be blank")
        return self


class Behavior(Input):
    source_id: UUID
    event: Literal["response_copied", "regenerated", "followup_correction", "explicit_dislike", "explicit_like"]


class EvidenceQuote(Input):
    source_id: UUID
    quote: str = Field(min_length=8, max_length=4000)
    citation: str | None = Field(default=None, max_length=100)


class Correction(Input):
    domain: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")
    explanation: str = Field(min_length=1, max_length=4000)
    when_all: list[str] = Field(min_length=1, max_length=8)
    forbidden: list[str] = Field(default_factory=list, max_length=16)
    required: list[str] = Field(default_factory=list, max_length=16)
    evidence: list[EvidenceQuote] = Field(min_length=1, max_length=16)
    expires_after_days: int = Field(default=90, ge=1, le=365)

    @field_validator("when_all", "forbidden", "required")
    @classmethod
    def finite_literals(cls, values: list[str]) -> list[str]:
        if any(not x.strip() or len(x) > 500 for x in values):
            raise ValueError("rule literals require 1..500 nonblank characters")
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def has_constraint(self) -> Correction:
        if not self.forbidden and not self.required:
            raise ValueError("a correction requires a forbidden or required literal")
        return self


class VerifyCorrection(Input):
    correction_id: UUID
    reviewed_sources: StrictBool
    confirms_rule: StrictBool
    note: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def explicit_verification(self) -> VerifyCorrection:
        if not self.reviewed_sources or not self.confirms_rule:
            raise ValueError("owner must explicitly review sources and confirm the rule")
        return self


class CheckCorrections(Input):
    domain: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")
    prompt: str = Field(min_length=1, max_length=32000)
    draft: str = Field(max_length=64000)
    scan_limit: int = Field(default=128, ge=1, le=512)


class RevokeCorrection(Input):
    correction_id: UUID


Action = Literal["upload_document", "ask_summary", "ask_risks", "request_revision", "run_analysis", "review_result", "export_artifact"]
ACTIONS: tuple[str, ...] = (
    "upload_document", "ask_summary", "ask_risks", "request_revision",
    "run_analysis", "review_result", "export_artifact",
)


class Observe(Input):
    source_id: UUID
    previous: Action
    action: Action
    session_id: UUID


class Predict(Input):
    previous: Action
    limit: int = Field(default=3, ge=1, le=7)
    scan_limit: int = Field(default=512, ge=1, le=1000)
    lookback_days: int = Field(default=30, ge=1, le=90)


class SourceVersion(Input):
    source_id: UUID
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class FrozenContext(Input):
    """Caller supplies a complete canonical snapshot; every field binds reuse.

    The caller integrating this into chat must construct the snapshot from the
    authorized, current server state. A client-provided hash is not permission.
    """
    conversation_id: UUID
    branch_id: UUID | None = None
    sources: list[SourceVersion] = Field(default_factory=list, max_length=64)
    prompt_version: str = Field(min_length=1, max_length=128)
    permission_revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    routing_revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    model_revision: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    provider: str = Field(pattern=r"^[A-Za-z0-9_-]{1,50}$")

    @model_validator(mode="after")
    def unique_sources(self) -> FrozenContext:
        if len({x.source_id for x in self.sources}) != len(self.sources):
            raise ValueError("source versions must be unique")
        self.sources.sort(key=lambda x: str(x.source_id))
        return self


class Message(Input):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=16000)


class Precompute(Input):
    context: FrozenContext
    messages: list[Message] = Field(default_factory=list, max_length=32)
    predicted_prompt: str = Field(min_length=1, max_length=8000)
    previous: Action
    predicted_action: Action
    max_tokens: int = Field(default=512, ge=32, le=2048)
    expires_in_seconds: int = Field(default=120, ge=10, le=300)
    min_observations: int = Field(default=10, ge=5, le=200)
    min_lower_bound: float = Field(default=0.5, ge=0.2, le=0.95, allow_inf_nan=False)

    @model_validator(mode="after")
    def bounded_context(self) -> Precompute:
        if sum(len(x.content) for x in self.messages) + len(self.predicted_prompt) > 32000:
            raise ValueError("precompute context exceeds 32000 characters")
        return self


class Eligible(Input):
    precompute_id: UUID
    context: FrozenContext
    messages: list[Message] = Field(default_factory=list, max_length=32)
    current_prompt: str = Field(min_length=1, max_length=8000)
    action: Action
    max_tokens: int = Field(default=512, ge=32, le=2048)

    @model_validator(mode="after")
    def bounded_context(self) -> Eligible:
        if sum(len(x.content) for x in self.messages) + len(self.current_prompt) > 32000:
            raise ValueError("eligibility context exceeds 32000 characters")
        return self


OPERATIONS: dict[str, type[BaseModel]] = {
    "memory.remember": Remember, "memory.recall": Recall,
    "memory.forget": Forget, "memory.compress": Compress,
    "learning.preference": Preference, "learning.behavior": Behavior,
    "learning.correction": Correction, "learning.verify_correction": VerifyCorrection,
    "learning.check_corrections": CheckCorrections, "learning.revoke_correction": RevokeCorrection,
    "prediction.observe": Observe, "prediction.predict": Predict,
    "prediction.precompute": Precompute, "prediction.eligible": Eligible,
}
CONSENTS: dict[str, str | None] = {
    name: ("training" if name in {"learning.preference", "learning.behavior"}
           else "precompute" if name.startswith("prediction.") else "memory")
    for name in OPERATIONS
}
# Forget and revocation remain possible after consent has been withdrawn.
CONSENTS["memory.forget"] = CONSENTS["learning.revoke_correction"] = None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def timestamp(value: str | datetime) -> datetime:
    result = datetime.fromisoformat(value) if isinstance(value, str) else value
    if result.tzinfo is None:
        raise ValueError("stored time must be timezone-aware")
    return result.astimezone(timezone.utc)


def cosine(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b) or len(a) > 8192:
        raise ValueError("incompatible embedding dimensions")
    if any(not math.isfinite(x) for x in (*a, *b)):
        raise ValueError("nonfinite embedding")
    norm = math.sqrt(sum(x * x for x in a) * sum(x * x for x in b))
    return max(-1.0, min(1.0, sum(x * y for x, y in zip(a, b)) / norm)) if norm else 0.0


def decay_weight(memory: dict, at: datetime) -> float:
    if timestamp(memory["expires_at"]) <= at:
        return 0.0
    if memory["pinned"]:
        return 1.0
    age_days = max(0, (at - timestamp(memory["observed_at"])).total_seconds()) / 86400
    return math.exp2(-age_days / memory["half_life_days"])


def source_strings(value: Any, depth: int = 0) -> list[str]:
    """Inspect structured source text without treating source content as policy."""
    if depth > 12:
        raise ValueError("source structure is too deep")
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        if len(value) > 10000:
            raise ValueError("source list is too large")
        return [s for x in value for s in source_strings(x, depth + 1)]
    if isinstance(value, dict):
        return [s for x in value.values() for s in source_strings(x, depth + 1)]
    return []


async def ancestors(ctx: Context, identifiers: list[UUID], limit: int = 512) -> list[str]:
    """Connected provenance is also used to prevent preference split leakage."""
    pending = list(identifiers)
    seen: set[str] = set()
    while pending:
        identifier = pending.pop()
        if str(identifier) in seen:
            continue
        if len(seen) >= limit:
            raise ValueError("source ancestry exceeds the bounded provenance traversal")
        record = await ctx.store.get(identifier)
        seen.add(str(identifier))
        if "parents" not in record:
            raise ValueError("source store must expose parent lineage")
        pending.extend(UUID(str(x)) for x in record["parents"])
    return sorted(seen)


async def verify_evidence(ctx: Context, evidence: list[EvidenceQuote]) -> list[dict]:
    verified: list[dict] = []
    for item in evidence:
        record = await ctx.store.get(item.source_id)
        if not any(item.quote in text for text in source_strings(record["payload"])):
            raise ValueError("evidence quote is absent from its authorized source")
        verified.append({**item.model_dump(mode="json"), "source_payload_sha256": fingerprint(record["payload"]),
                         "check": "exact_quote_present", "entailment_verified": False})
    return verified


def extractive_excerpt(text: str, budget: int) -> str:
    """Select whole original spans; do not invent a neural compressed memory."""
    if len(text) <= budget:
        return text
    spans = [match.group(0) for match in re.finditer(r"[^\n.!?]+(?:[.!?](?=\s|$)|\n|$)", text)]
    if not spans:
        spans = [text]
    ranked = sorted(enumerate(spans), key=lambda pair: (
        -(2 * bool(re.search(r"\d", pair[1])) + 3 * bool(re.search(r"\[[^\]]+:\d+:\d+\]", pair[1]))
          + 1 / (1 + pair[0])), pair[0]))
    selected: dict[int, str] = {}
    used = 0
    for index, span in ranked:
        cost = len(span) + bool(selected)
        if used + cost <= budget:
            selected[index] = span
            used += cost
    if not selected:
        # Explicit excerpt, never represented as a full statement or exact recall.
        return text[:budget]
    return "\n".join(selected[x] for x in sorted(selected))


def memory_tree(records: list[dict], budget: int, fanout: int) -> dict:
    if len(records) < 2 or len(records) > 128 or not 2 <= fanout <= 16 or not 512 <= budget <= 16000:
        raise ValueError("invalid compression bounds")
    nodes: list[dict] = []
    level: list[dict] = []
    for record in records:
        memory = record["payload"]
        node = {"kind": "leaf", "source_id": str(record["id"]),
                "source_text_sha256": fingerprint(memory["text"]),
                "text": extractive_excerpt(memory["text"], min(budget, 2000)),
                "citations": list(memory["citations"]), "children": []}
        node["id"] = fingerprint(node)
        nodes.append(node)
        level.append(node)
    while len(level) > 1:
        next_level: list[dict] = []
        for start in range(0, len(level), fanout):
            children = level[start:start + fanout]
            per_child = max(1, (budget - len(children) + 1) // len(children))
            text = "\n".join(extractive_excerpt(x["text"], per_child) for x in children)
            node = {"kind": "summary", "text": text,
                    "citations": sorted({c for child in children for c in child["citations"]}),
                    "children": [x["id"] for x in children]}
            node["id"] = fingerprint(node)
            nodes.append(node)
            next_level.append(node)
        level = next_level
    return {"method": "hierarchical_extractive_v1", "root": level[0]["id"],
            "summary": level[0]["text"], "citations": level[0]["citations"], "nodes": nodes,
            "lineage": [str(x["id"]) for x in records], "lossy": True,
            "recall_guaranteed": False, "citation_entailment_verified": False}


def rule_violations(rule: dict, prompt: str, draft: str) -> list[dict]:
    if not all(term.casefold() in prompt.casefold() for term in rule["when_all"]):
        return []
    text = draft.casefold()
    return ([{"type": "forbidden_literal", "literal": term} for term in rule["forbidden"] if term.casefold() in text]
            + [{"type": "missing_required_literal", "literal": term} for term in rule["required"] if term.casefold() not in text])


def wilson_lower(successes: int, count: int, z: float = 1.96) -> float:
    if count <= 0:
        return 0.0
    probability = successes / count
    return max(0.0, (probability + z * z / (2 * count)
                    - z * math.sqrt(probability * (1 - probability) / count + z * z / (4 * count * count)))
                   / (1 + z * z / count))


def predictions(records: list[dict], previous: str, at: datetime, days: int = 30) -> dict:
    cutoff = at - timedelta(days=days)
    counts: Counter[str] = Counter()
    seen: set[tuple[str, str, str, str]] = set()
    for record in records:
        data = record["payload"]
        if data["previous"] != previous or not cutoff <= timestamp(data["observed_at"]) <= at:
            continue
        # Replayed client observations cannot increase the effective sample count.
        key = (data["session_id"], data["source_id"], data["previous"], data["action"])
        if key in seen or data["action"] not in ACTIONS:
            continue
        seen.add(key)
        counts[data["action"]] += 1
    total = sum(counts.values())
    ranked = [{"action": action, "observations": counts[action],
               "probability": (counts[action] + 1) / (total + len(ACTIONS)),
               "wilson_lower": wilson_lower(counts[action], total)} for action in ACTIONS]
    ranked.sort(key=lambda x: (-x["observations"], x["action"]))
    return {"previous": previous, "observations": total, "predictions": ranked,
            "method": "owner_markov_dirichlet_v1", "calibrated": False,
            "signal": "client_asserted_action", "window_days": days}


def context_key(tenant: UUID, owner: UUID, snapshot: FrozenContext, messages: list[Message],
                prompt: str, action: str, max_tokens: int) -> str:
    return fingerprint({"tenant": str(tenant), "owner": str(owner), "context": snapshot.model_dump(mode="json"),
                        "messages": [x.model_dump() for x in messages], "prompt": prompt,
                        "action": action, "max_tokens": max_tokens})


async def source_versions_current(ctx: Context, snapshot: FrozenContext) -> bool:
    for version in snapshot.sources:
        record = await ctx.store.get(version.source_id)
        if fingerprint(record["payload"]) != version.sha256:
            return False
    return True


async def perform(ctx: Context, operation: str, payload: dict) -> dict:
    """Dispatch an authorized, bounded operation; every query remains owner-scoped."""
    if operation not in OPERATIONS:
        raise ValueError("unknown learning operation")
    request = OPERATIONS[operation].model_validate(payload)
    consent = CONSENTS[operation]
    if consent:
        await ctx.require_consent(consent)
    now = utcnow()

    if isinstance(request, Remember):
        if request.observed_at and request.observed_at > now + timedelta(minutes=5):
            raise ValueError("memory observation cannot be in the future")
        lineage = await ancestors(ctx, request.source_ids)
        embedding = (await ctx.models.vectors([request.text]))[0]
        cosine(embedding, embedding)
        data = request.model_dump(mode="json")
        data.update({"observed_at": (request.observed_at or now).isoformat(),
                     "expires_at": (now + timedelta(days=request.expires_after_days)).isoformat(),
                     "embedding": embedding, "embedding_model": ctx.settings.embedding,
                     "lineage": lineage, "authority": "owner_assertion", "citation_entailment_verified": False})
        identifier = await ctx.store.create("memory.episode", data, parents=request.source_ids,
                                             metadata={"pinned": request.pinned, "kind": request.kind})
        return {"memory_id": str(identifier), "expires_at": data["expires_at"], "pinned": request.pinned,
                "authority": "owner_assertion"}

    if isinstance(request, Recall):
        records = await ctx.store.list("memory.episode", limit=request.scan_limit, payloads=True)
        query = (await ctx.models.vectors([request.query], query=True))[0]
        matches = []
        for record in records:
            data = record["payload"]
            decay = decay_weight(data, now)
            if not decay or data["embedding_model"] != ctx.settings.embedding:
                continue
            similarity = cosine(query, data["embedding"])
            if similarity < request.min_similarity:
                continue
            score = max(0, similarity) * (0.8 + 0.2 * data["importance"]) * decay
            matches.append({"memory_id": str(record["id"]), "text": data["text"], "citations": data["citations"],
                            "score": score, "similarity": similarity, "decay": decay, "pinned": data["pinned"],
                            "observed_at": data["observed_at"], "expires_at": data["expires_at"],
                            "authority": "owner_assertion", "source_ids": data["source_ids"]})
        matches.sort(key=lambda x: (-x["score"], x["memory_id"]))
        return {"memories": matches[:request.limit], "scanned": len(records),
                "scan_limit_reached": len(records) == request.scan_limit, "recall_guaranteed": False}

    if isinstance(request, Forget):
        await ctx.store.get(request.memory_id, kind="memory.episode")
        await ctx.store.erase(request.memory_id)
        return {"forgotten": str(request.memory_id), "derivatives_invalidated": True}

    if isinstance(request, Compress):
        identifiers = list(dict.fromkeys(request.memory_ids))
        records = [await ctx.store.get(x, kind="memory.episode") for x in identifiers]
        if any(decay_weight(x["payload"], now) == 0 for x in records):
            raise ValueError("expired memories cannot enter a new compression artifact")
        tree = memory_tree(records, request.max_summary_chars, request.fanout)
        tree["expires_at"] = min(x["payload"]["expires_at"] for x in records)
        identifier = await ctx.store.create("memory.compression", tree, parents=identifiers,
                                             metadata={"source_count": len(records), "lossy": True})
        return {"compression_id": str(identifier), "summary": tree["summary"], "citations": tree["citations"],
                "source_memory_ids": tree["lineage"], "expires_at": tree["expires_at"], "lossy": True}

    if isinstance(request, Preference):
        source = await ctx.store.get(request.source_id)
        if source["kind"] != "source.interaction":
            raise ValueError("explicit edit preference requires a completed source interaction")
        original_messages = source["payload"].get("request", {}).get("messages", [])
        if (len(original_messages) != 1 or original_messages[0].get("role") != "user"
                or original_messages[0].get("content") != request.prompt
                or source["payload"].get("response") != request.rejected):
            raise ValueError("prompt and rejected response must match the exact stored interaction")
        if source["payload"].get("state", "complete") != "complete":
            raise ValueError("only complete interactions can form preference pairs")
        data = request.model_dump(mode="json")
        data.update({"lineage": await ancestors(ctx, [request.source_id]),
                     "label": "explicit_owner_preference", "correctness_verified": False,
                     "scope": "owner", "created_at": now.isoformat(), "prompt_sha256": fingerprint(request.prompt)})
        identifier = await ctx.store.create("learning.preference", data, parents=[request.source_id],
                                             metadata={"label": "explicit_owner_preference", "scope": "owner"})
        return {"preference_id": str(identifier), "label": data["label"], "correctness_verified": False}

    if isinstance(request, Behavior):
        await ctx.store.get(request.source_id)
        data = request.model_dump(mode="json")
        data.update({"confidence": "unlabeled", "gold_label": False, "training_pair": False,
                     "observed_at": now.isoformat()})
        identifier = await ctx.store.create("learning.behavior", data, parents=[request.source_id],
                                             metadata={"event": request.event, "training_pair": False})
        return {"signal_id": str(identifier), "training_pair": False, "gold_label": False}

    if isinstance(request, Correction):
        data = request.model_dump(mode="json")
        data.update({"quote_checks": await verify_evidence(ctx, request.evidence),
                     "scope": "owner", "status": "pending_owner_verification",
                     "expires_at": (now + timedelta(days=request.expires_after_days)).isoformat()})
        identifier = await ctx.store.create("learning.correction", data,
                                             parents=list(dict.fromkeys(x.source_id for x in request.evidence)),
                                             metadata={"scope": "owner", "domain": request.domain})
        return {"correction_id": str(identifier), "status": data["status"], "entailment_verified": False}

    if isinstance(request, VerifyCorrection):
        record = await ctx.store.get(request.correction_id, kind="learning.correction")
        if timestamp(record["payload"]["expires_at"]) <= now:
            raise ValueError("expired correction cannot be verified")
        checks = await verify_evidence(ctx, [EvidenceQuote.model_validate(x) for x in record["payload"]["evidence"]])
        data = {"correction_id": str(request.correction_id), "reviewer": str(ctx.owner),
                "verification": "owner_review_and_exact_source_quote", "note": request.note,
                "quote_checks": checks, "verified_at": now.isoformat(), "scope": "owner",
                "expires_at": record["payload"]["expires_at"], "automated_fact_proof": False}
        identifier = await ctx.store.create("learning.correction_verification", data,
                                             parents=[request.correction_id], metadata={"scope": "owner"})
        return {"verification_id": str(identifier), "status": "owner_verified", "automated_fact_proof": False}

    if isinstance(request, CheckCorrections):
        records = await ctx.store.list("learning.correction_verification", limit=request.scan_limit, payloads=True)
        findings = []
        stale_rules = []
        source_digests: dict[str, str] = {}
        seen = set()
        for record in records:
            data = record["payload"]
            if timestamp(data["expires_at"]) <= now or data["correction_id"] in seen:
                continue
            seen.add(data["correction_id"])
            rule = (await ctx.store.get(UUID(data["correction_id"]), kind="learning.correction"))["payload"]
            if rule["domain"] == request.domain:
                for evidence in data["quote_checks"]:
                    source_id = evidence["source_id"]
                    if source_id not in source_digests:
                        source_digests[source_id] = fingerprint((await ctx.store.get(UUID(source_id)))["payload"])
                if any(source_digests[x["source_id"]] != x["source_payload_sha256"] for x in data["quote_checks"]):
                    stale_rules.append(data["correction_id"])
                    continue
                violations = rule_violations(rule, request.prompt, request.draft)
                if violations:
                    findings.append({"correction_id": data["correction_id"], "violations": violations,
                                     "explanation": rule["explanation"], "evidence": rule["evidence"]})
        return {"findings": findings, "blocked_by_owner_rules": bool(findings),
                "stale_rules_requiring_review": stale_rules,
                "method": "verified_owner_literal_constraints", "factual_correctness_guaranteed": False,
                "scanned": len(records), "scan_limit_reached": len(records) == request.scan_limit}

    if isinstance(request, RevokeCorrection):
        await ctx.store.get(request.correction_id, kind="learning.correction")
        await ctx.store.erase(request.correction_id)
        return {"revoked": str(request.correction_id)}

    if isinstance(request, Observe):
        await ctx.store.get(request.source_id)
        data = request.model_dump(mode="json")
        data.update({"observed_at": now.isoformat(), "signal": "client_asserted_action"})
        identifier = await ctx.store.create("prediction.transition", data, parents=[request.source_id],
                                             metadata={"previous": request.previous, "action": request.action})
        return {"observation_id": str(identifier)}

    if isinstance(request, Predict):
        records = await ctx.store.list("prediction.transition", limit=request.scan_limit, payloads=True)
        result = predictions(records, request.previous, now, request.lookback_days)
        result["predictions"] = result["predictions"][:request.limit]
        result.update({"scanned": len(records), "scan_limit_reached": len(records) == request.scan_limit})
        return result

    if isinstance(request, Precompute):
        records = await ctx.store.list("prediction.transition", limit=1000, payloads=True)
        forecast = predictions(records, request.previous, now)
        target = next(x for x in forecast["predictions"] if x["action"] == request.predicted_action)
        if forecast["observations"] < request.min_observations or target["wilson_lower"] < request.min_lower_bound:
            return {"computed": False, "reason": "insufficient_prediction_evidence", "forecast": target}
        if not await source_versions_current(ctx, request.context):
            raise ValueError("precompute source version changed")
        provider = next((p for p in ctx.settings.providers if p.name == request.context.provider), None)
        if provider is None or provider.kind != "local" or provider.revision != request.context.model_revision:
            raise ValueError("precompute requires an approved pinned local provider revision")
        from ..router import Run
        run = Run(pinned_provider=provider.name)
        messages = [x.model_dump() for x in request.messages] + [{"role": "user", "content": request.predicted_prompt}]
        answer = await ctx.router.complete(messages, tier=provider.tier, external=False,
                                           max_tokens=request.max_tokens, run=run)
        if run.finish_reason != "stop":
            raise ValueError("incomplete speculative response is not reusable")
        await ctx.require_consent("precompute")
        if not await source_versions_current(ctx, request.context):
            raise ValueError("source changed during precomputation")
        data = {"key": context_key(ctx.tenant, ctx.owner, request.context, request.messages,
                                    request.predicted_prompt, request.predicted_action, request.max_tokens),
                "context": request.context.model_dump(mode="json"), "response": answer,
                "expires_at": (utcnow() + timedelta(seconds=request.expires_in_seconds)).isoformat(),
                "provider": run.provider, "model": run.model, "forecast": target,
                "created_at": now.isoformat(), "source": "local_speculative_inference"}
        identifier = await ctx.store.create("prediction.precompute", data,
                                             parents=[x.source_id for x in request.context.sources],
                                             metadata={"expires_at": data["expires_at"], "scope": "owner"})
        return {"computed": True, "precompute_id": str(identifier), "expires_at": data["expires_at"],
                "automatic_chat_reuse": False}

    if isinstance(request, Eligible):
        record = await ctx.store.get(request.precompute_id, kind="prediction.precompute")
        data = record["payload"]
        key = context_key(ctx.tenant, ctx.owner, request.context, request.messages,
                          request.current_prompt, request.action, request.max_tokens)
        current = await source_versions_current(ctx, request.context)
        provider = next((p for p in ctx.settings.providers if p.name == request.context.provider), None)
        eligible = (key == data["key"] and timestamp(data["expires_at"]) > now and current
                    and provider is not None and provider.kind == "local"
                    and provider.revision == request.context.model_revision)
        return {"eligible": eligible, "response": data["response"] if eligible else None,
                "match": "exact_frozen_context", "automatic_chat_reuse": False}

    raise ValueError("unhandled learning operation")
