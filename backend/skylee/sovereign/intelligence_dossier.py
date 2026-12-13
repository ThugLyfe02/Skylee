"""AXIOM V9: owner-authorized, bitemporal evidence dossiers.

A dossier compiles exact quotations, declared inference, historical revisions
and dependency constraints. It is a bounded read-only analysis, not a memory
mutation, factual-entailment proof, trusted timestamp or production policy.
Existing source authorization and consent barriers remain authoritative.
"""
from __future__ import annotations

import asyncio
from collections import defaultdict
from hashlib import sha256
import json
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request as HttpRequest
from pydantic import Field, StrictBool, StrictInt, model_validator

from ..db import scoped
from .common import from_state
from .documents import Request
from .frontier_common import Quote, Sources, sha
from .verification_planner import (
    Key, MAX_CLAIMS, PlanningInput, Target, choose, topological_order,
)

VERSION = "axiom-dossier-v1"
MAX_EVIDENCE = 16
MAX_REVISIONS = 128
MAX_REQUEST_BYTES = 128 * 1024
MAX_QUOTE_BYTES = 32 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_TIME = 4_102_444_800
MAX_SECONDS = 25
Timestamp = Annotated[StrictInt, Field(ge=0, le=MAX_TIME)]


class Claim(Request):
    key: Key
    required: StrictBool = False
    priority: StrictInt = Field(default=1, ge=1, le=1000)
    dependencies: list[Key] = Field(default_factory=list, max_length=16)
    max_age_seconds: StrictInt = Field(default=2_592_000, ge=1, le=MAX_TIME)

    @model_validator(mode="after")
    def unique_dependencies(self):
        if len(set(self.dependencies)) != len(self.dependencies):
            raise ValueError("Duplicate claim dependency")
        return self


class Revision(Request):
    key: Key
    branch: Key
    sequence: StrictInt = Field(ge=1, le=MAX_REVISIONS)
    # Explicit predecessor reference, not an independently anchored timestamp.
    previous_sequence: StrictInt | None = Field(default=None, ge=1, le=MAX_REVISIONS)
    recorded_at: Timestamp
    valid_from: Timestamp
    valid_until: Timestamp
    status: Literal["quotation", "inference", "disputed", "unknown", "withdrawn"]
    value: str | None = Field(default=None, min_length=1, max_length=1000)
    evidence_indices: list[StrictInt] = Field(default_factory=list, max_length=MAX_EVIDENCE)

    @model_validator(mode="after")
    def validate_revision(self):
        if self.valid_from >= self.valid_until:
            raise ValueError("Revision has empty effective interval")
        if len(set(self.evidence_indices)) != len(self.evidence_indices):
            raise ValueError("Duplicate evidence index")
        if self.status in ("unknown", "withdrawn"):
            if self.value is not None or self.evidence_indices:
                raise ValueError("Unknown/withdrawn revisions cannot assert evidence")
        elif self.value is None or not self.value.strip():
            raise ValueError("Asserted revision requires a nonempty value")
        if self.status in ("quotation", "disputed") and not self.evidence_indices:
            raise ValueError("Quoted or disputed revision requires source evidence")
        return self


class DossierRequest(Request):
    owner_approved: StrictBool
    effective_at: Timestamp
    known_at: Timestamp
    claims: list[Claim] = Field(min_length=1, max_length=MAX_CLAIMS)
    revisions: list[Revision] = Field(default_factory=list, max_length=MAX_REVISIONS)
    evidence: list[Quote] = Field(default_factory=list, max_length=MAX_EVIDENCE)
    plan: PlanningInput | None = None
    expected_report_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_graph(self):
        if not self.owner_approved:
            raise ValueError("Explicit owner approval required")
        if len({claim.key for claim in self.claims}) != len(self.claims):
            raise ValueError("Duplicate claim key")
        if sum(len(q.text.encode("utf-8")) for q in self.evidence) > MAX_QUOTE_BYTES:
            raise ValueError("Evidence exceeds aggregate quotation budget")
        identities = {(q.source_id, q.payload_sha256, q.pointer, q.start, q.text)
                      for q in self.evidence}
        if len(identities) != len(self.evidence):
            raise ValueError("Duplicate exact evidence span")
        known = {claim.key for claim in self.claims}
        topological_order({c.key: set(c.dependencies) for c in self.claims})
        for revision in self.revisions:
            if revision.key not in known:
                raise ValueError("Unknown revision claim")
            if any(i < 0 or i >= len(self.evidence) for i in revision.evidence_indices):
                raise ValueError("Invalid evidence index")
        # Validate the entire supplied history, including out-of-cutoff revisions.
        histories(self.revisions)
        if self.plan is not None:
            topological_order({a.key: set(a.parents) for a in self.plan.actions})
            if any(set(a.covers) - known for a in self.plan.actions):
                raise ValueError("Unknown plan coverage claim")
        return self


def histories(revisions):
    """Strict per-branch sequence, recorded-time monotonicity, terminal withdrawal."""
    branches = defaultdict(list)
    for revision in revisions:
        branches[(revision.key, revision.branch)].append(revision)
    for branch, rows in branches.items():
        rows.sort(key=lambda r: r.sequence)
        previous = None
        for i, row in enumerate(rows, 1):
            if row.sequence != i or row.previous_sequence != (i - 1 if i > 1 else None):
                raise ValueError("Incomplete or forked revision chain")
            if previous is not None:
                if previous.status == "withdrawn":
                    raise ValueError("A withdrawn branch cannot be reactivated")
                if row.recorded_at <= previous.recorded_at:
                    raise ValueError("Revision observation times must strictly increase")
            elif row.status == "withdrawn":
                raise ValueError("Cannot withdraw a nonexistent branch")
            previous = row
    return dict(branches)


def _revision_commitments(rows):
    result = []
    parent = None
    for row in rows:
        commitment = sha({"version": VERSION, "previous": parent,
                          "revision": row.model_dump(mode="json")})
        result.append({"sequence": row.sequence, "commitment": commitment,
                       "previous_commitment": parent, "status": row.status})
        parent = commitment
    return result


def _validated_bindings(request, bindings):
    if len(bindings) != len(request.evidence):
        raise ValueError("Evidence binding cardinality mismatch")
    result = []
    for expected, observed in zip(request.evidence, bindings):
        if not isinstance(observed, dict):
            raise ValueError("Invalid source binding")
        if any(observed.get(k) != v for k, v in expected.model_dump(mode="json").items()):
            raise ValueError("Evidence binding does not match request")
        if observed.get("exact_quote_verified") is not True:
            raise ValueError("Source span verification missing")
        if observed.get("claim_entailment_verified") is not False:
            raise ValueError("Unsupported claim entailment assertion")
        if not isinstance(observed.get("citation"), str):
            raise ValueError("Missing source citation")
        # Never echo raw quotes in the report; caller already supplied them.
        result.append({
            "source_id": str(expected.source_id),
            "payload_sha256": expected.payload_sha256,
            "pointer": expected.pointer,
            "start": expected.start,
            "length": len(expected.text),
            "text_sha256": sha256(expected.text.encode("utf-8")).hexdigest(),
            "citation": observed["citation"],
            "source_kind": observed.get("source_kind"),
            "exact_quote_verified": True,
            "claim_entailment_verified": False,
        })
    return result


def _validate_quotation(row, request):
    # Exact whole-span identity, deliberately stricter than substring matching.
    if row.status == "quotation" and not any(
            row.value == request.evidence[i].text for i in row.evidence_indices):
        raise ValueError("Quoted value is not an exact authorized evidence span")


def _select(rows, effective_at, known_at):
    # Current withdrawal wins even when requesting a historical known_at.
    if rows[-1].status == "withdrawn":
        return None, "withdrawn"
    # A later known revision supersedes earlier revisions for its effective
    # window. Outside that window, a prior effective revision may remain relevant.
    available = [r for r in rows if r.recorded_at <= known_at
                 and r.valid_from <= effective_at < r.valid_until]
    return (available[-1], "selected") if available else (None, "out_of_window")


def _branch_report(rows, claim, request, bindings):
    for row in rows:
        _validate_quotation(row, request)
    selected, state = _select(rows, request.effective_at, request.known_at)
    revision_hashes = _revision_commitments(rows)
    report = {
        "branch": rows[0].branch,
        "history": revision_hashes,
        "state": state,
        "selected_sequence": None,
        "selected_commitment": None,
        "value_sha256": None,
        "evidence": [],
        "fresh": False,
        "declared_age_seconds": None,
    }
    if selected is None:
        return report
    age = request.known_at - selected.recorded_at
    report.update(
        selected_sequence=selected.sequence,
        selected_commitment=revision_hashes[selected.sequence-1]["commitment"],
        state=selected.status,
        fresh=age <= claim.max_age_seconds,
        declared_age_seconds=age,
        value_sha256=sha256(selected.value.encode("utf-8")).hexdigest()
            if selected.value is not None else None,
        evidence=[bindings[i] for i in sorted(selected.evidence_indices)],
    )
    return report


def _claim_report(claim, branches, dependencies):
    assertions = [row for row in branches
                  if row["state"] in ("quotation", "inference", "disputed")]
    digests = {row["value_sha256"] for row in assertions}
    exact = [row for row in assertions if row["state"] == "quotation" and row["fresh"]]
    blockers = []
    if any(row["state"] == "disputed" for row in assertions):
        blockers.append("declared_dispute")
    if len(digests) > 1:
        # Exact textual disagreement, not semantic contradiction detection.
        blockers.append("different_asserted_values")
    if not exact:
        if assertions and all(not row["fresh"] for row in assertions):
            blockers.append("stale_assertions")
        else:
            blockers.append("no_fresh_exact_quotation")
    if any(row["state"] == "unknown" for row in branches):
        blockers.append("explicit_unknown_branch")
    blocked_parents = sorted(key for key in claim.dependencies
                             if not dependencies[key]["evidence_ready"])
    if blocked_parents:
        blockers.append("dependency_unready")
    # Auxiliary evidence may supply context but is not another matching quote.
    matching = [q for row in exact for q in row["evidence"]
                if q["text_sha256"] == row["value_sha256"]]
    sources = {q["source_id"] for q in matching}
    payloads = {q["payload_sha256"] for q in matching}
    return {
        "key": claim.key,
        "required": claim.required,
        "priority": claim.priority,
        "branches": branches,
        "dependency_blockers": blocked_parents,
        "blockers": blockers,
        "evidence_ready": not blockers,
        "distinct_source_ids": len(sources),
        "distinct_payload_digests": len(payloads),
        "source_independence_verified": False,
        "factual_truth_verified": False,
    }


def compile_report(request: DossierRequest, source_bindings):
    """Deterministic compiler; public callers must use authorize_and_compile."""
    bindings = _validated_bindings(request, source_bindings)
    branches = histories(request.revisions)
    claims = {claim.key: claim for claim in request.claims}
    order = topological_order({key: set(c.dependencies) for key, c in claims.items()})
    reports = {}
    for key in order:
        claim = claims[key]
        branch_reports = [_branch_report(rows, claim, request, bindings)
                          for (claim_key, _), rows in sorted(branches.items())
                          if claim_key == key]
        reports[key] = _claim_report(claim, branch_reports, reports)
    # A required claim inherits every transitive prerequisite. An action that
    # merely covers the downstream claim cannot hide an unresolved ancestor.
    required_closure = {c.key for c in claims.values() if c.required}
    pending = list(required_closure)
    while pending:
        for parent in claims[pending.pop()].dependencies:
            if parent not in required_closure:
                required_closure.add(parent)
                pending.append(parent)
    unresolved = [Target(key, row["priority"], key in required_closure)
                  for key, row in reports.items() if not row["evidence_ready"]]
    required_blockers = [target.key for target in unresolved if reports[target.key]["required"]]
    required_dependency_blockers = [target.key for target in unresolved if target.required]
    plan = choose(request.plan, set(claims), unresolved) if request.plan else None
    # The expectation itself is excluded from the input commitment so replay
    # does not change the commitment it attempts to reproduce.
    input_data = request.model_dump(mode="json", exclude={"expected_report_sha256"})
    report = {
        "version": VERSION,
        "request_sha256": sha(input_data),
        "effective_at": request.effective_at,
        "known_at": request.known_at,
        "timestamps_independently_authenticated": False,
        "claims": [reports[key] for key in order],
        "required_blockers": required_blockers,
        "required_dependency_blockers": required_dependency_blockers,
        "required_evidence_ready": not required_dependency_blockers,
        "verification_plan": plan,
        "exact_quote_count": len(bindings),
        "factual_truth_verified": False,
        "production_authority": False,
        "memory_mutation": False,
        "scope": "Owner-declared bitemporal history and exact source spans; no semantic truth proof.",
    }
    report_sha = sha(report)
    if request.expected_report_sha256 is not None and request.expected_report_sha256 != report_sha:
        raise ValueError("Dossier deterministic replay mismatch")
    report["report_sha256"] = report_sha
    if len(json.dumps(report, ensure_ascii=False, allow_nan=False).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise ValueError("Compiled dossier exceeds response limit")
    return report


async def authorize_and_compile(ctx, request: DossierRequest):
    """Require live consent, bounded sources, and revalidate after computation."""
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    bindings = []
    for quote in request.evidence:
        bindings.append(await sources.quote(quote))
    # The exact optimizer is CPU-bound but bounded; don't stall the event loop.
    result = await asyncio.to_thread(compile_report, request, bindings)
    await sources.revalidate()
    async with scoped(ctx.pool, ctx.tenant) as db:
        await ctx.fence(db)
    return result


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def parse_request(raw: bytes):
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("Dossier request exceeds byte limit")
    def reject_constant(_):
        raise ValueError("Nonfinite JSON number")
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object,
                           parse_constant=reject_constant)
    except (UnicodeError, RecursionError) as error:
        raise ValueError("Invalid dossier JSON") from error
    return DossierRequest.model_validate(value)


def mount_dossier(app, identity, translate):
    """Add a separate versioned endpoint; leave historical task schemas frozen."""
    @app.get("/v1/sovereign/intelligence/dossier/schema")
    async def dossier_schema(p=Depends(identity)):
        return {"version": VERSION, "input_schema": DossierRequest.model_json_schema(),
                "max_request_bytes": MAX_REQUEST_BYTES,
                "consent": "memory", "read_only": True,
                "production_authority": False}

    @app.post("/v1/sovereign/intelligence/dossier")
    async def dossier(req: HttpRequest, p=Depends(identity)):
        raw = bytearray()
        async for chunk in req.stream():
            if len(raw) + len(chunk) > MAX_REQUEST_BYTES:
                raise HTTPException(413, "Dossier request exceeds byte limit")
            raw.extend(chunk)
        try:
            request = parse_request(bytes(raw))
            async with asyncio.timeout(MAX_SECONDS):
                return await authorize_and_compile(from_state(req.app.state, p), request)
        except TimeoutError:
            raise HTTPException(504, "Dossier deadline exceeded") from None
        except (ValueError, PermissionError) as error:
            raise translate(error) from None
