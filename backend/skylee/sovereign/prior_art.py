"""Dated, owner-reviewed claim-element evidence matrices and drafting packets.

Only supplied sources are compared. Coverage is a review label, not a novelty,
enablement, validity, infringement or filing-priority determination.
"""
from __future__ import annotations

from datetime import date
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .belief_design import Approval, IDENT, SHA, approval_payload, bind_approval, parents, read_approved
from .documents import Request
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "reviewed-prior-art-corpus-v1"
SCOPE = {"source_collection_exhaustive": False, "novelty_or_patentability_proven": False,
         "reference_legal_eligibility_verified": False, "automated_filing_or_publication": False}


class Element(Request):
    id: str = Field(pattern=IDENT)
    text: str = Field(min_length=4, max_length=1600)
    source_index: int = Field(ge=0, le=15)


class Claim(Request):
    id: str = Field(pattern=IDENT)
    preamble: str = Field(min_length=4, max_length=600)
    elements: list[str] = Field(min_length=1, max_length=24)
    depends_on: str | None = Field(default=None, pattern=IDENT)


class Reference(Request):
    id: str = Field(pattern=IDENT)
    publication_id: str = Field(min_length=1, max_length=160)
    public_url: str = Field(min_length=10, max_length=1200)
    published_on: date
    source_indices: list[int] = Field(min_length=1, max_length=16)
    public_source_confirmed: StrictBool

    @model_validator(mode="after")
    def public(self):
        url = urlsplit(self.public_url)
        if not self.public_source_confirmed or url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError("Each reference requires a reviewed public HTTPS source locator")
        if len(set(self.source_indices)) != len(self.source_indices):
            raise ValueError("Reference source indexes must be distinct")
        return self


class Define(Approval):
    title: str = Field(min_length=4, max_length=200)
    cutoff: date
    elements: list[Element] = Field(min_length=1, max_length=24)
    claims: list[Claim] = Field(min_length=1, max_length=12)
    references: list[Reference] = Field(min_length=1, max_length=12)

    @model_validator(mode="after")
    def consistent(self):
        names = {e.id for e in self.elements}
        claims = {c.id: c for c in self.claims}
        if len(names) != len(self.elements) or len(claims) != len(self.claims) or len({r.id for r in self.references}) != len(self.references):
            raise ValueError("Claim, element and reference identifiers must be unique")
        indexes = [e.source_index for e in self.elements]+[i for r in self.references for i in r.source_indices]
        if any(i < 0 or i >= len(self.sources) for i in indexes):
            raise ValueError("Claim or reference source index is outside approved sources")
        for claim in self.claims:
            if len(set(claim.elements)) != len(claim.elements) or not set(claim.elements) <= names:
                raise ValueError("A claim must refer to distinct declared elements")
            if claim.depends_on is not None and claim.depends_on not in claims:
                raise ValueError("Dependent claim names an undeclared parent")
            seen, current = set(), claim
            while current is not None:
                if current.id in seen:
                    raise ValueError("Claim dependency cycle")
                seen.add(current.id)
                current = claims.get(current.depends_on)
        return self


class Selected(Request):
    corpus_id: UUID
    corpus_sha256: str = Field(pattern=SHA)


class Mapping(Request):
    element_id: str = Field(pattern=IDENT)
    reference_id: str = Field(pattern=IDENT)
    relation: Literal["reviewed_support", "reviewed_contradiction", "unclear"]
    evidence: Quote
    rationale: str = Field(min_length=12, max_length=1200)
    owner_reviewed: StrictBool

    @model_validator(mode="after")
    def reviewed(self):
        if not self.owner_reviewed:
            raise ValueError("Element mapping must be explicitly reviewed")
        return self


class Matrix(Selected):
    mappings: list[Mapping] = Field(default_factory=list, max_length=144)

    @model_validator(mode="after")
    def distinct(self):
        if len({(m.element_id, m.reference_id) for m in self.mappings}) != len(self.mappings):
            raise ValueError("One reviewed status is allowed per element/reference pair")
        return self


class Draft(Selected):
    claim_ids: list[str] = Field(min_length=1, max_length=12)
    review_only_confirmed: StrictBool

    @model_validator(mode="after")
    def review(self):
        if not self.review_only_confirmed or len(set(self.claim_ids)) != len(self.claim_ids):
            raise ValueError("Distinct claims and review-only confirmation are required")
        return self


OPERATIONS = {"prior_art.define": Define, "prior_art.matrix": Matrix, "prior_art.draft": Draft}
CONSENTS = {name: "memory" for name in OPERATIONS}


def inherited_elements(corpus: Define, identifier: str) -> list[str]:
    claims = {claim.id: claim for claim in corpus.claims}
    pending, result = identifier, []
    while pending is not None:
        claim = claims[pending]
        result = claim.elements+result
        pending = claim.depends_on
    return list(dict.fromkeys(result))


def validate_mapping(corpus: Define, request: Matrix):
    references = {r.id: r for r in corpus.references}
    names = {e.id for e in corpus.elements}
    for mapping in request.mappings:
        if mapping.element_id not in names or mapping.reference_id not in references:
            raise ValueError("Mapping references an undeclared element or publication")
        allowed_sources = {corpus.sources[i].source_id for i in references[mapping.reference_id].source_indices}
        if mapping.evidence.source_id not in allowed_sources:
            raise ValueError("Mapping quote must come from its named reference")


def matrix_result(corpus: Define, request: Matrix):
    validate_mapping(corpus, request)
    mapping = {(m.element_id, m.reference_id): m for m in request.mappings}
    rows = []
    for claim in corpus.claims:
        elements = inherited_elements(corpus, claim.id)
        comparisons = []
        for reference in corpus.references:
            statuses = {e: mapping[(e, reference.id)].relation if (e, reference.id) in mapping else "unreviewed" for e in elements}
            prior = reference.published_on <= corpus.cutoff
            all_supported = all(status == "reviewed_support" for status in statuses.values())
            comparisons.append({"reference_id": reference.id, "published_on": reference.published_on.isoformat(),
                                "on_or_before_declared_cutoff": prior, "element_review_status": statuses,
                                "complete_reviewed_element_coverage": all_supported,
                                "dated_complete_coverage_candidate": prior and all_supported,
                                "arrangement_inherency_and_legal_eligibility_require_review": True})
        gaps = [e for e in elements if not any(r["on_or_before_declared_cutoff"] and r["element_review_status"][e] == "reviewed_support" for r in comparisons)]
        rows.append({"claim_id": claim.id, "inherited_elements": elements, "references": comparisons,
                     "elements_without_reviewed_prior_support": gaps,
                     "gaps_are_not_novelty_proof": True})
    return {"claims": rows, "declared_cutoff": corpus.cutoff.isoformat(), "scope": SCOPE,
            "combined_references_are_not_reported_as_single_reference_coverage": True}


def draft_result(corpus: Define, request: Draft):
    claims, elements = {c.id: c for c in corpus.claims}, {e.id: e.text for e in corpus.elements}
    if not set(request.claim_ids) <= set(claims):
        raise ValueError("Draft names an undeclared claim")
    selected = set(request.claim_ids)
    if any(claims[key].depends_on and claims[key].depends_on not in selected for key in selected):
        raise ValueError("Dependent claim drafts must include their parents")
    ordered, remaining = [], set(selected)
    while remaining:
        ready = sorted(key for key in remaining if claims[key].depends_on is None or claims[key].depends_on in ordered)
        ordered.extend(ready)
        remaining -= set(ready)
    numbering = {key: index for index, key in enumerate(ordered, 1)}
    drafts = []
    for key in ordered:
        claim = claims[key]
        dependency = f" of claim {numbering[claim.depends_on]}" if claim.depends_on else ""
        drafts.append({"claim_id": key, "number": numbering[key],
                       "text": f"{numbering[key]}. {claim.preamble}{dependency}, comprising: "+"; ".join(elements[e] for e in claim.elements)+"."})
    document = {"title": corpus.title, "claims": drafts, "scope": SCOPE,
                "status": "owner_supplied_language_for_professional_review",
                "disclosure_support_and_claim_construction_verified": False}
    return {**document, "content_commitment_sha256": sha(document), "external_timestamp_or_publication_proof": False}


async def selected(sources, request):
    return await read_approved(sources, request.corpus_id, "prior_art.corpus", Define, VERSION, request.corpus_sha256)


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown prior-art operation")
    await ctx.require_consent("memory")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Define):
        result = approval_payload(request, await bind_approval(sources, request), version=VERSION,
                                  authority="owner_reviewed_claim_elements_and_dated_public_references")
        kind, dependencies = "prior_art.corpus", parents(request)
    else:
        corpus, saved = await selected(sources, request)
        bindings = saved["source_bindings"]
        if isinstance(request, Matrix):
            validate_mapping(corpus, request)
            bindings = bindings+[await sources.quote(m.evidence) for m in request.mappings]
            computed, kind = matrix_result(corpus, request), "prior_art.matrix"
            dependencies = [request.corpus_id, *(m.evidence.source_id for m in request.mappings)]
        else:
            computed, kind, dependencies = draft_result(corpus, request), "prior_art.draft", [request.corpus_id]
        result = {"version": "checked-prior-art-result-v1", "operation": operation,
                  "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": computed}
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, result, dependencies)
    return {"record_id": str(identifier), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    saved = (await sources.get(record_id))["payload"]
    if saved.get("version") != "checked-prior-art-result-v1" or saved.get("operation") not in ("prior_art.matrix", "prior_art.draft"):
        raise ValueError("Not a checked prior-art comparison or draft")
    request = OPERATIONS[saved["operation"]].model_validate(saved["request"])
    corpus, defined = await selected(sources, request)
    bindings = defined["source_bindings"]
    if isinstance(request, Matrix):
        bindings = bindings+[await sources.quote(m.evidence) for m in request.mappings]
        replay = matrix_result(corpus, request)
    else:
        replay = draft_result(corpus, request)
    if replay != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Prior-art record failed exact replay")
    await sources.revalidate()
    return {"record_id": str(record_id), "result": replay, "assumptions": corpus.assumptions,
            "source_bindings": bindings, "scope": SCOPE, "deterministic_replay_verified": True}
