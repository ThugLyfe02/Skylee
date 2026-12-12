"""Source/effective-date-bound, owner-reviewed finite ground rule evaluation.

This is a restricted stratified rule interpreter, not Prolog execution or a live
law service. Explicit true/false assertions can conflict without explosion.
Absence tests require an expressly declared closed-world proposition.
"""
from __future__ import annotations

import asyncio
from datetime import date
import re
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, sha
from .belief_design import (Approval, Budget, IDENT, SHA, approval_payload, bind_approval,
                            parents, read_approved, save_record)

VERSION = "reviewed-stratified-jurisdiction-rules-v1"
SCOPE = {"authority": "derivation_in_owner_approved_ground_rules_at_declared_date",
         "automatically_current_law": False, "legal_truth_verified": False,
         "source_entailment_verified": False, "jurisdictional_applicability_verified": False,
         "general_prolog_executed": False, "access_control_or_legal_action_authorized": False}


class Proposition(Request):
    key: str = Field(pattern=IDENT)
    meaning: str = Field(min_length=1, max_length=1000)
    closed_world: StrictBool = False


class Assertion(Request):
    key: str = Field(pattern=IDENT)
    value: StrictBool


class Condition(Assertion):
    absent: StrictBool = False


class Rule(Request):
    id: str = Field(pattern=IDENT)
    conditions: list[Condition] = Field(min_length=1, max_length=8)
    conclusion: Assertion
    effective_from: date
    effective_until: date | None = None
    source_indices: list[StrictInt] = Field(min_length=1, max_length=16)
    interpretation: str = Field(min_length=12, max_length=2000)

    @model_validator(mode="after")
    def interval(self):
        if self.effective_until is not None and self.effective_until <= self.effective_from:
            raise ValueError("Rule validity interval must be nonempty")
        if len(set(self.source_indices)) != len(self.source_indices) or any(x < 0 for x in self.source_indices):
            raise ValueError("Rule source indices must be distinct and nonnegative")
        if len({(c.key, c.value, c.absent) for c in self.conditions}) != len(self.conditions):
            raise ValueError("Duplicate rule condition")
        return self


class RuleModel(Request):
    title: str = Field(min_length=1, max_length=200)
    jurisdiction: str = Field(min_length=1, max_length=100)
    coverage_start: date
    coverage_end: date
    source_review_date: date
    propositions: list[Proposition] = Field(min_length=1, max_length=64)
    rules: list[Rule] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def structure(self):
        if self.coverage_end < self.coverage_start:
            raise ValueError("Coverage interval is empty")
        names = {p.key for p in self.propositions}
        if len(names) != len(self.propositions) or len({r.id for r in self.rules}) != len(self.rules):
            raise ValueError("Rule and proposition identifiers must be distinct")
        closed = {p.key for p in self.propositions if p.closed_world}
        for rule in self.rules:
            if rule.conclusion.key not in names or any(c.key not in names for c in rule.conditions):
                raise ValueError("Rule references an undeclared proposition")
            if any(c.absent and c.key not in closed for c in rule.conditions):
                raise ValueError("Absence tests require an explicitly closed-world proposition")
        stratify(self)
        return self


class Define(Approval):
    model: RuleModel

    @model_validator(mode="after")
    def source_indices(self):
        if any(index >= len(self.sources) for rule in self.model.rules for index in rule.source_indices):
            raise ValueError("Rule source index does not reference an exact supplied quotation")
        return self


class Fact(Assertion):
    evidence: Quote
    valid_from: date
    valid_until: date | None = None
    owner_confirmed: StrictBool

    @model_validator(mode="after")
    def confirmed(self):
        if not self.owner_confirmed or self.valid_until is not None and self.valid_until <= self.valid_from:
            raise ValueError("Case fact needs explicit confirmation and a nonempty validity interval")
        return self


class Evaluate(Request):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA)
    jurisdiction: str = Field(min_length=1, max_length=100)
    as_of: date
    facts: list[Fact] = Field(default_factory=list, max_length=128)
    queries: list[str] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def distinct(self):
        if len(set(self.queries)) != len(self.queries) or any(not re.fullmatch(IDENT, key) for key in self.queries):
            raise ValueError("Queries must be distinct proposition identifiers")
        if len({(f.key, f.value, f.valid_from, f.valid_until) for f in self.facts}) != len(self.facts):
            raise ValueError("Duplicate case fact")
        return self


OPERATIONS = {"jurisdiction.define": Define, "jurisdiction.evaluate": Evaluate}
CONSENTS = {name: "memory" for name in OPERATIONS}


def stratify(model):
    strata = {(p.key, value): 0 for p in model.propositions for value in (False, True)}
    dependencies = [((rule.conclusion.key, rule.conclusion.value), (c.key, c.value), int(c.absent))
                    for rule in model.rules for c in rule.conditions]
    for _ in range(len(strata)):
        changed = False
        for head, body, negative in dependencies:
            needed = strata[body] + negative
            if strata[head] < needed:
                strata[head] = needed
                changed = True
        if not changed:
            return strata
    raise ValueError("Rules contain a dependency cycle through negation; no stratification exists")


def active(start, end, at):
    return start <= at and (end is None or at < end)


def evaluate_rules(model, request):
    names = {p.key for p in model.propositions}
    if request.jurisdiction != model.jurisdiction:
        raise ValueError("Requested jurisdiction must exactly match the reviewed rule set")
    if not set(request.queries) <= names or any(f.key not in names for f in request.facts):
        raise ValueError("Case facts/queries must use declared propositions")
    if not model.coverage_start <= request.as_of <= model.coverage_end:
        return {"version": "dated-stratified-rule-evaluation-v1", "as_of": request.as_of.isoformat(),
                "jurisdiction": model.jurisdiction, "status": "outside_declared_coverage",
                "queries": [{"key": key, "status": "unknown", "derivations": []} for key in request.queries],
                "active_rules": [], "ignored_case_facts": len(request.facts), "conflicts": [],
                "scope": SCOPE}
    strata, budget, derived = stratify(model), Budget(200_000), {}
    for index, fact in enumerate(request.facts):
        if active(fact.valid_from, fact.valid_until, request.as_of):
            derived.setdefault((fact.key, fact.value), {"kind": "owner_confirmed_case_fact", "fact_index": index,
                                                       "supports": [], "absences": []})
    rules = [rule for rule in model.rules if active(rule.effective_from, rule.effective_until, request.as_of)]
    rounds = 0
    for level in sorted({strata[(r.conclusion.key, r.conclusion.value)] for r in rules}):
        selected = sorted((r for r in rules if strata[(r.conclusion.key, r.conclusion.value)] == level), key=lambda r: r.id)
        while True:
            changed = False
            rounds += 1
            for rule in selected:
                budget.tick(len(rule.conditions))
                head = rule.conclusion.key, rule.conclusion.value
                if head in derived:
                    continue
                if all(((c.key, c.value) not in derived) if c.absent else ((c.key, c.value) in derived) for c in rule.conditions):
                    derived[head] = {"kind": "rule", "rule_id": rule.id, "stratum": level,
                                     "source_indices": rule.source_indices,
                                     "supports": [{"key": c.key, "value": c.value} for c in rule.conditions if not c.absent],
                                     "absences": [{"key": c.key, "value": c.value,
                                                  "basis": "declared_closed_world_lower_stratum"} for c in rule.conditions if c.absent]}
                    changed = True
            if not changed:
                break
    conflicts = sorted(key for key in names if (key, True) in derived and (key, False) in derived)

    def derivation(head):
        pending, seen, output = [head], set(), []
        while pending:
            node = pending.pop()
            if node in seen:
                continue
            seen.add(node)
            row = derived[node]
            output.append({"key": node[0], "value": node[1], **row})
            pending.extend((item["key"], item["value"]) for item in reversed(row["supports"]))
        return output

    queries = []
    for key in request.queries:
        values = [value for value in (False, True) if (key, value) in derived]
        status = "conflict" if len(values) == 2 else "unknown" if not values else "supported_true" if values[0] else "supported_false"
        traces = [{"value": value, "steps": derivation((key, value))} for value in values]
        tainted = any(step["key"] in conflicts for trace in traces for step in trace["steps"])
        queries.append({"key": key, "status": status, "derivations": traces, "depends_on_conflicting_assertion": tainted})
    status = ("conflict" if conflicts else "unknown" if all(q["status"] == "unknown" for q in queries)
              else "partial" if any(q["status"] == "unknown" for q in queries) else "resolved_under_declared_rules")
    return {"version": "dated-stratified-rule-evaluation-v1", "as_of": request.as_of.isoformat(),
            "jurisdiction": model.jurisdiction, "status": status, "queries": queries,
            "active_rules": sorted(r.id for r in rules), "inactive_rules": sorted(r.id for r in model.rules if r not in rules),
            "conflicts": conflicts, "derived_signed_assertions": len(derived), "fixed_point_rounds": rounds,
            "strata": {f"{key}:{str(value).lower()}": level for (key, value), level in sorted(strata.items())},
            "source_review_date_is_owner_metadata": model.source_review_date.isoformat(),
            "semantics": "ground stratified negation; explicit opposing assertions retained; open-world unknown preserved",
            "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown jurisdiction operation")
    await ctx.require_consent("memory")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Define):
        result = approval_payload(request, await bind_approval(sources, request), version=VERSION,
                                  authority="owner_approved_source_and_date_bound_ground_rules")
        kind, dependencies = "jurisdiction.model", parents(request)
    else:
        approved, model_record = await read_approved(sources, request.model_id, "jurisdiction.model", Define, VERSION, request.model_sha256)
        bindings = model_record["source_bindings"] + [await sources.quote(f.evidence) for f in request.facts]
        result = {"version": "checked-jurisdiction-result-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": bindings, "result": await asyncio.to_thread(evaluate_rules, approved.model, request)}
        kind, dependencies = "jurisdiction.evaluation", [request.model_id, *(f.evidence.source_id for f in request.facts)]
    await sources.revalidate()
    rid = await save_record(ctx, kind, result, dependencies)
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(record_id, "jurisdiction.evaluation")
    saved = record["payload"]
    if saved.get("version") != "checked-jurisdiction-result-v1":
        raise ValueError("Unknown jurisdiction result version")
    request = Evaluate.model_validate(saved["request"])
    approved, model_record = await read_approved(sources, request.model_id, "jurisdiction.model", Define, VERSION, request.model_sha256)
    bindings = model_record["source_bindings"] + [await sources.quote(f.evidence) for f in request.facts]
    replay = await asyncio.to_thread(evaluate_rules, approved.model, request)
    if replay != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Dated rule evaluation did not replay exactly")
    await sources.revalidate()
    return {"record_id": str(record_id), "model": approved.model.model_dump(mode="json"),
            "assumptions": approved.assumptions, "request": saved["request"], "result": replay,
            "source_bindings": bindings, "scope": SCOPE, "deterministic_replay_verified": True}
