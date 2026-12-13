"""Exact bounded relational witnesses over explicitly encoded, owned evidence.

An isomorphism of a declared finite structure is not a proof that the source
domains have equivalent meaning, causes, utility, or real-world behavior.
"""
from __future__ import annotations

import asyncio
from collections import Counter
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, sha, save_replay_record

IDENTIFIER = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
VERSION = "finite-typed-relational-witness-v1"
SCOPE = "Exact preservation of the owner's finite typed relational encoding; semantic equivalence is not established."


class Node(Request):
    key: str = Field(pattern=IDENTIFIER)
    kind: str = Field(pattern=IDENTIFIER)
    label: str = Field(min_length=1, max_length=240)
    attributes: dict[str, str] = Field(default_factory=dict, max_length=8)
    evidence: Quote

    @model_validator(mode="after")
    def bounded(self):
        if any(not k or len(k) > 64 or len(v) > 240 for k, v in self.attributes.items()):
            raise ValueError("Node attributes exceed the bounded encoding")
        return self


class Relation(Request):
    name: str = Field(pattern=IDENTIFIER)
    argument_kinds: list[str] = Field(min_length=1, max_length=4)


class Fact(Request):
    relation: str = Field(pattern=IDENTIFIER)
    arguments: list[str] = Field(min_length=1, max_length=4)
    evidence: Quote


class Define(Request):
    name: str = Field(min_length=1, max_length=200)
    assumptions: str = Field(min_length=20, max_length=4000)
    owner_approved: StrictBool
    nodes: list[Node] = Field(min_length=1, max_length=20)
    relations: list[Relation] = Field(min_length=1, max_length=8)
    facts: list[Fact] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def coherent(self):
        nodes = {n.key: n for n in self.nodes}
        schemas = {r.name: r for r in self.relations}
        if not self.owner_approved or len(nodes) != len(self.nodes) or len(schemas) != len(self.relations):
            raise ValueError("The owner must approve distinct nodes and relation names")
        kinds = {n.kind for n in self.nodes}
        if any(any(kind not in kinds for kind in r.argument_kinds) for r in self.relations):
            raise ValueError("Relation signatures must name declared node kinds")
        seen = set()
        for fact in self.facts:
            marker = (fact.relation, tuple(fact.arguments))
            signature = schemas.get(fact.relation)
            if marker in seen or signature is None or len(fact.arguments) != len(signature.argument_kinds):
                raise ValueError("Invalid or duplicate relation fact")
            seen.add(marker)
            if any(key not in nodes or nodes[key].kind != kind for key, kind in zip(fact.arguments, signature.argument_kinds)):
                raise ValueError("Relation arguments must preserve the declared types")
        quotes = [n.evidence for n in self.nodes] + [f.evidence for f in self.facts]
        if len({q.source_id for q in quotes}) > 32 or sum(len(q.text.encode()) for q in quotes) > 64000:
            raise ValueError("Structural source budget exceeded")
        return self


class Match(Request):
    pattern_id: UUID
    target_id: UUID
    mode: Literal["isomorphism", "induced_subgraph", "subgraph"] = "isomorphism"
    match_attributes: StrictBool = True
    max_states: StrictInt = Field(default=10000, ge=1, le=50000)


OPERATIONS = {"structural.define": Define, "structural.match": Match}
CONSENTS = {}


def facts(graph: Define) -> set[tuple[str, tuple[str, ...]]]:
    return {(fact.relation, tuple(fact.arguments)) for fact in graph.facts}


def verify_witness(pattern: Define, target: Define, mapping: dict[str, str], mode: str, match_attributes=True) -> bool:
    if mode not in ("isomorphism", "induced_subgraph", "subgraph"):
        return False
    pnodes, tnodes = {n.key: n for n in pattern.nodes}, {n.key: n for n in target.nodes}
    if set(mapping) != set(pnodes) or len(set(mapping.values())) != len(mapping) or not set(mapping.values()) <= set(tnodes):
        return False
    if mode == "isomorphism" and len(pnodes) != len(tnodes):
        return False
    pschema = {r.name: tuple(r.argument_kinds) for r in pattern.relations}
    tschema = {r.name: tuple(r.argument_kinds) for r in target.relations}
    if pschema != tschema:
        return False
    if any(pnodes[p].kind != tnodes[t].kind or (match_attributes and pnodes[p].attributes != tnodes[t].attributes)
           for p, t in mapping.items()):
        return False
    mapped = {(r, tuple(mapping[x] for x in xs)) for r, xs in facts(pattern)}
    tfacts = facts(target)
    if not mapped <= tfacts:
        return False
    if mode in ("isomorphism", "induced_subgraph"):
        image = set(mapping.values())
        if mapped != {(r, xs) for r, xs in tfacts if set(xs) <= image}:
            return False
    return True


class CapacityExceeded(Exception):
    pass


def find_witness(pattern: Define, target: Define, request: Match) -> dict:
    """Deterministic exhaustive backtracking until a witness or explicit budget."""
    pnodes, tnodes = {n.key: n for n in pattern.nodes}, {n.key: n for n in target.nodes}
    pschema = {r.name: tuple(r.argument_kinds) for r in pattern.relations}
    tschema = {r.name: tuple(r.argument_kinds) for r in target.relations}
    result = {"status": "no_match", "mapping": {}, "states": 0, "relation_checks": 0,
        "search_exhausted": True, "witness_verified": False, "semantic_equivalence_verified": False}
    if pschema != tschema or len(pnodes) > len(tnodes) or (request.mode == "isomorphism" and len(pnodes) != len(tnodes)):
        result["reason"] = "Signature or cardinality incompatibility"
        return result
    pfacts, tfacts = sorted(facts(pattern)), sorted(facts(target))
    target_by_relation = {r: [xs for name, xs in tfacts if name == r] for r in tschema}
    incident = Counter(x for _, xs in pfacts for x in set(xs))
    candidates = {key: [name for name in sorted(tnodes) if node.kind == tnodes[name].kind and
        (not request.match_attributes or node.attributes == tnodes[name].attributes)] for key, node in pnodes.items()}
    mapping, used = {}, set()

    def charge():
        result["relation_checks"] += 1
        if result["relation_checks"] > 2_000_000:
            raise CapacityExceeded

    def consistent():
        for relation, arguments in pfacts:
            bound = [(i, mapping[key]) for i, key in enumerate(arguments) if key in mapping]
            if not bound:
                continue
            possible = False
            for target_args in target_by_relation[relation]:
                charge()
                if all(target_args[i] == value for i, value in bound):
                    # Distinct pattern variables must remain distinct, including
                    # repeated occurrences within a relation tuple.
                    proposed = dict(mapping)
                    for key, value in zip(arguments, target_args):
                        if key in proposed and proposed[key] != value:
                            break
                        if key not in proposed and value in proposed.values():
                            break
                        if value not in candidates[key]:
                            break
                        proposed[key] = value
                    else:
                        possible = True
                        break
            if not possible:
                return False
        if request.mode != "subgraph":
            inverse = {value: key for key, value in mapping.items()}
            pset = set(pfacts)
            for relation, arguments in tfacts:
                charge()
                if set(arguments) <= used and (relation, tuple(inverse[x] for x in arguments)) not in pset:
                    return False
        return True

    def search():
        if len(mapping) == len(pnodes):
            return dict(mapping) if verify_witness(pattern, target, mapping, request.mode, request.match_attributes) else None
        key = min((x for x in pnodes if x not in mapping),
                  key=lambda x: (sum(t not in used for t in candidates[x]), -incident[x], x))
        for name in candidates[key]:
            if name in used:
                continue
            if result["states"] >= request.max_states:
                raise CapacityExceeded
            result["states"] += 1
            mapping[key] = name
            used.add(name)
            if consistent():
                answer = search()
                if answer is not None:
                    return answer
            del mapping[key]
            used.remove(name)
        return None

    try:
        answer = search()
    except CapacityExceeded:
        result.update(status="inconclusive", search_exhausted=False, reason="Declared search budget exhausted")
        return result
    if answer is not None:
        result.update(status="matched", mapping=answer, search_exhausted=False, witness_verified=True)
    else:
        result["reason"] = "The bounded finite search completed without a preserving injection"
    return result


async def bind(sources: Sources, graph: Define) -> list[dict]:
    return [await sources.quote(item.evidence) for item in [*graph.nodes, *graph.facts]]


async def load_graph(sources: Sources, identifier: UUID) -> tuple[Define, dict]:
    record = await sources.get(identifier, "structural.graph")
    value = record["payload"]
    graph = Define.model_validate(value["request"])
    bindings = await bind(sources, graph)
    expected = {"version": VERSION, "request": graph.model_dump(mode="json"), "source_bindings": bindings, "scope": SCOPE}
    if canonical(value) != canonical(expected):
        raise ValueError("Stored graph differs from its approved source-bound encoding")
    return graph, value


async def _replay(sources: Sources, request: Match) -> dict:
    pattern, pvalue = await load_graph(sources, request.pattern_id)
    target, tvalue = await load_graph(sources, request.target_id)
    outcome = await asyncio.to_thread(find_witness, pattern, target, request)
    return {"version": VERSION, "request": request.model_dump(mode="json"), "pattern_sha256": sha(pvalue),
        "target_sha256": sha(tvalue), "result": outcome,
        "citations": sorted({x["citation"] for x in pvalue["source_bindings"] + tvalue["source_bindings"]}), "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown structural operation")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Define):
        bindings = await bind(sources, request)
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "scope": SCOPE}
        parents, kind = sorted({q["source_id"] for q in bindings}), "structural.graph"
    else:
        value = await _replay(sources, request)
        parents, kind = [request.pattern_id, request.target_id], "structural.match"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    sources = Sources(ctx)
    record = await sources.get(record_id, "structural.match")
    expected = await _replay(sources, Match.model_validate(record["payload"]["request"]))
    if canonical(expected) != canonical(record["payload"]):
        raise ValueError("Stored structural result differs from exhaustive replay")
    await sources.revalidate()
    return {"record_id": str(record_id), "kind": record["kind"], **expected,
        "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
