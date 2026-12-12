"""Weighted graph spectra, effective-resistance leverage and Hodge projections.

Pairwise measurements and graph boundaries are supplied and source-bound. Their
linear algebra does not infer private intent, informal control, or causation.
"""
from __future__ import annotations

import asyncio
from itertools import combinations
from uuid import UUID

import numpy as np
from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "weighted-graph-hodge-v1"
KEY = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
SCOPE = "Linear algebra of reviewed pairwise measurements; structural leverage is not a claim about hidden power, personal intent, monopoly, or causal control."


class Vertex(Request):
    key: str = Field(pattern=KEY)
    evidence: Quote


class Edge(Request):
    source: str = Field(pattern=KEY)
    target: str = Field(pattern=KEY)
    weight: float = Field(default=1.0, ge=1e-4, le=1e4)
    flow: float = Field(ge=-1e6, le=1e6)
    evidence: Quote


class Analyze(Request):
    vertices: list[Vertex] = Field(min_length=2, max_length=48)
    edges: list[Edge] = Field(min_length=1, max_length=96)
    measurement_definition: str = Field(min_length=20, max_length=2000)
    assumptions: str = Field(min_length=20, max_length=3000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def graph(self):
        keys = {vertex.key for vertex in self.vertices}
        if not self.owner_approved or len(keys) != len(self.vertices):
            raise ValueError("Distinct vertices and approved measurement semantics are required")
        seen = set()
        for edge in self.edges:
            pair = tuple(sorted((edge.source, edge.target)))
            if edge.source not in keys or edge.target not in keys or edge.source == edge.target or pair in seen:
                raise ValueError("Edges must be distinct unordered pairs of declared vertices")
            seen.add(pair)
        if sum(len(item.evidence.text.encode()) for item in [*self.vertices, *self.edges]) > 32000:
            raise ValueError("Spectral evidence budget exceeded")
        return self


OPERATIONS = {"spectral.analyze": Analyze}
CONSENTS = {operation: "memory" for operation in OPERATIONS}


def _components(keys, pairs, omitted=None):
    adjacency = {key: set() for key in keys}
    for index, (left, right) in enumerate(pairs):
        if index != omitted:
            adjacency[left].add(right)
            adjacency[right].add(left)
    result, unseen = [], set(keys)
    while unseen:
        pending, component = [min(unseen)], set()
        while pending:
            key = pending.pop()
            if key in component:
                continue
            component.add(key)
            pending.extend(adjacency[key]-component)
        result.append(sorted(component))
        unseen -= component
    return result


def analyze(request: Analyze) -> dict:
    keys = sorted(vertex.key for vertex in request.vertices)
    index = {key: position for position, key in enumerate(keys)}
    edges = sorted(request.edges, key=lambda e: (min(e.source, e.target), max(e.source, e.target)))
    pairs = [(e.source, e.target) for e in edges]
    components = _components(keys, pairs)
    b = np.zeros((len(edges), len(keys)))
    weights, flows = np.asarray([e.weight for e in edges]), np.asarray([e.flow for e in edges])
    for row, edge in enumerate(edges):
        b[row, index[edge.source]], b[row, index[edge.target]] = -1, 1
    laplacian = b.T@(weights[:, None]*b)
    eigenvalues, eigenvectors = np.linalg.eigh(laplacian)
    positive = eigenvalues > max(1e-12, float(eigenvalues.max())*1e-12)
    expected_rank = len(keys)-len(components)
    if int(positive.sum()) != expected_rank:
        raise ValueError("Weighted Laplacian rank is not numerically resolved at the declared tolerance")
    inverse = (eigenvectors[:, positive]/eigenvalues[positive])@eigenvectors[:, positive].T
    potential = inverse@(b.T@(weights*flows))
    gradient = b@potential
    cyclic = flows-gradient
    # Triangles orient a->b->c->a in lexical vertex order. Columns use each
    # supplied edge's direction. The weighted adjoint is W^-1 C^T.
    by_pair = {tuple(sorted(pair)): row for row, pair in enumerate(pairs)}
    triangles, triangle_rows = [], []
    for a, c, d in combinations(keys, 3):
        if not all(tuple(sorted(pair)) in by_pair for pair in [(a, c), (c, d), (d, a)]):
            continue
        row = np.zeros(len(edges))
        for left, right in [(a, c), (c, d), (d, a)]:
            position = by_pair[tuple(sorted((left, right)))]
            row[position] = 1 if pairs[position] == (left, right) else -1
        triangles.append([a, c, d])
        triangle_rows.append(row)
        if len(triangles) > 512:
            raise ValueError("Clique complex exceeds 512 triangles")
    c = np.asarray(triangle_rows).reshape((len(triangles), len(edges)))
    square_root = np.sqrt(weights)
    if triangles:
        adjoint = c.T/square_root[:, None]
        coefficients, _, curl_rank, _ = np.linalg.lstsq(adjoint, square_root*cyclic, rcond=1e-12)
        curl = (adjoint@coefficients)/square_root
    else:
        curl, curl_rank = np.zeros(len(edges)), 0
    harmonic = cyclic-curl
    energy = lambda vector: float((weights*vector)@vector)
    total = energy(flows)
    energies = {"total": total, "gradient": energy(gradient), "curl": energy(curl), "harmonic": energy(harmonic)}
    energy_error = abs(total-sum(energies[name] for name in ("gradient", "curl", "harmonic")))
    divergence = float(np.linalg.norm(b.T@(weights*cyclic)))
    harmonic_curl = float(np.linalg.norm(c@harmonic)) if triangles else 0.0
    orthogonality = max(abs(float((weights*left)@right)) for left, right in [(gradient, curl), (gradient, harmonic), (curl, harmonic)])
    tolerance = 1e-7*max(1, total)
    if energy_error > tolerance or orthogonality > tolerance:
        raise ValueError("Hodge energy or orthogonality check failed")
    resistance = np.einsum("ij,jk,ik->i", b, inverse, b)
    leverage = weights*resistance
    if min(leverage) < -1e-7 or max(leverage) > 1+1e-7 or abs(float(leverage.sum())-expected_rank) > 1e-5:
        raise ValueError("Effective-resistance projection identity failed")
    node_rows = []
    for position, key in enumerate(keys):
        component = next(i for i, members in enumerate(components) if key in members)
        incident = [i for i, pair in enumerate(pairs) if key in pair]
        node_rows.append({"key": key, "component": component, "weighted_degree": float(sum(weights[i] for i in incident)),
            "zero_mean_component_potential": float(potential[position]),
            "incident_edge_leverage": float(sum(leverage[i] for i in incident))})
    edge_rows = [{"source": edge.source, "target": edge.target, "weight": edge.weight, "observed_flow": edge.flow,
        "gradient_flow": float(gradient[i]), "curl_flow": float(curl[i]), "harmonic_flow": float(harmonic[i]),
        "effective_resistance": float(resistance[i]), "edge_leverage": float(leverage[i]),
        "is_bridge": len(_components(keys, pairs, i)) > len(components)} for i, edge in enumerate(edges)]
    return {"nodes": node_rows, "edges": edge_rows, "components": components,
        "laplacian_eigenvalues": eigenvalues.tolist(), "triangle_count": len(triangles), "curl_space_rank": int(curl_rank),
        "cycle_space_dimension": len(edges)-expected_rank, "harmonic_space_dimension": len(edges)-expected_rank-int(curl_rank),
        "weighted_energies": energies, "cyclic_energy_fraction": (energies["curl"]+energies["harmonic"])/total if total else 0.0,
        "verification": {"energy_reconstruction_absolute_error": energy_error, "weighted_orthogonality_max": orthogonality,
            "cyclic_divergence_l2": divergence, "harmonic_curl_l2": harmonic_curl,
            "leverage_sum": float(leverage.sum()), "expected_leverage_sum": expected_rank},
        "orientation": "Positive flow means the target exceeds the source under the declared measurement",
        "cross_component_potentials_comparable": False,
        "interpretation": "Large residual cycles undermine a single hierarchy; leverage measures this graph's edge sensitivity, not human control"}


async def replay(sources, identifier):
    record = await sources.get(identifier, "spectral.analysis")
    request = Analyze.model_validate(record["payload"]["request"])
    bindings = [await sources.quote(item.evidence) for item in [*request.vertices, *request.edges]]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
        "result": await asyncio.to_thread(analyze, request), "scope": SCOPE}
    if canonical(value) != canonical(record["payload"]):
        raise ValueError("Spectral analysis differs from source-bound numerical replay")
    return value


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown spectral operation")
    await ctx.require_consent("memory")
    request = Analyze.model_validate(payload)
    sources = Sources(ctx)
    items = [*request.vertices, *request.edges]
    bindings = [await sources.quote(item.evidence) for item in items]
    result = await asyncio.to_thread(analyze, request)
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": result, "scope": SCOPE}
    await sources.revalidate()
    identifier = await save_replay_record(ctx, "spectral.analysis", value, [item.evidence.source_id for item in items])
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    value = await replay(sources, UUID(str(record_id)))
    await sources.revalidate()
    full = value["result"]
    result = {key: val for key, val in full.items() if key not in {"nodes", "edges", "laplacian_eigenvalues"}}
    result["highest_leverage_edges"] = sorted(full["edges"], key=lambda e: (-e["edge_leverage"], e["source"], e["target"]))[:8]
    return {"record_id": str(record_id), "kind": "spectral.analysis", "result": result,
        "measurement_definition": value["request"]["measurement_definition"], "assumptions": value["request"]["assumptions"],
        "source_bindings": value["source_bindings"], "scope": SCOPE,
        "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
