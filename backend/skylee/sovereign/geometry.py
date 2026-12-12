"""Declared hyperbolic geometry and certified finite graph transport.

Numeric curvature describes the supplied metric and random walk. It does not
establish truth, causation, semantic novelty, or a scientific paradigm shift.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
from fractions import Fraction
import math
import re
from typing import Literal
from uuid import UUID

import numpy as np
from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, sha, save_replay_record

KEY = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
VERSION = "bounded-source-geometry-v1"
SCOPE = "Geometry of declared coordinates, edge lengths and lazy random walks; no factual truth or paradigm-shift inference."


def rational(value: str) -> Fraction:
    if not isinstance(value, str) or len(value) > 100 or not re.fullmatch(r"-?(?:\d+(?:\.\d+)?|\d+/\d+)", value):
        raise ValueError("Use bounded decimal or fraction strings")
    try:
        result = Fraction(value)
    except ZeroDivisionError as exc:
        raise ValueError("Rational denominator must be nonzero") from exc
    if max(abs(result.numerator).bit_length(), result.denominator.bit_length()) > 256:
        raise ValueError("Rational arithmetic capacity exceeded")
    return result


class Point(Request):
    key: str = Field(pattern=KEY)
    evidence: Quote
    tangent: list[float] | None = Field(default=None, min_length=2, max_length=16)


class Embed(Request):
    points: list[Point] = Field(min_length=2, max_length=24)
    mode: Literal["declared_tangent", "local_embedding"] = "declared_tangent"
    dimensions: StrictInt = Field(default=2, ge=2, le=16)
    curvature: float = Field(default=1, ge=.01, le=100)
    tangent_scale: float = Field(default=.5, gt=0, le=2)
    boundary_radius: float = Field(default=.95, ge=.1, le=.99)
    assumptions: str = Field(min_length=20, max_length=4000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def coherent(self):
        if not self.owner_approved or len({p.key for p in self.points}) != len(self.points):
            raise ValueError("Distinct points and owner-approved metric assumptions are required")
        if sum(len(p.evidence.text.encode()) for p in self.points) > 32000:
            raise ValueError("Geometric source quote budget exceeded")
        for point in self.points:
            if self.mode == "declared_tangent" and (point.tangent is None or len(point.tangent) != self.dimensions or
                                                    any(abs(x) > 10 for x in point.tangent)):
                raise ValueError("Every declared tangent must have the selected bounded dimension")
            if self.mode == "local_embedding" and point.tangent is not None:
                raise ValueError("Local embedding mode does not accept supplied vectors")
        if self.mode == "local_embedding" and self.dimensions > min(len(self.points), 384):
            raise ValueError("PCA dimension exceeds the selected local sample")
        return self


class Vertex(Request):
    key: str = Field(pattern=KEY)
    evidence: Quote


class Edge(Request):
    source: str = Field(pattern=KEY)
    target: str = Field(pattern=KEY)
    length: str = Field(default="1", max_length=32)
    evidence: Quote


class Curvature(Request):
    vertices: list[Vertex] = Field(min_length=2, max_length=16)
    edges: list[Edge] = Field(min_length=1, max_length=32)
    laziness: str = Field(default="1/2", max_length=32)
    metric: Literal["undirected_weighted_shortest_path"] = "undirected_weighted_shortest_path"
    neighbor_measure: Literal["uniform_neighbors"] = "uniform_neighbors"
    observed_at: datetime
    assumptions: str = Field(min_length=20, max_length=4000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def coherent(self):
        keys = {v.key for v in self.vertices}
        if not self.owner_approved or len(keys) != len(self.vertices) or self.observed_at.tzinfo is None:
            raise ValueError("Distinct vertices, approved assumptions and an aware observation time are required")
        if not 0 <= rational(self.laziness) <= 1:
            raise ValueError("Laziness must be a probability")
        seen = set()
        for edge in self.edges:
            pair = tuple(sorted((edge.source, edge.target)))
            if edge.source not in keys or edge.target not in keys or edge.source == edge.target or pair in seen:
                raise ValueError("Graph edges must be distinct, loop-free and use declared vertices")
            if not Fraction(1, 10000) <= rational(edge.length) <= 10000:
                raise ValueError("Declared graph lengths must be positive and bounded")
            seen.add(pair)
        if sum(len(item.evidence.text.encode()) for item in [*self.vertices, *self.edges]) > 32000:
            raise ValueError("Geometric source quote budget exceeded")
        return self


class Compare(Request):
    before_id: UUID
    after_id: UUID
    minimum_change: str = Field(default="1/4", max_length=32)
    max_alerts: StrictInt = Field(default=16, ge=1, le=32)
    same_vertex_identity_approved: StrictBool

    @model_validator(mode="after")
    def approve(self):
        if not self.same_vertex_identity_approved or not 0 < rational(self.minimum_change) <= 10000:
            raise ValueError("Approve stable vertex identities and a positive declared alert threshold")
        return self


class Pair(Request):
    source: str = Field(pattern=KEY)
    target: str = Field(pattern=KEY)


class Distance(Request):
    embedding_id: UUID
    pairs: list[Pair] = Field(min_length=1, max_length=32)


OPERATIONS = {"geometry.embed": Embed, "geometry.curvature": Curvature,
              "geometry.compare": Compare, "geometry.distance": Distance}
CONSENTS = {operation: "memory" for operation in OPERATIONS}


def poincare_distance(x, y, curvature=1.) -> float:
    x, y = np.asarray(x, dtype=np.float64), np.asarray(y, dtype=np.float64)
    if x.ndim != 1 or x.shape != y.shape or not 2 <= len(x) <= 16 or not np.isfinite(x).all() or not np.isfinite(y).all():
        raise ValueError("Invalid Poincare coordinates")
    if not math.isfinite(curvature) or not .01 <= curvature <= 100:
        raise ValueError("Invalid curvature parameter")
    left, right = 1-curvature*float(x@x), 1-curvature*float(y@y)
    if min(left, right) <= 0:
        raise ValueError("Poincare coordinates must lie strictly inside their ball")
    return 2/math.sqrt(curvature) * math.asinh(math.sqrt(curvature)*float(np.linalg.norm(x-y))/math.sqrt(left*right))


def map_vectors(request: Embed, values: list[list[float]]) -> dict:
    array = np.asarray(values, dtype=np.float64)
    expected_dim = request.dimensions if request.mode == "declared_tangent" else 384
    if array.shape != (len(request.points), expected_dim) or not np.isfinite(array).all() or np.max(np.abs(array)) > 10:
        raise ValueError("Geometric vector input differs from its declared bounded shape")
    projection = {"method": "owner_declared_tangent_vectors", "trained_hierarchy": False}
    if request.mode == "local_embedding":
        norms = np.linalg.norm(array, axis=1)
        if np.any(norms < 1e-12):
            raise ValueError("Local model returned a degenerate vector")
        normalized = array/norms[:, None]
        centered = normalized-normalized.mean(axis=0)
        _, singular, basis = np.linalg.svd(centered, full_matrices=False)
        basis = basis[:request.dimensions].copy()
        # Fix sign ambiguity; repeated singular subspaces remain an explicit
        # numerical sensitivity, not a discovered semantic hierarchy.
        for row in basis:
            if row[int(np.argmax(np.abs(row)))] < 0:
                row *= -1
        array = centered@basis.T
        total = float(singular@singular)
        projection = {"method": "local_embedding_centered_pca_then_origin_exponential_map", "trained_hierarchy": False,
            "retained_euclidean_variance": float(np.sum(singular[:request.dimensions]**2)/total) if total else 1.0}
    tangent = array*request.tangent_scale
    root = math.sqrt(request.curvature)
    coordinates, clipped = [], 0
    for vector in tangent:
        norm = float(np.linalg.norm(vector))
        point = vector if norm == 0 else math.tanh(root*norm)*vector/(root*norm)
        radius = float(np.linalg.norm(point))*root
        if radius > request.boundary_radius:
            point *= request.boundary_radius/radius
            clipped += 1
        coordinates.append(point.tolist())
    matrix = [[poincare_distance(x, y, request.curvature) for y in coordinates] for x in coordinates]
    return {"keys": [p.key for p in request.points], "coordinates": coordinates, "distance_matrix": matrix,
        "sectional_curvature": -request.curvature, "projection": projection,
        "radially_clipped_points": clipped, "numeric_dtype": "float64", "semantic_hierarchy_verified": False}


def shortest_paths(request: Curvature):
    keys = sorted(v.key for v in request.vertices)
    index = {key: i for i, key in enumerate(keys)}
    n = len(keys)
    distances = [[Fraction(0) if i == j else None for j in range(n)] for i in range(n)]
    neighbors = [set() for _ in keys]
    for edge in request.edges:
        i, j = index[edge.source], index[edge.target]
        distances[i][j] = distances[j][i] = rational(edge.length)
        neighbors[i].add(j)
        neighbors[j].add(i)
    for k in range(n):
        for i in range(n):
            for j in range(n):
                if distances[i][k] is not None and distances[k][j] is not None:
                    candidate = distances[i][k]+distances[k][j]
                    if distances[i][j] is None or candidate < distances[i][j]:
                        distances[i][j] = candidate
    if any(value is None for row in distances for value in row):
        raise ValueError("The declared finite graph must be connected")
    return keys, index, distances, neighbors


def verify_transport(a, b, cost, certificate: dict) -> bool:
    """Independent exact primal/dual feasibility and equal-objective check."""
    try:
        plan = [[rational(x) for x in row] for row in certificate["plan"]]
        left = [rational(x) for x in certificate["dual_left"]]
        right = [rational(x) for x in certificate["dual_right"]]
        if len(plan) != len(a) or any(len(row) != len(b) for row in plan) or len(left) != len(a) or len(right) != len(b):
            return False
        if any(x < 0 for row in plan for x in row) or any(sum(row) != a[i] for i, row in enumerate(plan)):
            return False
        if any(sum(row[j] for row in plan) != b[j] for j in range(len(b))):
            return False
        if any(left[i]+right[j] > cost[i][j] for i in range(len(a)) for j in range(len(b))):
            return False
        primal = sum(plan[i][j]*cost[i][j] for i in range(len(a)) for j in range(len(b)))
        dual = sum(x*u for x, u in zip(a, left))+sum(x*v for x, v in zip(b, right))
        return primal == dual == rational(certificate["wasserstein"])
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return False


def transport(a: list[Fraction], b: list[Fraction], cost: list[list[Fraction]]) -> dict:
    """Exact successive shortest augmenting paths, with checked dual witness."""
    m, n = len(a), len(b)
    if not 1 <= m <= 16 or not 1 <= n <= 16 or sum(a) != 1 or sum(b) != 1 or min([*a, *b]) < 0:
        raise ValueError("Transport marginals must be bounded probability measures")
    if len(cost) != m or any(len(row) != n for row in cost) or any(x < 0 for row in cost for x in row):
        raise ValueError("Invalid transport cost matrix")
    count, source, sink = m+n+2, m+n, m+n+1
    adjacency = [[] for _ in range(count)]
    def edge(left, right, capacity, price):
        forward = [right, len(adjacency[right]), capacity, price]
        reverse = [left, len(adjacency[left]), Fraction(0), -price]
        adjacency[left].append(forward)
        adjacency[right].append(reverse)
        return forward
    for i, mass in enumerate(a):
        edge(source, i, mass, Fraction(0))
    originals = [[edge(i, m+j, Fraction(2), cost[i][j]) for j in range(n)] for i in range(m)]
    for j, mass in enumerate(b):
        edge(m+j, sink, mass, Fraction(0))
    flow, augmentations, relaxations = Fraction(0), 0, 0
    while flow < 1:
        if augmentations >= 512:
            raise ValueError("Exact transport augmentation budget exhausted")
        distance, previous = [None]*count, [None]*count
        distance[source] = Fraction(0)
        for _ in range(count-1):
            changed = False
            for u in range(count):
                if distance[u] is None:
                    continue
                for k, item in enumerate(adjacency[u]):
                    v, _, capacity, price = item
                    if capacity <= 0:
                        continue
                    relaxations += 1
                    if relaxations > 250000:
                        raise ValueError("Exact transport relaxation budget exhausted")
                    candidate = distance[u]+price
                    if distance[v] is None or candidate < distance[v]:
                        distance[v], previous[v], changed = candidate, (u, k), True
            if not changed:
                break
        if previous[sink] is None:
            raise ValueError("Transport marginals cannot be satisfied")
        path, vertex, amount = [], sink, 1-flow
        while vertex != source:
            if len(path) >= count or previous[vertex] is None:
                raise ValueError("Invalid shortest transport path")
            u, k = previous[vertex]
            path.append((u, k))
            amount = min(amount, adjacency[u][k][2])
            vertex = u
        for u, k in path:
            item = adjacency[u][k]
            item[2] -= amount
            adjacency[item[0]][item[1]][2] += amount
        flow += amount
        augmentations += 1
    # Residual shortest distances from an implicit zero-cost super-source.
    # Cross arcs have capacity two (> total mass), so every forward cost
    # constraint remains present. Positive flow gives its reverse equality.
    potentials = [Fraction(0)]*count
    for iteration in range(count):
        changed = False
        for u in range(count):
            for v, _, capacity, price in adjacency[u]:
                if capacity > 0 and potentials[v] > potentials[u]+price:
                    potentials[v], changed = potentials[u]+price, True
        if not changed:
            break
        if iteration == count-1:
            raise ValueError("Negative residual cycle invalidates transport optimality")
    plan = [[Fraction(2)-originals[i][j][2] for j in range(n)] for i in range(m)]
    result = {"plan": [[str(x) for x in row] for row in plan],
        "dual_left": [str(-potentials[i]) for i in range(m)], "dual_right": [str(potentials[m+j]) for j in range(n)],
        "wasserstein": str(sum(plan[i][j]*cost[i][j] for i in range(m) for j in range(n))),
        "augmentations": augmentations}
    if not verify_transport(a, b, cost, result):
        raise ValueError("Exact transport certificate verification failed")
    result["exact_primal_dual_verified"] = True
    return result


def graph_curvature(request: Curvature) -> dict:
    keys, index, distances, neighbors = shortest_paths(request)
    alpha = rational(request.laziness)
    measures = []
    for i in range(len(keys)):
        measure = {i: alpha}
        for j in neighbors[i]:
            measure[j] = (1-alpha)/len(neighbors[i])
        measures.append({key: value for key, value in sorted(measure.items()) if value > 0})
    rows = []
    for edge in sorted(request.edges, key=lambda e: tuple(sorted((e.source, e.target)))):
        left, right = sorted((edge.source, edge.target))
        i, j = index[left], index[right]
        a, b = measures[i], measures[j]
        cost = [[distances[u][v] for v in b] for u in a]
        certificate = transport(list(a.values()), list(b.values()), cost)
        curvature = 1-rational(certificate["wasserstein"])/distances[i][j]
        rows.append({"source": left, "target": right, "metric_distance": str(distances[i][j]),
            "curvature": str(curvature), "curvature_float": float(curvature),
            "left_support": [keys[u] for u in a], "right_support": [keys[v] for v in b],
            "left_mass": [str(x) for x in a.values()], "right_mass": [str(x) for x in b.values()], "transport": certificate})
    return {"edges": rows, "metric": request.metric, "neighbor_measure": request.neighbor_measure,
        "laziness": str(alpha), "all_transport_certificates_verified": True,
        "paradigm_shift_or_factual_truth_verified": False}


async def _bindings(sources: Sources, request) -> list[dict]:
    items = request.points if isinstance(request, Embed) else [*request.vertices, *request.edges]
    return [await sources.quote(item.evidence) for item in items]


async def _embedding(sources: Sources, identifier: UUID) -> dict:
    value = (await sources.get(identifier, "geometry.embedding"))["payload"]
    request = Embed.model_validate(value["request"])
    if value["version"] != VERSION or await _bindings(sources, request) != value["source_bindings"]:
        raise ValueError("Embedding source binding changed")
    if request.mode == "declared_tangent" and value["vectors"] != [p.tangent for p in request.points]:
        raise ValueError("Stored vectors differ from the approved tangent coordinates")
    expected = await asyncio.to_thread(map_vectors, request, value["vectors"])
    if canonical(expected) != canonical(value["result"]):
        raise ValueError("Stored hyperbolic mapping differs from numerical replay")
    return value


async def _curvature(sources: Sources, identifier: UUID) -> dict:
    value = (await sources.get(identifier, "geometry.curvature"))["payload"]
    request = Curvature.model_validate(value["request"])
    expected = {"version": VERSION, "request": request.model_dump(mode="json"),
        "source_bindings": await _bindings(sources, request), "result": await asyncio.to_thread(graph_curvature, request), "scope": SCOPE}
    if canonical(value) != canonical(expected):
        raise ValueError("Stored curvature differs from exact source-bound transport replay")
    return value


async def _comparison(sources: Sources, request: Compare):
    before, after = await _curvature(sources, request.before_id), await _curvature(sources, request.after_id)
    old, new = Curvature.model_validate(before["request"]), Curvature.model_validate(after["request"])
    if old.observed_at >= new.observed_at or {v.key for v in old.vertices} != {v.key for v in new.vertices}:
        raise ValueError("Comparison requires increasing observation times and the same approved vertex identities")
    if (old.metric, old.neighbor_measure, rational(old.laziness)) != (new.metric, new.neighbor_measure, rational(new.laziness)):
        raise ValueError("Curvature snapshots use different metric/random-walk conventions")
    previous = {(e["source"], e["target"]): e for e in before["result"]["edges"]}
    current = {(e["source"], e["target"]): e for e in after["result"]["edges"]}
    deltas = []
    for pair in sorted(previous.keys() & current.keys()):
        delta = rational(current[pair]["curvature"])-rational(previous[pair]["curvature"])
        deltas.append({"source": pair[0], "target": pair[1], "before": previous[pair]["curvature"],
            "after": current[pair]["curvature"], "delta": str(delta), "absolute_change": float(abs(delta)),
            "threshold_exceeded": abs(delta) >= rational(request.minimum_change)})
    alerts = sorted((d for d in deltas if d["threshold_exceeded"]), key=lambda d: (-d["absolute_change"], d["source"], d["target"]))
    return {"version": VERSION, "request": request.model_dump(mode="json"), "before_sha256": sha(before), "after_sha256": sha(after),
        "result": {"changes": deltas, "alerts": alerts[:request.max_alerts], "alerts_omitted": max(0, len(alerts)-request.max_alerts),
            "added_edges": [list(x) for x in sorted(current.keys()-previous.keys())],
            "removed_edges": [list(x) for x in sorted(previous.keys()-current.keys())],
            "assumptions_changed": old.assumptions != new.assumptions, "alert_is_paradigm_shift_claim": False},
        "citations": sorted({b["citation"] for b in before["source_bindings"]+after["source_bindings"]}), "scope": SCOPE}


async def _distance(sources: Sources, request: Distance):
    embedding = await _embedding(sources, request.embedding_id)
    points = dict(zip(embedding["result"]["keys"], embedding["result"]["coordinates"]))
    if any(p.source not in points or p.target not in points for p in request.pairs):
        raise ValueError("Distance query references an unknown point")
    return {"version": VERSION, "request": request.model_dump(mode="json"), "embedding_sha256": sha(embedding),
        "result": [{"source": p.source, "target": p.target, "distance": poincare_distance(points[p.source], points[p.target],
            embedding["request"]["curvature"])} for p in request.pairs],
        "citations": sorted({b["citation"] for b in embedding["source_bindings"]}), "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown geometry operation")
    await ctx.require_consent("memory")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Embed):
        bindings = await _bindings(sources, request)
        if request.mode == "local_embedding":
            if ctx.models is None:
                raise ValueError("Local embedding runtime is unavailable")
            vectors = await ctx.models.vectors([p.evidence.text for p in request.points])
        else:
            vectors = [p.tangent for p in request.points]
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "vectors": vectors,
            "source_bindings": bindings, "result": await asyncio.to_thread(map_vectors, request, vectors),
            "model": {"local_configuration_sha256": sha(str(getattr(ctx.settings, "embedding", "unconfigured"))) if request.mode == "local_embedding" else None,
                "weights_independently_attested": False, "vector_generation_semantics_verified": False}, "scope": SCOPE}
        parents, kind = [p.evidence.source_id for p in request.points], "geometry.embedding"
    elif isinstance(request, Curvature):
        bindings = await _bindings(sources, request)
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
            "result": await asyncio.to_thread(graph_curvature, request), "scope": SCOPE}
        parents, kind = [item.evidence.source_id for item in [*request.vertices, *request.edges]], "geometry.curvature"
    elif isinstance(request, Compare):
        value, parents, kind = await _comparison(sources, request), [request.before_id, request.after_id], "geometry.comparison"
    else:
        value, parents, kind = await _distance(sources, request), [request.embedding_id], "geometry.distance"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(record_id)

    def embedding_parameters(embedding):
        request = embedding["request"]
        return {"mode": request["mode"], "dimensions": request["dimensions"],
            "curvature_parameter": request["curvature"],
            "sectional_curvature": embedding["result"]["sectional_curvature"],
            "tangent_scale": request["tangent_scale"], "boundary_radius": request["boundary_radius"],
            "projection": embedding["result"]["projection"],
            "radially_clipped_points": embedding["result"]["radially_clipped_points"],
            "point_count": len(request["points"]), "numeric_dtype": embedding["result"]["numeric_dtype"],
            "semantic_hierarchy_verified": embedding["result"]["semantic_hierarchy_verified"],
            "separate_embedding_frames_aligned": False}

    def snapshot_parameters(snapshot, identifier):
        request = snapshot["request"]
        return {"record_id": str(identifier), "observed_at": request["observed_at"],
            "metric": request["metric"], "neighbor_measure": request["neighbor_measure"],
            "laziness": request["laziness"], "vertex_count": len(request["vertices"]),
            "edge_count": len(request["edges"])}

    if record["kind"] == "geometry.curvature":
        value = await _curvature(sources, UUID(str(record_id)))
        compact = {"edges": [{k: v for k, v in e.items() if k not in {"transport", "left_mass", "right_mass", "left_support", "right_support"}}
            for e in value["result"]["edges"]], "all_transport_certificates_verified": True,
            "assumptions": value["request"]["assumptions"], "metric": value["request"]["metric"], "laziness": value["request"]["laziness"]}
        citations = sorted({b["citation"] for b in value["source_bindings"]})
        parameters = snapshot_parameters(value, record_id)
        assumptions = value["request"]["assumptions"]
    elif record["kind"] == "geometry.comparison":
        request = Compare.model_validate(record["payload"]["request"])
        value = await _comparison(sources, request)
        compact, citations = value["result"], value["citations"]
        # _comparison has already replayed both snapshots. Reuse that Reader's
        # source-bound snapshots without copying their graph/transport arrays.
        before = (await sources.get(request.before_id, "geometry.curvature"))["payload"]
        after = (await sources.get(request.after_id, "geometry.curvature"))["payload"]
        parameters = {"before": snapshot_parameters(before, request.before_id),
            "after": snapshot_parameters(after, request.after_id),
            "minimum_change": request.minimum_change, "max_alerts": request.max_alerts,
            "same_vertex_identity_owner_approved": request.same_vertex_identity_approved}
        assumptions = {"before": before["request"]["assumptions"], "after": after["request"]["assumptions"]}
    elif record["kind"] == "geometry.distance":
        request = Distance.model_validate(record["payload"]["request"])
        value = await _distance(sources, request)
        compact, citations = value["result"], value["citations"]
        embedding = (await sources.get(request.embedding_id, "geometry.embedding"))["payload"]
        parameters = {**embedding_parameters(embedding), "embedding_id": str(request.embedding_id),
            "pairs": [pair.model_dump(mode="json") for pair in request.pairs]}
        assumptions = embedding["request"]["assumptions"]
    elif record["kind"] == "geometry.embedding":
        value = await _embedding(sources, UUID(str(record_id)))
        compact = {"keys": value["result"]["keys"], "distance_matrix": value["result"]["distance_matrix"],
            "projection": value["result"]["projection"], "assumptions": value["request"]["assumptions"]}
        citations = sorted({b["citation"] for b in value["source_bindings"]})
        parameters = embedding_parameters(value)
        assumptions = value["request"]["assumptions"]
    else:
        raise ValueError("A geometric result is required")
    if canonical(value) != canonical(record["payload"]):
        raise ValueError("Geometric result differs from checked replay")
    await sources.revalidate()
    return {"record_id": str(record_id), "kind": record["kind"], "result": compact, "citations": citations,
        "parameters": parameters, "assumptions": assumptions,
        "scope": SCOPE, "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
