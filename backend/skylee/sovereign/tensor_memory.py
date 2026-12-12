"""Bounded source-bound tensor trains, checked against the original array.

Compression depends on tensor rank, not archive size alone. This is neither
an infinite context window nor a claim of lossless or logarithmic storage.
"""
from __future__ import annotations

import asyncio
import json
import math
from typing import Literal
from uuid import UUID

import numpy as np
from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, pointer_value, sha, save_replay_record

VERSION = "source-bound-tt-svd-v1"
MAX_ELEMENTS = 8192
MAX_CORE_ELEMENTS = 16384
SCOPE = "Float64 tensor-train approximation of an explicitly encoded owned numeric array; source meaning and exact losslessness are not proved."


class NumericSource(Request):
    source_id: UUID
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    pointer: str = Field(min_length=1, max_length=512, pattern=r"^/")
    evidence: Quote

    @model_validator(mode="after")
    def same_source(self):
        if self.evidence.source_id != self.source_id or self.evidence.payload_sha256 != self.payload_sha256:
            raise ValueError("Numeric values and interpretation quote must bind the same source revision")
        return self


class Decompose(Request):
    source: NumericSource
    shape: list[StrictInt] = Field(min_length=2, max_length=8)
    max_rank: StrictInt = Field(default=16, ge=1, le=32)
    relative_tolerance: float = Field(default=1e-6, ge=0, le=1)
    assumptions: str = Field(min_length=20, max_length=4000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def bounded(self):
        if not self.owner_approved or any(not 1 <= n <= 64 for n in self.shape) or math.prod(self.shape) > MAX_ELEMENTS:
            raise ValueError("Approve a 2–8 dimensional tensor with dimensions 1–64 and at most 8192 elements")
        return self


class Query(Request):
    tensor_id: UUID
    mode: Literal["entry", "sum", "contract"] = "entry"
    indices: list[StrictInt] | None = Field(default=None, min_length=2, max_length=8)
    weights: list[list[float]] | None = Field(default=None, min_length=2, max_length=8)

    @model_validator(mode="after")
    def parameters(self):
        if (self.mode == "entry") != (self.indices is not None) or (self.mode == "contract") != (self.weights is not None):
            raise ValueError("Entry requires indices; contraction requires weights; sum accepts neither")
        if self.indices is not None and any(i < 0 or i >= 64 for i in self.indices):
            raise ValueError("Tensor entry indices are outside the bounded shape")
        if self.weights is not None and (any(not 1 <= len(row) <= 64 for row in self.weights) or
                sum(map(len, self.weights)) > 512 or any(abs(x) > 1000 for row in self.weights for x in row)):
            raise ValueError("Contraction weights exceed the numeric budget")
        return self


OPERATIONS = {"tensor.decompose": Decompose, "tensor.query": Query}
CONSENTS = {operation: "memory" for operation in OPERATIONS}


def flat_values(value, expected: int) -> np.ndarray:
    """Numeric JSON data only; never Python expressions or serialized objects."""
    if isinstance(value, str):
        if len(value.encode()) > 256000:
            raise ValueError("Numeric source text exceeds the bounded parser")
        def reject_constant(_):
            raise ValueError("Numeric JSON cannot contain nonfinite constants")
        try:
            value = json.loads(value, parse_constant=reject_constant)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("Numeric source must contain a flat JSON array") from exc
    if not isinstance(value, list) or len(value) != expected or not 1 <= expected <= MAX_ELEMENTS:
        raise ValueError("Numeric source must be a flat array matching the declared C-order shape")
    if any(type(x) not in (int, float) or abs(x) > 1e6 or not math.isfinite(x) for x in value):
        raise ValueError("Tensor values must be finite numbers with absolute value at most 1e6")
    return np.asarray(value, dtype=np.float64)


async def bind_array(sources: Sources, request: Decompose) -> tuple[np.ndarray, dict]:
    record = await sources.get(request.source.source_id)
    if sha(record["payload"]) != request.source.payload_sha256:
        raise ValueError("Numeric source digest changed")
    quote = await sources.quote(request.source.evidence)
    values = flat_values(pointer_value(record["payload"], request.source.pointer), math.prod(request.shape))
    binding = {"source_id": str(request.source.source_id), "payload_sha256": request.source.payload_sha256,
        "numeric_pointer": request.source.pointer, "values_sha256": sha(values.tolist()), "quote": quote,
        "element_order": "C", "numeric_values_verified": True, "encoding_meaning_verified": False}
    return values.reshape(request.shape), binding


def reconstruct(cores: list[np.ndarray]) -> np.ndarray:
    state = cores[0]
    for core in cores[1:]:
        state = np.tensordot(state, core, axes=(-1, 0))
    return state.reshape(tuple(core.shape[1] for core in cores))


def decode_cores(shape: list[int], raw) -> list[np.ndarray]:
    if not isinstance(raw, list) or len(raw) != len(shape):
        raise ValueError("Tensor train must have exactly one core per axis")
    cores, rank, count = [], 1, 0
    for axis, item in enumerate(raw):
        if not isinstance(item, list) or len(item) != rank or any(not isinstance(row, list) or len(row) != shape[axis] for row in item):
            raise ValueError("Tensor core has an invalid left rank or physical dimension")
        next_rank = len(item[0][0]) if isinstance(item[0][0], list) else 0
        if not 1 <= next_rank <= 32 or (axis == len(shape)-1 and next_rank != 1):
            raise ValueError("Tensor core rank is outside the admitted decomposition")
        for row in item:
            for cell in row:
                if not isinstance(cell, list) or len(cell) != next_rank or any(type(x) not in (int, float) or
                        abs(x) > 1e12 or not math.isfinite(x) for x in cell):
                    raise ValueError("Tensor core must contain bounded finite float64 values")
        count += rank*shape[axis]*next_rank
        if count > MAX_CORE_ELEMENTS:
            raise ValueError("Tensor core storage budget exceeded")
        cores.append(np.asarray(item, dtype=np.float64))
        rank = next_rank
    return cores


def error_report(array: np.ndarray, cores: list[np.ndarray], requested: float, discarded: list[float]) -> dict:
    restored = reconstruct(cores)
    norm = float(np.linalg.norm(array.ravel()))
    error = float(np.linalg.norm((array-restored).ravel()))
    theoretical = math.sqrt(math.fsum(discarded))
    roundoff = 1e-10*max(1.0, norm)
    if not np.isfinite(restored).all() or error > theoretical+roundoff:
        raise ValueError("TT reconstruction exceeds its discarded-singular-value error certificate")
    count = sum(core.size for core in cores)
    return {"source_frobenius_norm": norm, "frobenius_error": error,
        "relative_error": error/norm if norm else 0.0, "discarded_energy_error_bound": theoretical,
        "comparison_roundoff_allowance": roundoff, "requested_relative_tolerance": requested,
        "requested_tolerance_met": error <= requested*norm+roundoff,
        "rank_cap_may_prevent_requested_tolerance": True, "exact_losslessness_claimed": False,
        "raw_float64_bytes": int(array.size)*8, "core_float64_bytes": int(count)*8,
        "core_to_dense_storage_ratio": float(count/array.size), "core_elements": int(count),
        "reconstruction_error_independently_checked": True}


def decompose(array: np.ndarray, request: Decompose) -> dict:
    if list(array.shape) != request.shape or array.dtype != np.float64 or not np.isfinite(array).all():
        raise ValueError("TT-SVD requires the validated float64 source shape")
    norm = float(np.linalg.norm(array.ravel()))
    local_budget = (request.relative_tolerance*norm)**2/(len(request.shape)-1)
    residual, rank, cores, discarded, cap_limited = array.copy(), 1, [], [], []
    for axis, dimension in enumerate(request.shape[:-1]):
        matrix = residual.reshape(rank*dimension, -1)
        left, singular, right = np.linalg.svd(matrix, full_matrices=False)
        chosen = len(singular)
        for candidate in range(1, len(singular)+1):
            if float(np.sum(singular[candidate:]**2)) <= local_budget:
                chosen = candidate
                break
        cap_limited.append(chosen > request.max_rank)
        chosen = min(chosen, request.max_rank)
        for j in range(chosen):
            pivot = int(np.argmax(np.abs(left[:, j])))
            if left[pivot, j] < 0:
                left[:, j] *= -1
                right[j] *= -1
        cores.append(left[:, :chosen].reshape(rank, dimension, chosen))
        discarded.append(float(np.sum(singular[chosen:]**2)))
        residual = singular[:chosen, None]*right[:chosen]
        rank = chosen
    cores.append(residual.reshape(rank, request.shape[-1], 1))
    if sum(core.size for core in cores) > MAX_CORE_ELEMENTS:
        raise ValueError("Tensor train exceeds the admitted stored-core budget")
    raw = [core.tolist() for core in cores]
    return {"cores": raw, "ranks": [1, *(int(core.shape[2]) for core in cores)],
        "discarded_squared_singular_values": discarded, "rank_cap_limited_axes": cap_limited,
        "report": {**error_report(array, cores, request.relative_tolerance, discarded),
            "core_json_bytes": len(canonical(raw)), "numeric_dtype": "float64", "numpy_version": np.__version__}}


async def load_tensor(sources: Sources, identifier: UUID) -> tuple[dict, np.ndarray, list[np.ndarray]]:
    value = (await sources.get(identifier, "tensor.mps"))["payload"]
    request = Decompose.model_validate(value["request"])
    array, binding = await bind_array(sources, request)
    if value.get("version") != VERSION or value.get("source_binding") != binding or value.get("scope") != SCOPE:
        raise ValueError("Tensor source binding or algorithm version changed")
    cores = decode_cores(request.shape, value["result"]["cores"])
    if any(core.shape[2] > request.max_rank for core in cores) or value["result"]["ranks"] != [1, *(core.shape[2] for core in cores)]:
        raise ValueError("Stored tensor ranks differ from the admitted request")
    # Re-run factorization in addition to the independent reconstruction check.
    # A numerical-library upgrade may require explicit regeneration.
    expected = await asyncio.to_thread(decompose, array, request)
    if canonical(value["result"]) != canonical(expected):
        raise ValueError("Stored tensor factors differ from source-bound TT-SVD replay")
    return value, array, cores


def contraction(array: np.ndarray, cores: list[np.ndarray], request: Query, frobenius_error: float) -> dict:
    shape = list(array.shape)
    if request.mode == "entry":
        if len(request.indices) != len(shape) or any(i >= n for i, n in zip(request.indices, shape)):
            raise ValueError("Tensor entry must address every axis inside the source shape")
        weights = [np.eye(1, n, k=i, dtype=np.float64).ravel() for i, n in zip(request.indices, shape)]
    elif request.mode == "sum":
        weights = [np.ones(n, dtype=np.float64) for n in shape]
    else:
        if len(request.weights) != len(shape) or any(len(w) != n for w, n in zip(request.weights, shape)):
            raise ValueError("Contraction requires one matching weight vector per source axis")
        weights = [np.asarray(w, dtype=np.float64) for w in request.weights]
    environment = np.ones(1, dtype=np.float64)
    for core, weight in zip(cores, weights):
        environment = environment @ np.tensordot(core, weight, axes=(1, 0))
    approximate = float(environment[0])
    dense = array
    for weight in weights:
        dense = np.tensordot(weight, dense, axes=(0, 0))
    reference = float(dense)
    weight_norm = math.prod(float(np.linalg.norm(w)) for w in weights)
    bound = frobenius_error*weight_norm
    error = abs(approximate-reference)
    roundoff = 1e-10*max(1.0, float(np.linalg.norm(array.ravel()))*weight_norm)
    if not math.isfinite(approximate) or not math.isfinite(reference) or error > bound+roundoff:
        raise ValueError("Tensor contraction differs from its independently calculated dense error bound")
    return {"approximation": approximate, "dense_float64_reference": reference,
        "absolute_error": error, "cauchy_schwarz_error_bound": bound,
        "comparison_roundoff_allowance": roundoff, "dense_reference_verified": True,
        "float64_reference_is_symbolically_exact": False}


async def query_value(sources: Sources, request: Query):
    value, array, cores = await load_tensor(sources, request.tensor_id)
    result = await asyncio.to_thread(contraction, array, cores, request, value["result"]["report"]["frobenius_error"])
    return {"version": VERSION, "request": request.model_dump(mode="json"), "tensor_sha256": sha(value), "result": result,
        "citations": [value["source_binding"]["quote"]["citation"]], "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown tensor memory operation")
    await ctx.require_consent("memory")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Decompose):
        array, binding = await bind_array(sources, request)
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_binding": binding,
            "result": await asyncio.to_thread(decompose, array, request), "scope": SCOPE}
        parents, kind = [request.source.source_id], "tensor.mps"
    else:
        value, parents, kind = await query_value(sources, request), [request.tensor_id], "tensor.query"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    if record["kind"] == "tensor.mps":
        value, _, _ = await load_tensor(sources, UUID(str(record_id)))
        tensor, query = value, None
        result = {"shape": value["request"]["shape"], "ranks": value["result"]["ranks"],
            "report": value["result"]["report"], "assumptions": value["request"]["assumptions"]}
        citations = [value["source_binding"]["quote"]["citation"]]
    elif record["kind"] == "tensor.query":
        request = Query.model_validate(record["payload"]["request"])
        value = await query_value(sources, request)
        if canonical(value) != canonical(record["payload"]):
            raise ValueError("Stored tensor contraction differs from independently checked replay")
        # query_value has checked factorization and the dense contraction. Reuse
        # its bound source model, exposing query weights but never tensor cores.
        tensor = (await sources.get(request.tensor_id, "tensor.mps"))["payload"]
        query = request.model_dump(mode="json")
        result, citations = value["result"], value["citations"]
    else:
        raise ValueError("A checked tensor representation or contraction is required")
    await sources.revalidate()
    return {"record_id": str(record_id), "kind": record["kind"], "result": result, "citations": citations,
        "request": query, "parameters": {"shape": tensor["request"]["shape"],
            "max_rank": tensor["request"]["max_rank"],
            "relative_tolerance": tensor["request"]["relative_tolerance"],
            "numeric_dtype": tensor["result"]["report"]["numeric_dtype"], "tensor_sha256": sha(tensor)},
        "assumptions": tensor["request"]["assumptions"],
        "scope": SCOPE, "verification": {"source_bound_numeric_replay_matches": True, "sources_revalidated": True}}
