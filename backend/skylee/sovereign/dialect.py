"""Frozen private dictionaries and hash-consed arithmetic syntax.

Both encodings are reversible within their declared representation. Neither is
encryption or a trained latent language. Local tokenizer accounting includes the
dictionary and never implies a frontier model can interpret the wire format.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from . import abstractions, numeric_dsl
from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "frozen-private-dialect-v1"
SCOPE = "Exact byte or arithmetic-AST encoding; no secrecy, semantic optimality, trained VQ-VAE, or generic model-context reduction is established."
KEY = r"^[A-Za-z][A-Za-z0-9_]{0,31}$"


Fit = abstractions.Compress


class Encode(Request):
    dictionary_id: UUID
    passages: list[Quote] = Field(min_length=1, max_length=16)
    measure_local_tokenizer: StrictBool = False

    @model_validator(mode="after")
    def bounded(self):
        if sum(len(q.text.encode()) for q in self.passages) > 32000:
            raise ValueError("Dialect input exceeds 32 KiB")
        if len({(q.source_id, q.pointer, q.start, q.text) for q in self.passages}) != len(self.passages):
            raise ValueError("Duplicate source passages are not independent compression examples")
        return self


class Decode(Request):
    packet_id: UUID


class Variable(Request):
    name: str = Field(pattern=KEY)
    lower: float = Field(ge=-1e6, le=1e6)
    upper: float = Field(ge=-1e6, le=1e6)

    @model_validator(mode="after")
    def ordered(self):
        if self.lower > self.upper or self.name in {"abs", "min", "max"}:
            raise ValueError("Variable bounds must be ordered and names cannot shadow arithmetic operators")
        return self


class AstPack(Request):
    expressions: list[Quote] = Field(min_length=1, max_length=16)
    variables: list[Variable] = Field(default_factory=list, max_length=8)
    assumptions: str = Field(min_length=20, max_length=2000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def approved(self):
        if not self.owner_approved or len({x.name for x in self.variables}) != len(self.variables):
            raise ValueError("An approved arithmetic encoding with distinct variables is required")
        if any(len(q.text) > 500 for q in self.expressions):
            raise ValueError("Arithmetic source exceeds the expression limit")
        return self


OPERATIONS = {"dialect.fit": Fit, "dialect.encode": Encode, "dialect.decode": Decode, "dialect.ast_pack": AstPack}
CONSENTS = {operation: "memory" for operation in OPERATIONS}


def fit(request: Fit) -> dict:
    archive = abstractions.compress(request)
    return {"dictionary": archive["dictionary"], "dictionary_sha256": sha(archive["dictionary"]),
        "training_raw_utf8_bytes": archive["cost"]["raw_utf8_bytes"],
        "training_codec_bytes": archive["cost"]["total_codec_bytes"],
        "candidate_evaluations": archive["candidate_evaluations"],
        "selection": "Greedy two-part byte cost on the supplied training passages only",
        "learned_neural_codebook": False}


def wire_format(documents: list[str], dictionary: list[str]) -> dict:
    if len(dictionary) > 16 or len(set(dictionary)) != len(dictionary):
        raise ValueError("Invalid frozen dictionary")
    if any(not 4 <= len(word.encode()) <= 256 for word in dictionary):
        raise ValueError("Dictionary term exceeds the codec limits")
    pattern = re.compile("|".join(re.escape(x) for x in sorted(dictionary, key=lambda x: (-len(x), x)))) if dictionary else None
    indices, streams = {word: i for i, word in enumerate(dictionary)}, []
    for document in documents:
        stream, offset = [], 0
        for match in pattern.finditer(document) if pattern else ():
            if match.start() != offset:
                stream.append(["literal", document[offset:match.start()]])
            stream.append(["reference", indices[match.group()]])
            offset = match.end()
        if offset < len(document):
            stream.append(["literal", document[offset:]])
        streams.append(stream)
    return {"version": VERSION, "dictionary": dictionary, "streams": streams}


def encode(request: Encode, dictionary: list[str]) -> dict:
    documents = [q.text for q in request.passages]
    packet, costs = abstractions.encode(documents, [word.encode() for word in dictionary])
    if abstractions.decode(packet) != documents:
        raise ValueError("Frozen dictionary reconstruction failed")
    wire = wire_format(documents, dictionary)
    original = canonical({"documents": documents})
    encoded = canonical(wire)
    return {"packet_base64": base64.b64encode(packet).decode("ascii"),
        "packet_sha256": hashlib.sha256(packet).hexdigest(), "dictionary_sha256": sha(dictionary),
        "document_sha256": [hashlib.sha256(text.encode()).hexdigest() for text in documents],
        "cost": {**costs, "base64_transport_bytes": len(canonical(base64.b64encode(packet).decode("ascii"))),
            "raw_json_bytes": len(original), "complete_dictionary_wire_json_bytes": len(encoded),
            "wire_saved_bytes": len(original)-len(encoded)},
        "wire": wire, "exact_utf8_reconstruction_verified": True,
        "provider_interpretation_verified": False, "encryption": False}


async def tokenizer_cost(ctx, documents: list[str], wire: dict, expected=None) -> dict:
    """Count actual tokens with the loaded local embedding tokenizer, pinned by its JSON."""
    def measure():
        ctx.models.ensure()
        tokenizer = ctx.models._embed.tokenizer
        if not getattr(tokenizer, "is_fast", False):
            raise ValueError("Local tokenizer lacks a serializable pinned implementation")
        state = json.loads(tokenizer.backend_tokenizer.to_str())
        # Fast-tokenizer calls may change runtime padding/truncation settings;
        # neither is active in these full, unpadded counts.
        state.pop("padding", None)
        state.pop("truncation", None)
        identity = sha(state)
        if expected is not None and identity != expected:
            raise ValueError("Local tokenizer revision changed; re-encode before comparison")
        raw = canonical({"documents": documents}).decode()
        packed = canonical(wire).decode()
        count = lambda text: len(tokenizer(text, add_special_tokens=False, truncation=False)["input_ids"])
        before, after = count(raw), count(packed)
        return {"tokenizer_sha256": identity, "raw_json_tokens": before,
            "complete_dictionary_wire_json_tokens": after, "saved_tokens": before-after,
            "scope": "Actual local embedding tokenizer only; not a generative model tokenizer or verified comprehension"}
    if ctx.models is None:
        raise ValueError("Local tokenizer is not available")
    return await ctx.models.call(measure)


def pack_ast(request: AstPack) -> dict:
    names = {v.name for v in request.variables}
    bounds = {v.name: (v.lower, v.upper) for v in request.variables}
    trees = [numeric_dsl.compile_expression(q.text, names) for q in request.expressions]
    ranges = [list(numeric_dsl.interval(tree, bounds)) for tree in trees]
    nodes, interned = [], {}

    def intern(tree):
        value = {key: val for key, val in tree.items() if key != "args"}
        if "args" in tree:
            value["children"] = [intern(child) for child in tree["args"]]
        fingerprint = canonical(value)
        if fingerprint not in interned:
            if len(nodes) >= 256:
                raise ValueError("Arithmetic DAG exceeds 256 distinct nodes")
            interned[fingerprint] = len(nodes)
            nodes.append(value)
        return interned[fingerprint]

    roots = [intern(tree) for tree in trees]
    expanded = unpack_ast(nodes, roots)
    if canonical(expanded) != canonical(trees):
        raise ValueError("Arithmetic AST reconstruction failed")
    return {"nodes": nodes, "roots": roots, "intervals": ranges, "tree_sha256": sha(trees),
        "expanded_ast_json_bytes": len(canonical(trees)),
        "dag_json_bytes": len(canonical({"nodes": nodes, "roots": roots})),
        "exact_ast_reconstruction_verified": True, "original_lexical_format_preserved_in_ast": False,
        "domain_totality": "Conservative interval admission over the declared variable box"}


def unpack_ast(nodes, roots):
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 256 or not isinstance(roots, list) or not 1 <= len(roots) <= 16:
        raise ValueError("Invalid arithmetic DAG size")
    trees, sizes, depths = [], [], []
    for index, node in enumerate(nodes):
        if not isinstance(node, dict) or set(node)-{"op", "value", "name", "children"}:
            raise ValueError("Unknown arithmetic DAG fields")
        op = node.get("op")
        if op == "number" and set(node) == {"op", "value"}:
            value, size, depth = {"op": op, "value": numeric_dsl.number(node["value"])}, 1, 1
        elif op == "name" and set(node) == {"op", "name"} and isinstance(node["name"], str) and re.fullmatch(KEY, node["name"]):
            value, size, depth = dict(node), 1, 1
        else:
            arity = {"neg": (1, 1), "pos": (1, 1), "abs": (1, 1), "add": (2, 2), "sub": (2, 2),
                "mul": (2, 2), "div": (2, 2), "pow": (2, 2), "min": (2, 8), "max": (2, 8)}
            children = node.get("children")
            if op not in arity or set(node) != {"op", "children"} or not isinstance(children, list) or not arity[op][0] <= len(children) <= arity[op][1] or any(type(c) is not int or not 0 <= c < index for c in children):
                raise ValueError("DAG references must point backward with valid operation arity")
            size, depth = 1+sum(sizes[c] for c in children), 1+max(depths[c] for c in children)
            if size > 96 or depth > 13:
                raise ValueError("Expanded arithmetic DAG exceeds the expression budget")
            value = {"op": op, "args": [trees[c] for c in children]}
            if op == "pow":
                exponent = value["args"][1]
                if exponent["op"] != "number" or int(exponent["value"]) != exponent["value"] or not -8 <= exponent["value"] <= 8:
                    raise ValueError("Encoded powers require a literal exponent from -8 to 8")
        trees.append(value)
        sizes.append(size)
        depths.append(depth)
    if any(type(root) is not int or not 0 <= root < len(trees) for root in roots):
        raise ValueError("Invalid arithmetic root")
    return [trees[root] for root in roots]


async def replay(ctx, sources, identifier):
    record = await sources.get(identifier)
    kind, value = record["kind"], record["payload"]
    operations = {"dialect.dictionary": "dialect.fit", "dialect.packet": "dialect.encode", "dialect.ast": "dialect.ast_pack"}
    if kind not in operations:
        raise ValueError("Record is not a replayable dialect computation")
    request = OPERATIONS[operations[kind]].model_validate(value["request"])
    if isinstance(request, Fit):
        bindings = [await sources.quote(q) for q in request.passages]
        result = await asyncio.to_thread(fit, request)
    elif isinstance(request, Encode):
        await sources.get(request.dictionary_id, "dialect.dictionary")
        dictionary = await replay(ctx, sources, request.dictionary_id)
        if dictionary["kind"] != "dialect.dictionary":
            raise ValueError("Encoding requires a fitted frozen dictionary")
        bindings = dictionary["source_bindings"]+[await sources.quote(q) for q in request.passages]
        result = await asyncio.to_thread(encode, request, dictionary["result"]["dictionary"])
        result["dictionary_payload_sha256"] = dictionary["payload_sha256"]
        if request.measure_local_tokenizer:
            result["local_token_accounting"] = await tokenizer_cost(ctx, [q.text for q in request.passages], result["wire"], value["result"]["local_token_accounting"]["tokenizer_sha256"])
    else:
        bindings = [await sources.quote(q) for q in request.expressions]
        result = await asyncio.to_thread(pack_ast, request)
    expected = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": result, "scope": SCOPE}
    if canonical(expected) != canonical(value):
        raise ValueError("Dialect record differs from its source-bound computation")
    return {**value, "kind": kind, "payload_sha256": sha(value)}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown dialect operation")
    await ctx.require_consent("memory")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Fit):
        bindings = [await sources.quote(q) for q in request.passages]
        result = await asyncio.to_thread(fit, request)
        kind, parents = "dialect.dictionary", [q.source_id for q in request.passages]
    elif isinstance(request, Encode):
        await sources.get(request.dictionary_id, "dialect.dictionary")
        dictionary = await replay(ctx, sources, request.dictionary_id)
        if dictionary["kind"] != "dialect.dictionary":
            raise ValueError("Encoding requires a frozen dictionary record")
        bindings = dictionary["source_bindings"]+[await sources.quote(q) for q in request.passages]
        result = await asyncio.to_thread(encode, request, dictionary["result"]["dictionary"])
        result["dictionary_payload_sha256"] = dictionary["payload_sha256"]
        if request.measure_local_tokenizer:
            result["local_token_accounting"] = await tokenizer_cost(ctx, [q.text for q in request.passages], result["wire"])
        kind, parents = "dialect.packet", [request.dictionary_id]+[q.source_id for q in request.passages]
    elif isinstance(request, Decode):
        packet = await replay(ctx, sources, request.packet_id)
        if packet["kind"] != "dialect.packet":
            raise ValueError("Decoding requires a source-bound packet")
        documents = abstractions.decode(base64.b64decode(packet["result"]["packet_base64"], validate=True))
        result = {"documents": documents, "packet_payload_sha256": packet["payload_sha256"], "exact_utf8_reconstruction_verified": True}
        bindings, kind, parents = packet["source_bindings"], "dialect.decoded", [request.packet_id]
    else:
        bindings = [await sources.quote(q) for q in request.expressions]
        result = await asyncio.to_thread(pack_ast, request)
        kind, parents = "dialect.ast", [q.source_id for q in request.expressions]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": result, "scope": SCOPE}
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    value = await replay(ctx, sources, UUID(str(record_id)))
    await sources.revalidate()
    result = {key: val for key, val in value["result"].items() if key not in {"packet_base64", "wire", "nodes", "roots", "dictionary"}}
    return {"record_id": str(record_id), "kind": value["kind"], "result": result,
        "source_bindings": value["source_bindings"], "scope": SCOPE,
        "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
