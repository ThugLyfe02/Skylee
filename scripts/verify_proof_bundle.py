#!/usr/bin/env python3
"""Portable standard-library verifier for Skylee rational proof bundles.

No Skylee import, model, solver, network, database or execution runtime is used.
Exit 0: valid non-vacuous entailment; 2: valid non-entailment/inconsistency result;
1: malformed or invalid certificate. An unsigned export proves no identity.
"""
from __future__ import annotations

import argparse
from datetime import datetime
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
import sys
from uuid import UUID

LIMIT = 4 * 1024 * 1024
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
NUMBER = re.compile(r"^-?(?:\d+(?:\.\d{1,32})?|\d+/[1-9]\d*)$")
HASH = re.compile(r"^[0-9a-f]{64}$")
OMIT_KEYS = frozenset({"embedding", "embeddings", "vector", "vectors", "content_base64", "base64",
    "pii", "mapping", "compiled", "authorization", "headers", "access_token", "refresh_token", "private_key",
    "secret", "password", "model_state", "weights", "ciphertext", "encrypted_shares", "sealed_shares",
    "recipient_salt", "token", "public_context", "secret_context", "release_certificate"})
SECRET_FRAGMENTS = ("privatekey", "secret", "compiled", "pii", "accesstoken", "refreshtoken",
                    "authorization", "password", "apikey", "modelstate", "ciphertext",
                    "encryptedshares", "sealedshares", "releasecertificate")
SCOPE = {"formal_domain": "rational real linear arithmetic", "natural_language_correspondence_proven": False,
         "source_truth_proven": False, "owner_authentication_verifiable_from_unsigned_export": False,
         "source_liveness_verifiable_offline": False,
         "claim": "Only the explicitly approved formal encoding, conditional on its source assumptions"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def checked(value):
    require(max(value.numerator.bit_length(), value.denominator.bit_length()) <= 2048, "Arithmetic bound exceeded")
    return value


def number(value, maximum=1300):
    require(isinstance(value, str) and len(value) <= maximum and NUMBER.fullmatch(value), "Invalid rational number")
    return checked(Fraction(value))


def add(left, right):
    result = {key: checked(left.get(key, Fraction(0)) + right.get(key, Fraction(0))) for key in left.keys() | right.keys()}
    return {key: value for key, value in result.items() if value}


def scale(terms, factor):
    return {key: checked(value * factor) for key, value in terms.items() if value * factor}


def expression(node, names, budget, depth=1):
    budget[0] += 1
    require(depth <= 24 and budget[0] <= 2048, "Expression complexity bound exceeded")
    require(isinstance(node, dict) and set(node) <= {"op", "value", "name", "args"}, "Invalid expression fields")
    op, args = node["op"], node.get("args", [])
    require(isinstance(args, list) and len(args) <= 16, "Invalid expression argument list")
    if op == "const":
        require(not args and node.get("name") is None, "Malformed constant")
        return {}, number(node["value"], 100)
    if op == "var":
        require(not args and node.get("value") is None and node.get("name") in names, "Undeclared variable")
        return {node["name"]: Fraction(1)}, Fraction(0)
    require(node.get("value") is None and node.get("name") is None, "Operator contains a scalar field")
    require((op == "neg" and len(args) == 1) or (op in {"sub", "div"} and len(args) == 2)
            or (op in {"add", "mul"} and len(args) >= 2), "Unsupported arithmetic or arity")
    parts = [expression(arg, names, budget, depth + 1) for arg in args]
    if op == "neg":
        return scale(parts[0][0], -1), -parts[0][1]
    if op in {"add", "sub"}:
        terms, constant = parts[0]
        for other_terms, other_constant in parts[1:]:
            sign = -1 if op == "sub" else 1
            terms, constant = add(terms, scale(other_terms, sign)), checked(constant + sign * other_constant)
        return terms, constant
    if op == "div":
        require(not parts[1][0] and parts[1][1] != 0, "Only nonzero constant divisors are permitted")
        return scale(parts[0][0], 1 / parts[1][1]), checked(parts[0][1] / parts[1][1])
    terms, constant = {}, Fraction(1)
    for other_terms, other_constant in parts:
        require(not terms or not other_terms, "Nonlinear multiplication is unsupported")
        if other_terms:
            terms, constant = scale(other_terms, constant), checked(other_constant * constant)
        else:
            terms, constant = scale(terms, other_constant), checked(constant * other_constant)
    return terms, constant


def rows(constraints, names):
    require(isinstance(constraints, list) and 1 <= len(constraints) <= 64, "Invalid constraint count")
    result, identifiers, budget = {}, set(), [0]
    for row in constraints:
        require(set(row) == {"id", "left", "relation", "right"}, "Malformed constraint")
        require(isinstance(row["id"], str) and IDENTIFIER.fullmatch(row["id"]) and row["id"] not in identifiers,
                "Invalid or duplicate constraint identifier")
        identifiers.add(row["id"])
        left, left_constant = expression(row["left"], names, budget)
        right, right_constant = expression(row["right"], names, budget)
        terms, bound = add(left, scale(right, -1)), checked(right_constant - left_constant)
        require(row["relation"] in {"le", "ge", "eq"}, "Unknown relation")
        for sign in ([1, -1] if row["relation"] == "eq" else [1 if row["relation"] == "le" else -1]):
            result[f"{row['id']}:{'le' if sign == 1 else 'ge'}"] = (scale(terms, sign), checked(bound * sign))
    return result


def dot(terms, values):
    total = Fraction(0)
    for key, value in terms.items():
        total = checked(total + checked(value * values[key]))
    return total


def witness(premises, names, values):
    require(isinstance(values, dict) and set(values) == names, "Witness variable coverage mismatch")
    decoded = {key: number(value) for key, value in values.items()}
    require(all(dot(terms, decoded) <= bound for terms, bound in premises.values()), "Witness violates a premise")
    return decoded


def combination(premises, weights):
    require(isinstance(weights, dict) and set(weights) <= premises.keys(), "Certificate references an unknown premise")
    terms, bound = {}, Fraction(0)
    for key, encoded in weights.items():
        value = number(encoded)
        require(value >= 0, "Negative certificate coefficient")
        row, rhs = premises[key]
        terms = add(terms, scale(row, value))
        bound = checked(bound + checked(rhs * value))
    return terms, bound


def pointer_tokens(pointer):
    require(isinstance(pointer, str) and len(pointer) <= 512 and (not pointer or pointer.startswith("/")), "Invalid JSON pointer")
    tokens = pointer[1:].split("/") if pointer else []
    require(len(tokens) <= 16 and not any(re.search(r"~(?![01])", token) for token in tokens), "Invalid pointer escape")
    decoded = [raw.replace("~1", "/").replace("~0", "~") for raw in tokens]
    for token in decoded:
        normalized = re.sub(r"[^a-z0-9]", "", token.casefold())
        require(token.casefold() not in OMIT_KEYS and not any(secret in normalized for secret in SECRET_FRAGMENTS),
                "Operational secrets are not source evidence")
    return decoded


def resolve(payload, pointer):
    value = payload
    tokens = pointer_tokens(pointer)
    for token in tokens:
        if isinstance(value, dict):
            value = value[token]
        else:
            require(isinstance(value, list) and re.fullmatch(r"0|[1-9]\d{0,6}", token), "Invalid source path")
            value = value[int(token)]
    require(isinstance(value, str), "Quoted source field must be text")
    return value


def verify(bundle, source_payloads=None):
    try:
        require(len(canonical(bundle)) <= LIMIT and bundle["version"] == "skylee-proof-bundle-v1", "Invalid bundle version/size")
        require(bundle["scope"] == SCOPE, "Altered proof scope")
        require(fingerprint({k: v for k, v in bundle.items() if k != "bundle_sha256"}) == bundle["bundle_sha256"], "Bundle digest mismatch")
        proposal, approval, result = bundle["proposal"], bundle["approval"], bundle["result"]
        require(proposal["version"] == "skylee-proof-proposal-v1", "Invalid proposal version")
        require(fingerprint(proposal) == bundle["proposal_sha256"] == approval["proposal_sha256"], "Proposal binding mismatch")
        require(approval["owner_approved"] is True and len(approval["review_note"].strip()) >= 1, "Missing owner approval assertion")
        UUID(approval["owner_id"])
        require(datetime.fromisoformat(approval["approved_at"]).tzinfo is not None, "Approval timestamp requires a timezone")
        sources = proposal["sources"]
        require(isinstance(sources, list) and 1 <= len(sources) <= 24, "Invalid source binding count")
        source_ids, checked_sources = set(), 0
        for source in sources:
            binding, sid, quote = source["binding_id"], source["source_id"], source["quote"]
            require(IDENTIFIER.fullmatch(binding) and binding not in source_ids, "Invalid or duplicate source binding")
            source_ids.add(binding)
            require(str(UUID(sid)) == sid and isinstance(source["source_kind"], str) and 1 <= len(source["source_kind"]) <= 128, "Invalid source identity")
            require(not source["source_kind"].startswith(("exchange.", "threshold.", "privacy.raw_", "privacy.shard_", "bounty.approval", "portable.package", "credential.private")), "Opaque cryptographic source is forbidden")
            pointer_tokens(source["pointer"])
            require(isinstance(quote, str) and quote.strip() and len(quote.encode()) <= 16000, "Invalid quotation")
            require(type(source["start"]) is int and 0 <= source["start"] <= 2 * 1024 * 1024, "Invalid quotation offset")
            require(all(HASH.fullmatch(source[key]) for key in ("source_payload_sha256", "field_sha256", "quote_sha256")), "Invalid source hash")
            require(hashlib.sha256(quote.encode()).hexdigest() == source["quote_sha256"], "Quote digest mismatch")
            require(source["citation"] == f"[Record:{sid}:{binding}]", "Citation mismatch")
            require(source.get("expected_source_sha256") in (None, source["source_payload_sha256"]), "Expected source hash mismatch")
            if source_payloads is not None:
                source_payload = source_payloads[sid]
                text = resolve(source_payload, source["pointer"])
                require(fingerprint(source_payload) == source["source_payload_sha256"], "Source snapshot digest mismatch")
                require(hashlib.sha256(text.encode()).hexdigest() == source["field_sha256"], "Source field digest mismatch")
                require(text[source["start"]:source["start"] + len(quote)] == quote, "Quotation is absent at the declared offset")
                checked_sources += 1
        formalization, problem = proposal["formalization"], proposal["formalization"]["problem"]
        names = problem["variables"]
        require(isinstance(names, list) and 1 <= len(names) <= 12 and len(set(names)) == len(names)
                and all(isinstance(name, str) and IDENTIFIER.fullmatch(name) for name in names), "Invalid variables")
        names = set(names)
        require({v["name"] for v in formalization["variables"]} == names and len(formalization["variables"]) == len(names), "Variable meaning coverage mismatch")
        require({p["constraint_id"] for p in formalization["premises"]} == {c["id"] for c in problem["constraints"]}
                and len(formalization["premises"]) == len(problem["constraints"]), "Premise interpretation coverage mismatch")
        for identifiers in [formalization["claim_binding_ids"], *(v["binding_ids"] for v in formalization["variables"]),
                            *(p["binding_ids"] for p in formalization["premises"])]:
            require(bool(identifiers) and set(identifiers) <= source_ids and len(set(identifiers)) == len(identifiers), "Unbound natural-language interpretation")
        premises = rows(problem["constraints"], names)
        targets = rows([formalization["claim"]], names)
        status = result["status"]
        if status == "inconsistent_premises":
            require(result["entailed"] is False and result["premises"]["status"] == "unsat", "Vacuous entailment is forbidden")
            terms, bound = combination(premises, result["premises"]["certificate"])
            require(not terms and bound < 0, "Inconsistency certificate is invalid")
        else:
            require(result["premises"]["status"] == "sat", "Consistent premises require a witness")
            witness(premises, names, result["premises"]["witness"])
            if status == "not_entailed":
                require(result["entailed"] is False, "Counterexample cannot certify entailment")
                values = witness(premises, names, result["counterexample"])
                terms, bound = targets[result["violated_direction"]]
                require(dot(terms, values) > bound, "Counterexample does not violate the claim")
            else:
                require(status == "entailed" and result["entailed"] is True, "Unknown proof status")
                directions = result["directions"]
                require(len(directions) == len(targets) and {d["direction"] for d in directions} == set(targets), "Incomplete claim certificate")
                for direction in directions:
                    terms, bound = combination(premises, direction["weights"])
                    target_terms, target_bound = targets[direction["direction"]]
                    require(terms == target_terms and bound <= target_bound, "Invalid entailment coefficient combination")
        return {"valid": True, "status": status, "entailed": result["entailed"], "source_snapshots_checked": checked_sources,
                "natural_language_correspondence_proven": False, "source_authenticity_verified": False,
                "source_liveness_verified": False, "owner_authentication_verified": False,
                "checker": "independent-standard-library-rational-certificate-v1"}
    except (ValueError, KeyError, TypeError, IndexError, OverflowError, RecursionError, ZeroDivisionError) as error:
        return {"valid": False, "entailed": False, "error": str(error)[:300]}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def load(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "Input exceeds four MiB")
    return json.loads(raw, object_pairs_hook=no_duplicates,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON number")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", help="Exported bundle JSON, or task result containing a bundle field")
    parser.add_argument("--sources", help="Optional JSON object mapping source UUIDs to complete payload snapshots")
    arguments = parser.parse_args()
    try:
        bundle = load(arguments.bundle)
        if "bundle" in bundle:
            bundle = bundle["bundle"]
        result = verify(bundle, load(arguments.sources) if arguments.sources else None)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        result = {"valid": False, "entailed": False, "error": str(error)[:300]}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["valid"] and result["entailed"] else 2 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
