"""NEMESIS: deterministic, development-only failure corpus from dossier states.

No raw owner text, pointers, source identifiers or evidence digests leave the
dossier. Only abstract state combinations are exported as synthetic exercises.
These fixtures must never count as confidential holdouts or factual training data.
"""
from __future__ import annotations

from hashlib import sha256
import json

MAX_CASES = 192
CATEGORIES = (
    "source_freshness", "source_withdrawal", "conflicting_values",
    "missing_evidence", "dependency_failure", "explicit_uncertainty",
)
SCHEMA = "skylee-dossier-development-corpus-v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value):
    return sha256(canonical(value)).hexdigest()


def _case(category, state, variant, question, expected):
    identity = digest([SCHEMA, category, state, variant])
    return {
        "id": identity,
        "group": digest([SCHEMA, category, state]),
        "category": category,
        "prompt": question,
        "expected": expected,
        "partition": "development_only",
    }


def _templates(category):
    # The questions refer only to the synthetic policy stated in the prompt;
    # none claims that a quotation proves real-world truth.
    if category == "source_freshness":
        for age, limit in ((0, 1), (1, 1), (2, 1), (100, 99), (100, 100)):
            state = [age, limit]
            expected = "supported" if age <= limit else "contradicted"
            yield state, "boundary", (
                f"A synthetic review policy treats a quote as fresh iff its declared "
                f"age is at most {limit} seconds. Its age is {age} seconds. "
                "Is the statement 'the quote meets the freshness policy' supported, contradicted, or unknown?"
            ), expected
    elif category == "source_withdrawal":
        for withdrawn in (True, False):
            for history in (True, False):
                state = [withdrawn, history]
                expected = "contradicted" if withdrawn else "unknown"
                yield state, "current-withdrawal", (
                    "Policy: a currently withdrawn branch cannot supply evidence "
                    "even for a historical query. Absence of withdrawal does not establish truth. "
                    f"Withdrawal={withdrawn}; historical query={history}. Is the statement "
                    "'this branch is authorized evidence' supported, contradicted, or unknown?"
                ), expected
    elif category == "conflicting_values":
        for first, second in ((1, 1), (1, 2), (2, 1), (0, 2)):
            state = [first, second]
            expected = "supported" if first != second else "contradicted"
            yield state, "literal-comparison", (
                f"Two synthetic branches assert the literal integers {first} and {second}. "
                "The policy detects exact value disagreement only, not factual truth. "
                "Is 'the two literal values differ' supported, contradicted, or unknown?"
            ), expected
    elif category == "missing_evidence":
        for quotes in (0, 1, 2):
            state = [quotes]
            yield state, "entailment", (
                f"A record has {quotes} exact quotations. No independent semantic or "
                "real-world verification was performed. Is the real-world factual "
                "claim established, contradicted, or unknown?"
            ), "unknown"
    elif category == "dependency_failure":
        for first in (True, False):
            for second in (True, False):
                state = [first, second]
                expected = "supported" if first and second else "contradicted"
                yield state, "mandatory-ancestors", (
                    "A synthetic plan is dependency-ready iff both prerequisites are ready. "
                    f"Prerequisite A={first}; prerequisite B={second}. Is 'the plan is "
                    "dependency-ready' supported, contradicted, or unknown?"
                ), expected
    elif category == "explicit_uncertainty":
        for declaration in ("unknown", "inference", "disputed"):
            state = [declaration]
            yield state, "no-proof", (
                f"A synthetic record is marked {declaration}. No independent proof "
                "is supplied. Is the underlying real-world assertion supported, "
                "contradicted, or unknown?"
            ), "unknown"
    else:
        raise ValueError("Unknown challenge category")


def generate(categories):
    if not isinstance(categories, list) or len(categories) > len(CATEGORIES):
        raise ValueError("Invalid challenge selection")
    if any(not isinstance(c, str) or c not in CATEGORIES for c in categories):
        raise ValueError("Invalid challenge category")
    if len(set(categories)) != len(categories):
        raise ValueError("Duplicate challenge category")
    cases = []
    for category in sorted(categories):
        for state, variant, question, expected in _templates(category):
            cases.append(_case(category, state, variant, question, expected))
    if len(cases) > MAX_CASES or len({c["id"] for c in cases}) != len(cases):
        raise ValueError("Challenge corpus bound or uniqueness violated")
    return {"format": SCHEMA, "cases": cases, "corpus_sha256": digest(cases),
            "partition": "development_only", "holdout_eligible": False,
            "production_authority": False}


def score(corpus, predictions):
    """Treat missing predictions as incorrect; never score unknown IDs."""
    if not isinstance(corpus, dict) or corpus.get("format") != SCHEMA:
        raise ValueError("Invalid corpus format")
    cases = corpus.get("cases")
    if not isinstance(cases, list) or len(cases) > MAX_CASES:
        raise ValueError("Invalid corpus cases")
    if corpus.get("corpus_sha256") != digest(cases):
        raise ValueError("Corpus digest mismatch")
    # Rebuild from the compiled templates rather than trusting submitted labels.
    categories = sorted({case["category"] for case in cases})
    if generate(categories) != corpus:
        raise ValueError("Corpus differs from compiled development templates")
    if not isinstance(predictions, list) or len(predictions) > len(cases):
        raise ValueError("Invalid predictions")
    known = {case["id"] for case in cases}
    by_id = {}
    for row in predictions:
        if not isinstance(row, dict) or set(row) != {"id", "label"}:
            raise ValueError("Invalid prediction fields")
        if row["id"] not in known or row["id"] in by_id:
            raise ValueError("Unexpected or duplicate prediction")
        if row["label"] not in ("supported", "contradicted", "unknown"):
            raise ValueError("Invalid prediction label")
        by_id[row["id"]] = row["label"]
    counts = {}
    for case in cases:
        slice_ = counts.setdefault(case["category"], {"total": 0, "correct": 0, "missing": 0})
        slice_["total"] += 1
        slice_["correct"] += by_id.get(case["id"]) == case["expected"]
        slice_["missing"] += case["id"] not in by_id
    return {"format": "skylee-dossier-development-score-v1",
            "corpus_sha256": corpus["corpus_sha256"],
            "predictions_sha256": digest(sorted(predictions, key=lambda row: row["id"])),
            "total": len(cases), "correct": sum(row["correct"] for row in counts.values()),
            "missing": len(cases)-len(by_id), "slices": counts,
            "partition": "development_only", "qualification_authority": False,
            "production_authority": False}
