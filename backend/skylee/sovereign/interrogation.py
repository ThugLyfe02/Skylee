"""Finite question selection by information gain and decision value.

All answer outcomes are enumerated. Rational likelihoods/posteriors and utility
differences are exact; logarithms are explicitly high-precision approximations.
"""
from __future__ import annotations

import asyncio
from decimal import Decimal, localcontext
from fractions import Fraction
import re
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, sha
from .belief_design import (Budget, Define, IDENT, SHA, Selected, VERSION as MODEL_VERSION,
                            best_action, bounded, distribution, encoded, exact, number,
                            prior_for, read_approved, save_record, total)

SCOPE = {"authority": "finite_expected_information_and_decision_value_under_declared_likelihoods",
         "answer_truth_verified": False, "likelihoods_empirically_calibrated": False,
         "personality_inference": False, "external_question_sent": False}


class Question(Request):
    id: str = Field(pattern=IDENT)
    text: str = Field(min_length=1, max_length=2000)
    answers: list[str] = Field(min_length=2, max_length=6)
    likelihood: dict[str, dict[str, str]]
    cost: str = Field(default="0", max_length=80)
    likelihood_assumption: str = Field(min_length=12, max_length=1200)

    @model_validator(mode="after")
    def valid(self):
        if len(set(self.answers)) != len(self.answers) or any(not re.fullmatch(IDENT, value) for value in self.answers):
            raise ValueError("Answer labels must be distinct identifiers")
        number(self.cost, nonnegative=True)
        if not self.likelihood_assumption.strip():
            raise ValueError("Question likelihood assumptions must be explicit")
        return self


class Rank(Selected):
    questions: list[Question] = Field(min_length=1, max_length=24)
    sources: list[Quote] = Field(min_length=1, max_length=8)
    objective: Literal["information_gain", "net_value_of_information"] = "information_gain"
    owner_confirmed: StrictBool

    @model_validator(mode="after")
    def confirmed(self):
        if not self.owner_confirmed or len({q.id for q in self.questions}) != len(self.questions):
            raise ValueError("Question models require explicit confirmation and distinct identifiers")
        return self


class Update(Request):
    ranking_id: UUID
    ranking_sha256: str = Field(pattern=SHA)
    question_id: str = Field(pattern=IDENT)
    answer: str = Field(pattern=IDENT)
    answer_evidence: Quote
    owner_confirmed: StrictBool

    @model_validator(mode="after")
    def confirmed(self):
        if not self.owner_confirmed:
            raise ValueError("Observed answers require explicit owner confirmation")
        return self


OPERATIONS = {"interrogation.rank": Rank, "interrogation.update": Update}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def decimal_value(value):
    return Decimal(value.numerator) / Decimal(value.denominator)


def gain_terms(prior, likelihood, outcomes):
    # I(S;A) = sum_s,a p(s)p(a|s) log(p(a|s)/p(a)); terms retain exact rationals.
    terms = {}
    for answer in outcomes:
        pa = total(bounded(prior[state]*likelihood[state][answer]) for state in prior)
        if not pa:
            continue
        for state in prior:
            weight = bounded(prior[state]*likelihood[state][answer])
            if not weight:
                continue
            ratio = bounded(likelihood[state][answer]/pa)
            terms[ratio] = bounded(terms.get(ratio, Fraction(0)) + weight)
    terms.pop(Fraction(1), None)
    with localcontext() as context:
        context.prec = 60
        value = sum((decimal_value(weight)*decimal_value(ratio).ln() for ratio, weight in terms.items()), Decimal(0))
        if value < 0:
            if value < Decimal("-1e-50"):
                raise ValueError("Information-gain evaluation is numerically inconsistent")
            value = Decimal(0)
        rendered = str(+value)
    return [{"coefficient": exact(weight), "log_argument": exact(ratio)} for ratio, weight in sorted(terms.items())], rendered


def rank_questions(model, request):
    prior, budget, rows = prior_for(model, request), Budget(20000), []
    baseline_action, baseline_utility, _ = best_action(model, prior)
    for question in request.questions:
        if set(question.likelihood) != set(model.states):
            raise ValueError("Question likelihood must cover exactly the declared states")
        likelihood = {state: distribution(question.likelihood[state], question.answers) for state in model.states}
        expected, outcomes = Fraction(0), []
        recovered = {state: Fraction(0) for state in model.states}
        for answer in question.answers:
            budget.tick(len(model.states)*len(model.actions))
            joint = {state: bounded(prior[state]*likelihood[state][answer]) for state in model.states}
            probability = total(joint.values())
            if not probability:
                outcomes.append({"answer": answer, "probability": "0", "posterior": None, "best_action": None})
                continue
            post = {state: bounded(value/probability) for state, value in joint.items()}
            action, utility, _ = best_action(model, post)
            expected = bounded(expected+probability*utility)
            for state in model.states:
                recovered[state] = bounded(recovered[state]+probability*post[state])
            outcomes.append({"answer": answer, "probability": exact(probability), "posterior": encoded(post),
                             "best_action": action, "optimal_utility": exact(utility)})
        if recovered != prior:
            raise ValueError("Question posterior mixture failed Bayes plausibility")
        terms, gain = gain_terms(prior, likelihood, question.answers)
        gross = bounded(expected-baseline_utility)
        if gross < 0:
            raise ValueError("Free information cannot reduce optimal declared decision value")
        rows.append({"question_id": question.id, "text": question.text,
                     "expected_information_gain_nats_decimal": gain, "exact_information_gain_log_terms": terms,
                     "expected_optimal_utility_after_answer": exact(expected),
                     "gross_value_of_information": exact(gross), "cost": exact(number(question.cost)),
                     "net_value_of_information": exact(bounded(gross-number(question.cost))),
                     "outcomes": outcomes, "likelihood_assumption": question.likelihood_assumption})
    if request.objective == "information_gain":
        # At this declared reporting precision unresolved near ties are not advertised as strict improvements.
        with localcontext() as context:
            context.prec = 60
            scores = {row["question_id"]: Decimal(row["expected_information_gain_nats_decimal"]).quantize(Decimal("1e-40")) for row in rows}
        rows.sort(key=lambda row: (-scores[row["question_id"]], row["question_id"]))
        tied = [row["question_id"] for row in rows if scores[row["question_id"]] == scores[rows[0]["question_id"]]]
    else:
        rows.sort(key=lambda row: (-Fraction(row["net_value_of_information"]), row["question_id"]))
        tied = [row["question_id"] for row in rows if row["net_value_of_information"] == rows[0]["net_value_of_information"]]
    return {"version": "finite-question-design-v1", "prior": encoded(prior), "objective": request.objective,
            "baseline_action": baseline_action, "baseline_optimal_utility": exact(baseline_utility),
            "ranking": rows, "selected_question": rows[0]["question_id"], "top_tied_questions": tied,
            "selection_is_numerically_tied": len(tied) > 1,
            "arithmetic": {"posteriors_and_value_of_information": "exact rationals",
                           "logarithms": "60-digit Decimal evaluation; EIG order uses 40 decimal places",
                           "exact_transcendental_comparison_claimed": False, "outcomes_exhaustively_enumerated": True},
            "scope": SCOPE}


def answer_update(ranking, request):
    question = next((row for row in ranking["ranking"] if row["question_id"] == request.question_id), None)
    if question is None:
        raise ValueError("Question was not in the checked ranking")
    answer = next((row for row in question["outcomes"] if row["answer"] == request.answer), None)
    if answer is None or answer["posterior"] is None:
        raise ValueError("Answer is undeclared or has zero probability; no posterior can be produced")
    return {"version": "finite-question-posterior-v1", "question_id": request.question_id, "answer": request.answer,
            "prior": ranking["prior"], "answer_probability": answer["probability"], "posterior": answer["posterior"],
            "best_declared_action": answer["best_action"], "optimal_utility": answer["optimal_utility"],
            "scope": SCOPE}


async def ranking_inputs(sources, request):
    approved, saved = await read_approved(sources, request.model_id, "belief.model", Define, MODEL_VERSION, request.model_sha256)
    bindings = saved["source_bindings"] + [await sources.quote(q) for q in request.sources]
    return approved, bindings


async def load_ranking(sources, identifier, expected):
    record = await sources.get(identifier, "interrogation.ranking")
    saved = record["payload"]
    if saved.get("version") != "checked-interrogation-ranking-v1" or sha(saved) != expected:
        raise ValueError("Question ranking digest or version changed")
    request = Rank.model_validate(saved["request"])
    approved, bindings = await ranking_inputs(sources, request)
    replay = await asyncio.to_thread(rank_questions, approved.model, request)
    if replay != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Question ranking did not replay exactly")
    return saved, approved, bindings, replay


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown interrogation operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Rank):
        approved, bindings = await ranking_inputs(sources, request)
        computation = await asyncio.to_thread(rank_questions, approved.model, request)
        result = {"version": "checked-interrogation-ranking-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": bindings, "result": computation}
        kind, dependencies = "interrogation.ranking", [request.model_id, *(q.source_id for q in request.sources)]
    else:
        _, _, bindings, ranking = await load_ranking(sources, request.ranking_id, request.ranking_sha256)
        bindings = [*bindings, await sources.quote(request.answer_evidence)]
        result = {"version": "checked-interrogation-posterior-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": bindings, "result": answer_update(ranking, request)}
        kind, dependencies = "interrogation.posterior", [request.ranking_id, request.answer_evidence.source_id]
    await sources.revalidate()
    rid = await save_record(ctx, kind, result, dependencies)
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    saved = record["payload"]
    if record["kind"] == "interrogation.ranking":
        saved, approved, bindings, replay = await load_ranking(sources, record_id, sha(saved))
    elif record["kind"] == "interrogation.posterior" and saved.get("version") == "checked-interrogation-posterior-v1":
        request = Update.model_validate(saved["request"])
        _, approved, bindings, ranking = await load_ranking(sources, request.ranking_id, request.ranking_sha256)
        bindings = [*bindings, await sources.quote(request.answer_evidence)]
        replay = answer_update(ranking, request)
        if replay != saved["result"] or bindings != saved["source_bindings"]:
            raise ValueError("Question posterior did not replay exactly")
    else:
        raise ValueError("Only a checked question result is eligible")
    await sources.revalidate()
    return {"record_id": str(record_id), "model": approved.model.model_dump(mode="json"),
            "assumptions": approved.assumptions, "request": saved["request"], "result": replay,
            "source_bindings": bindings, "scope": SCOPE, "deterministic_replay_verified": True}
