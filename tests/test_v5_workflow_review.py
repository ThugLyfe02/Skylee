"""Independent V5 workflow review: real fixed JS runtime and numeric oracles.

Only source-store/consent I/O uses the controlled fixture. No generated Python,
provider call, browser, database or production runtime is executed by this file.
"""
from __future__ import annotations

import ast
import base64
from copy import deepcopy
import hashlib
from html.parser import HTMLParser
import io
import json
import math
from pathlib import Path
import random
import shutil
import subprocess
from uuid import UUID, uuid4
import xml.etree.ElementTree as ET
from zipfile import ZipFile

import pytest
from pydantic import ValidationError

from skylee.sovereign import artifact_apps as artifact, goal_planning as goal
from skylee.sovereign import numeric_dsl as arithmetic, tournament, trajectories
from skylee.sovereign.common import ConsentRequired
from skylee.sovereign.frontier_common import save_replay_record
from skylee.sovereign.store import RecordUnavailable
from test_v5_decision import context, quote


NODE = shutil.which("node")
JS_DISPATCH = r"""
const api=require(process.argv[1]);
const request=JSON.parse(require('fs').readFileSync(0,'utf8'));
try {
  let value;
  if(request.operation==='calculate') value=api.calculate(request.spec,request.inputs);
  else if(request.operation==='simulate') value=api.simulate(request.spec,request.inputs);
  else if(request.operation==='expression') value=api.expression(request.tree,request.inputs);
  else if(request.operation==='office') value=Buffer.from(api.office(request.kind,request.rows,request.title)).toString('base64');
  else if(request.operation==='csv') value=api.csv(request.rows);
  else throw Error('Unknown test dispatch');
  process.stdout.write(JSON.stringify({ok:true,value}));
} catch(error) {
  process.stdout.write(JSON.stringify({ok:false,error:error.message}));
}
"""


def browser_runtime(**request):
    if NODE is None:
        pytest.skip("Node is unavailable; no browser-runtime execution claim")
    completed = subprocess.run([NODE, "-e", JS_DISPATCH, str(artifact.RUNTIME.resolve())],
        input=json.dumps(request, allow_nan=False), capture_output=True, text=True,
        timeout=10, check=True)
    return json.loads(completed.stdout)


def artifact_definition(binding):
    return {"title": "Synthetic offline sensitivity model",
        "inputs": [{"name": "x", "label": "Declared x", "unit": "units", "minimum": -2,
                    "maximum": 2, "initial": 1, "assumption": "Synthetic bounded input for arithmetic tests."},
                   {"name": "y", "label": "Declared y", "unit": "units", "minimum": 1,
                    "maximum": 4, "initial": 2, "assumption": "Synthetic positive input for arithmetic tests."}],
        "outputs": [{"name": "total", "label": "Total", "expression": "x + y"},
                    {"name": "derived", "label": "Derived", "expression": "total / y"}],
        "assumptions": ["Inputs and units are explicitly declared synthetic assumptions."],
        "source_quotes": [binding.model_dump(mode="json")], "owner_approved": True,
        "simulation_samples": 100, "random_seed": 12345}


EXPRESSION_ORACLES = [
    ("x+y*2", lambda x, y: x+2*y),
    ("(x-y)/(y+1)", lambda x, y: (x-y)/(y+1)),
    ("x**4-y**-2", lambda x, y: x**4-1/(y*y)),
    ("abs(x-y)", lambda x, y: abs(x-y)),
    ("max(x,y,-1)", lambda x, y: max(x, y, -1)),
    ("min(x,y,1)", lambda x, y: min(x, y, 1)),
    ("-x+(+y)", lambda x, y: y-x),
    ("max(min(x,y),abs(x)/y)", lambda x, y: max(min(x, y), abs(x)/y)),
]


@pytest.mark.parametrize("expression,oracle", EXPRESSION_ORACLES)
def test_fixed_js_and_python_agree_with_independent_arithmetic_oracles(expression, oracle):
    tree = arithmetic.compile_expression(expression, {"x", "y"})
    limits = arithmetic.interval(tree, {"x": (-2, 2), "y": (1, 4)})
    rng = random.Random(31)
    for x, y in [(-2, 1), (2, 4), (0, 2), (rng.uniform(-2, 2), rng.uniform(1, 4))]:
        expected = oracle(x, y)
        python = arithmetic.evaluate(tree, {"x": x, "y": y})
        javascript = browser_runtime(operation="expression", tree=tree, inputs={"x": x, "y": y})
        assert javascript["ok"]
        assert python == pytest.approx(expected, rel=2e-14, abs=1e-14)
        assert javascript["value"] == pytest.approx(expected, rel=2e-14, abs=1e-14)
        assert limits[0]-1e-12 <= expected <= limits[1]+1e-12


@pytest.mark.parametrize("expression", ["9"*400, "True", "__import__('os')", "x.__class__",
    "x[0]", "[x for x in y]", "pow(x,2)", "x**y", "x**9"])
def test_arithmetic_source_rejection_is_bounded_value_error(expression):
    with pytest.raises(ValueError):
        arithmetic.compile_expression(expression, {"x", "y"})


@pytest.mark.parametrize("expression", ["1/x", "x**-2", "1/(x-y)"])
def test_admission_rejects_everywhere_undefined_or_zero_crossing_ranges(expression):
    with pytest.raises(ValueError):
        arithmetic.interval(arithmetic.compile_expression(expression, {"x", "y"}),
                            {"x": (-2, 2), "y": (-2, 2)})


def test_artifact_dependency_order_defaults_and_browser_input_rejection():
    spec = artifact.build_spec(artifact.Compile.model_validate(artifact_definition(quote(context()))))
    for values in ({}, {"x": -2}, {"x": 0.5, "y": 3}):
        expected = artifact.run(spec, values)
        assert browser_runtime(operation="calculate", spec=spec, inputs=values) == {"ok": True, "value": expected}
        assert expected["outputs"]["derived"] == expected["outputs"]["total"] / expected["inputs"]["y"]
    for values in ({"unknown": 1}, {"x": 4}, {"x": True}, {"x": "1"}):
        with pytest.raises(ValueError):
            artifact.run(spec, values)
        assert not browser_runtime(operation="calculate", spec=spec, inputs=values)["ok"]


def test_browser_simulation_uses_validated_default_inputs_and_seeded_bounded_samples():
    definition = artifact_definition(quote(context()))
    definition["inputs"][0].update(distribution="clipped_normal", standard_deviation=0.4)
    definition["inputs"][1].update(distribution="uniform")
    spec = artifact.build_spec(artifact.Compile.model_validate(definition))
    result = browser_runtime(operation="simulate", spec=spec, inputs={})
    assert result["ok"]
    assert result == browser_runtime(operation="simulate", spec=spec, inputs={"x": 1, "y": 2})
    assert result == browser_runtime(operation="simulate", spec=spec, inputs={})
    for name, summary in result["value"].items():
        assert len(summary["samples"]) == 100
        limits = next(row["admission_interval"] for row in spec["outputs"] if row["name"] == name)
        assert limits[0] <= summary["minimum"] <= summary["p05"] <= summary["median"] <= summary["p95"] <= summary["maximum"] <= limits[1]
    assert not browser_runtime(operation="simulate", spec=spec, inputs={"x": 100})["ok"]


@pytest.mark.parametrize("forbidden", ["\x00", "\x01", "\x0b", "\ud800", "\ufffe"])
def test_office_unsupported_xml_characters_fail_before_an_artifact_is_approved(forbidden):
    definition = artifact_definition(quote(context()))
    definition["inputs"][0]["label"] = "Untrusted"+forbidden+"label"
    with pytest.raises(ValidationError):
        artifact.Compile.model_validate(definition)


@pytest.mark.parametrize("kind", ["xlsx", "docx"])
def test_python_and_actual_js_office_exports_are_valid_xml_and_literal_data(kind):
    rows = [["=HYPERLINK(\"https://invalid.test\")", "<tag>& \"quoted\"", "unicode α 🧪", 7],
            ["line\nline\tvalue", "@SUM(1,2)", "-1+2", -3.5]]
    python = artifact.office_archive(kind, rows, "Test <title>")
    javascript = browser_runtime(operation="office", kind=kind, rows=rows, title="Test <title>")
    assert javascript["ok"]
    for content in (python, base64.b64decode(javascript["value"])):
        with ZipFile(io.BytesIO(content)) as archive:
            assert archive.testzip() is None
            for member in archive.namelist():
                assert not member.startswith("/") and ".." not in Path(member).parts
                if member.endswith((".xml", ".rels")):
                    root = ET.fromstring(archive.read(member))
                    assert not any(node.tag.rsplit("}", 1)[-1] == "f" for node in root.iter())
            main = "xl/worksheets/sheet1.xml" if kind == "xlsx" else "word/document.xml"
            text = "".join(ET.fromstring(archive.read(main)).itertext())
            assert "=HYPERLINK" in text and "unicode α 🧪" in text


def test_invalid_xml_is_rejected_by_both_export_helpers_even_without_compile():
    for kind in ("xlsx", "docx"):
        with pytest.raises(ValueError):
            artifact.office_archive(kind, [["bad\x00cell"]], "title")
        assert not browser_runtime(operation="office", kind=kind, rows=[["bad\x00cell"]], title="title")["ok"]


class DocumentParts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.meta, self.urls = [], [], []
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            self.current = {"attributes": attrs, "text": ""}
            self.scripts.append(self.current)
        if tag == "meta":
            self.meta.append(attrs)
        self.urls.extend(attrs[key] for key in ("src", "href") if key in attrs)

    def handle_endtag(self, tag):
        if tag == "script":
            self.current = None

    def handle_data(self, data):
        if self.current is not None:
            self.current["text"] += data


def test_generated_html_preserves_untrusted_text_without_new_scripts_or_network_sources():
    definition = artifact_definition(quote(context()))
    malicious = "</script><script src='https://invalid.test/payload'></script>"
    definition["title"] = malicious
    definition["inputs"][0]["label"] = malicious
    spec = artifact.build_spec(artifact.Compile.model_validate(definition))
    page = artifact.html_app(spec, artifact.run(spec, {})["inputs"])
    parsed = DocumentParts(); parsed.feed(page.decode())
    assert len(parsed.scripts) == 2 and parsed.urls == []
    assert json.loads(parsed.scripts[0]["text"])["title"] == malicious
    runtime = parsed.scripts[1]["text"]
    assert runtime == artifact.RUNTIME.read_text()
    policy = next(row["content"] for row in parsed.meta if row.get("http-equiv") == "Content-Security-Policy")
    expected_hash = base64.b64encode(hashlib.sha256(runtime.encode()).digest()).decode()
    assert "'sha256-"+expected_hash+"'" in policy and "connect-src 'none'" in policy
    exported = artifact.python_script(spec, {})
    parsed_python = ast.parse(exported)
    assert not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec", "compile", "__import__"}
                   for node in ast.walk(parsed_python))


def goal_definition(binding):
    return {"states": ["work", "done"], "terminal_states": ["done"],
        "transitions": [{"state": "work", "action": "left", "next_states": {"done": 1}},
                        {"state": "work", "action": "right", "next_states": {"done": 1}}],
        "goals": [{"id": "first", "description": "Declared first goal", "prior": .4, "rewards": [2, 0]},
                  {"id": "second", "description": "Declared second goal", "prior": .6, "rewards": [0, 2]}],
        "horizon": 1, "discount": .9, "rationality": 1,
        "source_quotes": [binding.model_dump(mode="json")], "owner_approved": True,
        "modeling_assumptions": "Synthetic goals and action noise; no hidden intent or empirical identification."}


def goal_request(ctx, **updates):
    request = {"model_id": str(uuid4()), "model_sha256": "0"*64,
        "observations": [{"episode_id": str(uuid4()), "step": 0, "state": "work", "action": "left",
                          "observed_at": "2024-01-01T00:00:00Z", "evidence": quote(ctx).model_dump(mode="json")}],
        "next_state": "work", "next_step": 0, "owner_confirmed_observations": True}
    return {**request, **updates}


def test_goal_posterior_matches_hand_computed_likelihood_ratio():
    ctx = context()
    model = goal.Define.model_validate(goal_definition(quote(ctx)))
    request = goal.Infer.model_validate(goal_request(ctx))
    result = goal.infer(model, request)
    p = math.exp(2)/(1+math.exp(2))
    posterior = .4*p/(.4*p+.6*(1-p))
    assert result["posterior"][0]["probability"] == pytest.approx(posterior, abs=1e-14)
    assert result["next_action_values"][0]["action"] == "left"
    assert not result["true_personal_intent_established"] and not result["autonomous_action_authorized"]


def test_goal_log_likelihood_preserves_prior_when_both_likelihoods_underflow_as_floats():
    ctx = context(); definition = goal_definition(quote(ctx))
    for hypothesis in definition["goals"]:
        hypothesis["rewards"] = [100, -100]
    definition["rationality"] = 20
    request = goal_request(ctx); request["observations"][0]["action"] = "right"
    result = goal.infer(goal.Define.model_validate(definition), goal.Infer.model_validate(request))
    assert math.exp(-4000) == 0
    assert [x["probability"] for x in result["posterior"]] == pytest.approx([.4, .6], abs=1e-12)
    assert all(math.isfinite(x["log_likelihood"]) for x in result["observation_trace"][0]["likelihoods"])


def trajectory_definition(ctx):
    project_one, project_two = uuid4(), uuid4()
    events = [(project_one, "draft", "2024-01-01"), (project_one, "review", "2024-01-04"),
              (project_one, "done", "2024-01-06"), (project_two, "draft", "2024-01-02")]
    return {"states": ["draft", "review", "done"], "terminal_states": ["done"],
        "events": [{"project_id": str(project), "milestone": state, "observed_at": day+"T00:00:00Z",
                    "evidence": quote(ctx, text=f"Synthetic observed project event {index}.").model_dump(mode="json")}
                   for index, (project, state, day) in enumerate(events)],
        "observed_until": "2024-01-06T00:00:00Z", "transition_pseudocount": .5,
        "rate_prior_shape": 2, "rate_prior_days": 2, "owner_approved": True,
        "assumptions": "Synthetic independent project histories with explicit Gamma-exponential assumptions."}


def test_trajectory_right_censoring_and_survival_conditioning_match_analytic_integrals():
    fitted = trajectories.fit(trajectories.Fit.model_validate(trajectory_definition(context())))
    state = fitted["states"]["draft"]
    assert (state["exits"], state["exposure_days"], state["censored_intervals"]) == (1, 7, 1)
    assert (state["gamma_shape"], state["gamma_rate_days"]) == (3, 9)
    assert state["next_probabilities"] == {"review": .75, "done": .25}
    request = trajectories.Predict(model_id=uuid4(), model_sha256="0"*64, current_state="draft", elapsed_days=3, horizon_days=6)
    result = trajectories.predict(fitted, request)
    # Integral of the Gamma(3,12) rate posterior against exp(-6*rate).
    expected_cdf = 1-(12/(12+6))**3
    assert result["transition_probability_within_horizon"] == pytest.approx(expected_cdf, abs=1e-14)
    assert result["remaining_days"]["mean"] == 6
    assert result["remaining_days"]["median"] == pytest.approx(12*(2**(1/3)-1))
    assert sum(x["probability_within_horizon"] for x in result["next_milestones"]) == pytest.approx(expected_cdf)
    assert not result["calibrated_prediction"]
    terminal = trajectories.predict(fitted, request.model_copy(update={"current_state": "done"}))
    assert terminal["terminal"] and terminal["transition_probability_within_horizon"] == 0


def tournament_definition(ctx):
    def scenario(name, value):
        return {"id": name, "independent_group": name, "environment": {"load": value},
                "evidence": quote(ctx, text=f"Synthetic scenario {name} independently declared.").model_dump(mode="json")}
    return {"parameters": [{"name": "capacity", "minimum": 0, "maximum": 4, "initial": 2}],
        "environment": [{"name": "load", "minimum": 0, "maximum": 8, "initial": 1}],
        "objective": "-(capacity-load)**2", "objective_aggregation": "worst_case",
        "nonnegative_constraints": ["capacity-0.5"],
        "descriptors": [{"name": "capacity_bucket", "expression": "capacity", "minimum": 0, "maximum": 4, "bins": 4}],
        "training_scenarios": [scenario("training_one", 1), scenario("training_two", 2)],
        "holdout_scenarios": [scenario("holdout_one", 3), scenario("holdout_two", 4)],
        "minimum_holdout_objective": -10, "owner_approved": True,
        "modeling_assumptions": "Synthetic bounded objective and declared independent scenario groups."}


def test_tournament_holdout_is_not_a_selection_or_mutation_input_and_scores_match_oracle():
    definition = tournament_definition(context())
    model = tournament.Define.model_validate(definition)
    request = tournament.Search(model_id=uuid4(), model_sha256="0"*64, population=8, generations=3, random_seed=99)
    result = tournament.search(model, request)
    changed = deepcopy(definition)
    changed["holdout_scenarios"][0]["environment"]["load"] = 6
    changed["holdout_scenarios"][1]["environment"]["load"] = 8
    changed["minimum_holdout_objective"] = -1
    other = tournament.search(tournament.Define.model_validate(changed), request)
    assert result["history"] == other["history"]
    assert [{k: v for k, v in row.items() if k != "holdout"} for row in result["elites"]] == [
        {k: v for k, v in row.items() if k != "holdout"} for row in other["elites"]]
    assert result["evaluations"] == 24 and not result["global_optimum_proven"]
    for row in result["elites"]:
        capacity = row["parameters"]["capacity"]
        assert capacity >= .5 and row["training"]["worst_constraint_margin"] == capacity-.5
        assert row["training"]["objective"] == pytest.approx(min(-(capacity-1)**2, -(capacity-2)**2))
        assert row["holdout"]["objective"] == pytest.approx(min(-(capacity-3)**2, -(capacity-4)**2))
    assert not result["holdout_used_for_selection"]


@pytest.mark.asyncio
async def test_replay_record_admission_refuses_unreadable_records_before_publication():
    ctx = context()
    with pytest.raises(ValueError, match="256 KiB"):
        await save_replay_record(ctx, "artifact.model", {"text": "a"*(256*1024)}, [])
    assert not ctx.store.writes


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["artifact", "goal", "trajectory", "tournament"])
async def test_workflow_checked_context_keeps_the_complete_model_request_and_source_bindings(family):
    ctx = context()
    if family == "artifact":
        module, operation = artifact, "artifact.evaluate"
        defined = await artifact.perform(ctx, "artifact.compile", artifact_definition(quote(ctx)))
        request = {"artifact_id": defined["record_id"], "artifact_sha256": defined["artifact_sha256"], "values": {"x": .5}}
        model_key, check = "model", lambda v: len(v["inputs"]) == 2 and v["inputs"][0]["assumption"]
        scope = "artifact_execution"
    elif family == "goal":
        module, operation = goal, "goal.infer"
        defined = await goal.perform(ctx, "goal.define", goal_definition(quote(ctx)))
        request = goal_request(ctx, model_id=defined["record_id"], model_sha256=defined["model_sha256"])
        model_key, check = "model", lambda v: v["transitions"] and v["horizon"] == 1 and v["rationality"] == 1
        scope = "memory"
    elif family == "trajectory":
        module, operation = trajectories, "trajectory.predict"
        defined = await trajectories.perform(ctx, "trajectory.fit", trajectory_definition(ctx))
        request = {"model_id": defined["record_id"], "model_sha256": defined["payload_sha256"], "current_state": "draft"}
        model_key, check = "model", lambda v: v["definition"]["observed_until"] and v["model"]["states"]["draft"]["gamma_shape"] == 3
        scope = "memory"
    else:
        module, operation = tournament, "tournament.search"
        defined = await tournament.perform(ctx, "tournament.define", tournament_definition(ctx))
        request = {"model_id": defined["record_id"], "model_sha256": defined["payload_sha256"], "population": 2, "generations": 1}
        model_key, check = "model", lambda v: v["training_scenarios"] and v["holdout_scenarios"] and v["descriptors"]
        scope = "simulation"
    produced = await module.perform(ctx, operation, request)
    rid = UUID(produced["record_id"])
    result = await module.analysis_context(ctx, rid)
    assert check(result[model_key])
    assert result["request"] and result["source_bindings"]
    assert all(binding["exact_quote_verified"] and not binding["claim_entailment_verified"] for binding in result["source_bindings"])
    ctx.scopes.clear(); ctx.denied.add(scope)
    with pytest.raises(ConsentRequired):
        await module.analysis_context(ctx, rid)
    ctx.denied.clear()
    ctx.store.withdrawn.add(UUID(result["source_bindings"][0]["source_id"]))
    with pytest.raises(RecordUnavailable):
        await module.analysis_context(ctx, rid)


@pytest.mark.asyncio
async def test_large_valid_goal_definition_does_not_publish_a_record_that_cannot_be_replayed():
    ctx = context(); definition = goal_definition(quote(ctx))
    definition["source_quotes"] = [quote(ctx, text=f"{index}:"+"source "*1100).model_dump(mode="json") for index in range(24)]
    goal.Define.model_validate(definition)
    with pytest.raises(ValueError, match="256 KiB"):
        await goal.perform(ctx, "goal.define", definition)
    assert not ctx.store.writes
