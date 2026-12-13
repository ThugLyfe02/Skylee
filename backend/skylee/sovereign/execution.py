"""Owner-scoped executable verification and reviewed artifact workflows.

Formal proofs, synthetic training candidates and simulated probabilities have
different meanings. Records keep their assumptions and verification provenance.
No operation mutates the deployed repository, activates a model, or uses Python
source as a host command.
"""
from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
import os
import random
import re
import statistics
import sys
from typing import Literal
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field, model_validator

from .formal import (Expr, LinearProblem, StrictModel, inspect_expr, rational,
                     render, solve, verify_witness)
from . import sandbox


class FormalRequest(StrictModel):
    problem: LinearProblem
    parents: list[UUID] = Field(default_factory=list, max_length=32)


class Distribution(StrictModel):
    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
    kind: Literal["uniform", "normal", "triangular", "discrete"]
    low: float | None = Field(default=None, ge=-1e12, le=1e12, allow_inf_nan=False)
    high: float | None = Field(default=None, ge=-1e12, le=1e12, allow_inf_nan=False)
    mean: float | None = Field(default=None, ge=-1e12, le=1e12, allow_inf_nan=False)
    sigma: float | None = Field(default=None, gt=0, le=1e12, allow_inf_nan=False)
    mode: float | None = Field(default=None, ge=-1e12, le=1e12, allow_inf_nan=False)
    values: list[float] | None = Field(default=None, min_length=1, max_length=32)
    probabilities: list[float] | None = Field(default=None, min_length=1, max_length=32)

    @model_validator(mode="after")
    def parameters(self):
        fields = {"low", "high", "mean", "sigma", "mode", "values", "probabilities"}
        needed = {"uniform": {"low", "high"}, "normal": {"mean", "sigma"},
                  "triangular": {"low", "high", "mode"}, "discrete": {"values", "probabilities"}}[self.kind]
        if {key for key in fields if getattr(self, key) is not None} != needed:
            raise ValueError("Distribution parameters must exactly match its declared kind")
        if self.kind in {"uniform", "triangular"} and self.low >= self.high:
            raise ValueError("Distribution requires low < high")
        if self.kind == "triangular" and not self.low <= self.mode <= self.high:
            raise ValueError("Triangular mode must lie within the interval")
        if self.kind == "discrete":
            if (len(self.values) != len(self.probabilities)
                    or any(not math.isfinite(v) or abs(v) > 1e12 for v in self.values)
                    or any(not math.isfinite(p) or p < 0 or p > 1 for p in self.probabilities)
                    or not math.isclose(math.fsum(self.probabilities), 1, abs_tol=1e-12, rel_tol=0)):
                raise ValueError("Discrete distribution requires finite values and nonnegative probabilities summing to one")
        return self

    def draw(self, rng: random.Random) -> float:
        if self.kind == "uniform":
            return rng.uniform(self.low, self.high)
        if self.kind == "normal":
            return rng.gauss(self.mean, self.sigma)
        if self.kind == "triangular":
            return rng.triangular(self.low, self.high, self.mode)
        return rng.choices(self.values, weights=self.probabilities, k=1)[0]


class Metric(StrictModel):
    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
    expression: Expr
    event_relation: Literal["le", "ge"]
    event_threshold: float = Field(allow_inf_nan=False, ge=-1e30, le=1e30)


class SimulationRequest(StrictModel):
    seed: int = Field(ge=0, le=2**63 - 1)
    samples: int = Field(default=2000, ge=100, le=20000)
    variables: list[Distribution] = Field(min_length=1, max_length=16)
    metrics: list[Metric] = Field(min_length=1, max_length=8)
    assumptions: str = Field(min_length=10, max_length=4000)
    parents: list[UUID] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def bounded(self):
        names = {v.name for v in self.variables}
        if len(names) != len(self.variables) or len({m.name for m in self.metrics}) != len(self.metrics):
            raise ValueError("Variables and metrics must have unique names")
        nodes = sum(inspect_expr(m.expression, names, 256) for m in self.metrics)
        if self.samples * (nodes + len(self.variables)) > 2000000:
            raise ValueError("Simulation exceeds two million expression/input evaluation steps")
        return self


def numerical(expr: Expr, values: dict[str, float]) -> float:
    if expr.op == "var":
        result = values[expr.name]
    elif expr.op == "const":
        result = float(rational(expr.value))
    else:
        parts = [numerical(p, values) for p in expr.args]
        if expr.op == "add":
            result = math.fsum(parts)
        elif expr.op == "sub":
            result = parts[0] - parts[1]
        elif expr.op == "mul":
            result = math.prod(parts)
        elif expr.op == "div":
            if parts[1] == 0:
                raise ValueError("Simulation encountered division by zero; no samples were silently dropped")
            result = parts[0] / parts[1]
        elif expr.op == "neg":
            result = -parts[0]
        elif expr.op == "abs":
            result = abs(parts[0])
        elif expr.op == "min":
            result = min(parts)
        else:
            result = max(parts)
    if not math.isfinite(result) or abs(result) > 1e100:
        raise ValueError("Simulation produced an unbounded numerical intermediate")
    return result


def quantile(values: list[float], probability: float) -> float:
    index = (len(values) - 1) * min(1, max(0, probability))
    lower, upper = math.floor(index), math.ceil(index)
    return values[lower] + (values[upper] - values[lower]) * (index - lower)


def wilson(successes: int, count: int) -> list[float]:
    z = 1.959963984540054
    p = successes / count
    denominator = 1 + z * z / count
    middle = (p + z * z / (2 * count)) / denominator
    radius = z * math.sqrt(p * (1 - p) / count + z * z / (4 * count * count)) / denominator
    return [max(0, middle - radius), min(1, middle + radius)]


def dkw_band(observations: list[float], probability: float, epsilon: float) -> list[float | None]:
    """Conservative order-statistic inversion of the empirical CDF band."""
    count = len(observations)
    lower = None if probability <= epsilon else observations[max(0, math.floor(count * (probability - epsilon)) - 1)]
    upper = None if probability + epsilon >= 1 else observations[min(count - 1, math.ceil(count * (probability + epsilon)))]
    return [lower, upper]


def simulate(request: SimulationRequest) -> dict:
    rng = random.Random(request.seed)
    values = {m.name: [] for m in request.metrics}
    for _ in range(request.samples):
        sample = {v.name: v.draw(rng) for v in request.variables}
        for metric in request.metrics:
            values[metric.name].append(numerical(metric.expression, sample))
    report = {}
    dkw = math.sqrt(math.log(2 / 0.05) / (2 * request.samples))
    for metric in request.metrics:
        observations = sorted(values[metric.name])
        mean = statistics.fmean(observations)
        standard_error = statistics.stdev(observations) / math.sqrt(request.samples)
        events = sum(v <= metric.event_threshold if metric.event_relation == "le" else v >= metric.event_threshold
                     for v in observations)
        report[metric.name] = {
            "mean": mean, "sample_standard_deviation": statistics.stdev(observations),
            "monte_carlo_standard_error": standard_error,
            "mean_95pct_normal_approximation": [mean - 1.959963984540054 * standard_error,
                                                mean + 1.959963984540054 * standard_error],
            "quantiles": {str(p): quantile(observations, p) for p in (0.05, 0.5, 0.95)},
            "quantile_95pct_dkw_bands": {str(p): dkw_band(observations, p, dkw)
                                         for p in (0.05, 0.5, 0.95)},
            "event": {"relation": metric.event_relation, "threshold": metric.event_threshold,
                      "count": events, "probability": events / request.samples,
                      "wilson_95pct_interval": wilson(events, request.samples)},
        }
    return {"algorithm": "independent-input-monte-carlo-v1", "seed": request.seed,
            "samples": request.samples, "python": sys.version.split()[0], "metrics": report,
            "specification_sha256": sandbox.digest(request.model_dump(mode="json")),
            "assumptions": request.assumptions,
            "quantile_open_bounds": "A null lower/upper band endpoint means negative/positive infinity",
            "scope": "Independent caller-specified input distributions; uncertainty intervals describe sampling error conditional on this model, not model error, causal identification, or real-world prediction"}


class ArtifactRequest(StrictModel):
    execution: sandbox.SandboxRequest
    parents: list[UUID] = Field(default_factory=list, max_length=32)


class ToolProposal(StrictModel):
    execution_id: UUID
    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
    purpose: str = Field(min_length=10, max_length=2000)


class ToolRelease(StrictModel):
    candidate_id: UUID
    candidate_sha256: str = Field(pattern=sandbox.DIGEST)
    reviewer_id: UUID
    independent_suite_sha256: str = Field(pattern=sandbox.DIGEST)
    independent_run_id: UUID
    independent_run_sha256: str = Field(pattern=sandbox.DIGEST)
    independent_passed: Literal[True]
    security_checks_passed: Literal[True]
    expires_at: datetime
    key_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    signature_base64: str = Field(max_length=128)

    @model_validator(mode="after")
    def expiry(self):
        if self.expires_at.tzinfo is None:
            raise ValueError("Approval expiry requires a timezone")
        return self


class ToolRun(StrictModel):
    approval_id: UUID
    inputs: dict[str, str] = Field(default_factory=dict, max_length=64)
    limits: sandbox.SandboxLimits = Field(default_factory=sandbox.SandboxLimits)
    parents: list[UUID] = Field(default_factory=list, max_length=32)


def verify_release(release: ToolRelease, candidate: dict, owner: UUID) -> dict:
    if release.reviewer_id == owner:
        raise ValueError("An independent reviewer must sign the tool release")
    now = datetime.now(timezone.utc)
    if not now < release.expires_at or (release.expires_at - now).total_seconds() > 31 * 86400:
        raise ValueError("Tool approval is expired or exceeds 31 days")
    if sandbox.digest(candidate) != release.candidate_sha256:
        raise ValueError("Candidate digest differs from the signed release")
    if release.independent_suite_sha256 == candidate["submitted_test_suite_sha256"]:
        raise ValueError("Independent holdout must differ from the proposal's test suite")
    keys = json.loads(os.environ.get("SKYLEE_TOOL_REVIEW_KEYS_JSON", "{}"))
    entry = keys.get(release.key_id)
    if not isinstance(entry, dict) or entry.get("reviewer_id") != str(release.reviewer_id):
        raise ValueError("Reviewer identity/key is not in the operator-approved trust registry")
    signed = release.model_dump(mode="json", exclude={"signature_base64"})
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["public_key_base64"], validate=True))
    public.verify(base64.b64decode(release.signature_base64, validate=True),
                  b"skylee-tool-release-v1\x00" + sandbox.canonical(signed))
    return signed


class SelfPlayRequest(StrictModel):
    seed: int = Field(ge=0, le=2**63 - 1)
    count: int = Field(default=32, ge=1, le=256)


def selfplay(request: SelfPlayRequest) -> dict:
    """Generate/verifiably falsify bounded rational tasks, without an LLM judge."""
    rng = random.Random(request.seed)
    examples = []
    for index in range(request.count):
        target = Fraction(rng.randint(-1000, 1000), rng.randint(1, 31))
        coefficient = rng.choice([i for i in range(-12, 13) if i])
        offset = rng.randint(-100, 100)
        problem = {"variables": ["x"], "constraints": [{"id": "equation", "relation": "eq",
            "left": {"op": "add", "args": [{"op": "mul", "args": [
                {"op": "const", "value": str(coefficient)}, {"op": "var", "name": "x"}]},
                {"op": "const", "value": str(offset)}]},
            "right": {"op": "const", "value": render(coefficient * target + offset)}}]}
        if index % 3 == 0:
            problem["constraints"].append({"id": "incompatible_bound", "relation": "le",
                "left": {"op": "var", "name": "x"},
                "right": {"op": "const", "value": render(target - 1)}})
        model = LinearProblem.model_validate(problem)
        chosen = solve(model)
        wrong = {"x": render(target + Fraction(rng.randint(1, 9), rng.randint(1, 9)))}
        if verify_witness(model, wrong):
            raise ArithmeticError("Adversary failed to produce a falsified witness")
        examples.append({"id": f"linear-{index:04d}", "prompt": problem,
                         "chosen": chosen, "rejected": {"status": "sat", "witness": wrong},
                         "verification": {"chosen_certificate_verified": True,
                                          "rejected_witness_falsified": True}})
    return {"generator": "seeded-rational-linear-v1", "verifier": "exact-rational-fourier-motzkin-v1",
            "seed": request.seed, "examples": examples, "examples_sha256": sandbox.digest(examples),
            "status": "verified_synthetic_candidate", "activation": "none",
            "scope": "Mathematical correctness examples within this DSL; not human preferences, domain expertise, or evidence of model improvement"}


class MutationRequest(StrictModel):
    base_sha256: str = Field(pattern=sandbox.DIGEST)
    base_revision: str = Field(min_length=1, max_length=128)
    files: dict[str, str] = Field(min_length=1, max_length=32)
    unified_diff: str = Field(min_length=1, max_length=262144)
    verification_tests: dict[str, str] = Field(min_length=1, max_length=8)
    purpose: str = Field(min_length=10, max_length=2000)
    run_validation: bool = False
    limits: sandbox.SandboxLimits = Field(default_factory=sandbox.SandboxLimits)
    parents: list[UUID] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def bounded(self):
        for name, source in self.files.items():
            sandbox.safe_path(name)
            if not name.endswith(".py"):
                raise ValueError("Mutation laboratory accepts Python source snapshots")
            sandbox.fingerprint(source, allow_empty=True)
        for name, source in self.verification_tests.items():
            sandbox.safe_path(name)
            if "/" in name or not name.startswith("test_") or not name.endswith(".py"):
                raise ValueError("Verification tests must be test_*.py files")
            sandbox.fingerprint(source, allow_empty=True)
        if sum(len(x.encode()) for x in self.files.values()) > 524288:
            raise ValueError("Mutation snapshot exceeds 512 KiB")
        if sum(len(x.encode()) for x in self.verification_tests.values()) > 131072:
            raise ValueError("Mutation verification suite exceeds 128 KiB")
        if sandbox.digest(self.files) != self.base_sha256:
            raise ValueError("Base snapshot digest does not match the supplied files")
        return self


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:[^\r\n]*)\n?$")


def apply_patch_to_snapshot(files: dict[str, str], patch: str) -> dict[str, str]:
    """Apply an exact-context unified diff to an in-memory snapshot only."""
    if "\r" in patch or len(patch.encode()) > 262144:
        raise ValueError("Patch must use LF line endings and fit the byte bound")
    lines = patch.splitlines(keepends=True)
    result = dict(files)
    touched = set()
    index = 0
    while index < len(lines):
        if lines[index].startswith("diff --git ") or lines[index].startswith("index "):
            index += 1
            continue
        if not lines[index].startswith("--- ") or index + 1 >= len(lines) or not lines[index + 1].startswith("+++ "):
            raise ValueError("Only exact-context unified file patches are accepted")
        before = lines[index][4:].rstrip("\n")
        after = lines[index + 1][4:].rstrip("\n")
        if before == "/dev/null":
            name = after[2:] if after.startswith("b/") else ""
            original = ""
            if name in result:
                raise ValueError("Patch addition would overwrite an existing file")
        else:
            name = before[2:] if before.startswith("a/") else ""
            if name not in result or after not in {"b/" + name, "/dev/null"}:
                raise ValueError("Patch references absent source or requests a rename")
            original = result[name]
        sandbox.safe_path(name)
        if not name.endswith(".py") or name in touched or len(touched) >= 16:
            raise ValueError("Patch paths must identify at most 16 distinct Python source files")
        touched.add(name)
        index += 2
        old = original.splitlines(keepends=True)
        output, position, hunks = [], 0, 0
        while index < len(lines) and lines[index].startswith("@@ "):
            match = HUNK.fullmatch(lines[index])
            if not match:
                raise ValueError("Malformed unified hunk header")
            a, ac, b, bc = (int(match.group(1)), int(match.group(2) or "1"),
                            int(match.group(3)), int(match.group(4) or "1"))
            start = a - 1 if ac else a
            if start < position or start > len(old):
                raise ValueError("Hunks overlap or extend beyond the base snapshot")
            output.extend(old[position:start])
            position = start
            if len(output) != (b - 1 if bc else b):
                raise ValueError("New-file hunk position does not match the exact patch")
            index += 1
            consumed, produced = 0, 0
            while consumed < ac or produced < bc:
                if index >= len(lines) or lines[index][:1] not in {" ", "+", "-"}:
                    raise ValueError("Truncated hunk")
                marker, content = lines[index][0], lines[index][1:]
                index += 1
                if index < len(lines) and lines[index].rstrip("\n") == "\\ No newline at end of file":
                    content = content.removesuffix("\n")
                    index += 1
                if marker in {" ", "-"}:
                    if position >= len(old) or old[position] != content:
                        raise ValueError("Patch context differs from the pinned base snapshot")
                    position += 1
                    consumed += 1
                if marker in {" ", "+"}:
                    output.append(content)
                    produced += 1
                if consumed > ac or produced > bc:
                    raise ValueError("Hunk line counts are inconsistent")
            hunks += 1
        if not hunks:
            raise ValueError("A file patch requires at least one complete hunk")
        output.extend(old[position:])
        if after == "/dev/null":
            if output:
                raise ValueError("Deleted file still contains source")
            result.pop(name)
        else:
            source = "".join(output)
            sandbox.fingerprint(source, allow_empty=True)
            result[name] = source
    if not touched or sum(len(x.encode()) for x in result.values()) > 524288 or len(result) > 32:
        raise ValueError("Mutation is empty or exceeds the snapshot bounds")
    return result


MUTATION_RUNNER = '''import sys, unittest
sys.path[:0] = ["/input/data/tree/backend", "/input/data/tree"]
suite = unittest.defaultTestLoader.discover("/input/data/verification_tests")
if suite.countTestCases() < 1:
    raise SystemExit("An actual discovered test suite is required")
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
'''


def mutation_specification(files: dict[str, str], request: MutationRequest) -> sandbox.SandboxRequest:
    inputs = {"tree/" + key: base64.b64encode(value.encode()).decode() for key, value in files.items()}
    inputs.update({"verification_tests/" + key: base64.b64encode(value.encode()).decode()
                   for key, value in request.verification_tests.items()})
    return sandbox.SandboxRequest(program=MUTATION_RUNNER, inputs=inputs, limits=request.limits)


OPERATIONS = {"formal.solve": FormalRequest, "simulation.run": SimulationRequest,
              "artifact.execute": ArtifactRequest, "tool.propose": ToolProposal,
              "tool.approve": ToolRelease, "tool.run": ToolRun,
              "mutation.propose": MutationRequest, "selfplay.generate": SelfPlayRequest}
CONSENTS = {"simulation.run": "simulation", "artifact.execute": "artifact_execution",
            "tool.propose": "artifact_execution", "tool.approve": "artifact_execution",
            "tool.run": "artifact_execution", "mutation.propose": "artifact_execution",
            "selfplay.generate": "training"}


async def perform(ctx, operation: str, payload: dict) -> dict:
    if operation not in OPERATIONS:
        raise ValueError("Unknown execution operation")
    request = OPERATIONS[operation].model_validate(payload)
    if operation in CONSENTS:
        await ctx.require_consent(CONSENTS[operation])
    if operation == "formal.solve":
        result = await asyncio.to_thread(solve, request.problem)
        record = await ctx.store.create("formal_result", {"problem": request.problem.model_dump(), "result": result},
                                        parents=request.parents, metadata={"status": result["status"]})
        return {"record_id": str(record), **result}
    if operation == "simulation.run":
        result = await asyncio.to_thread(simulate, request)
        record = await ctx.store.create("simulation_result", {"specification": request.model_dump(mode="json"), "result": result},
                                        parents=request.parents, metadata={"samples": request.samples})
        return {"record_id": str(record), **result}
    if operation == "artifact.execute":
        result = await sandbox.execute(request.execution)
        record = await ctx.store.create("execution_result", {"request": request.execution.model_dump(mode="json"), "result": result},
                                        parents=request.parents, metadata={"status": result["status"], "runtime": "gvisor-runsc"})
        return {"record_id": str(record), **result}
    if operation == "selfplay.generate":
        result = await asyncio.to_thread(selfplay, request)
        record = await ctx.store.create("selfplay_dataset", result, parents=[], metadata={"count": request.count, "status": "candidate"})
        return {"record_id": str(record), "count": len(result["examples"]), "examples_sha256": result["examples_sha256"],
                "status": result["status"], "activation": "none"}
    if operation == "tool.propose":
        source = await ctx.store.get(request.execution_id, kind="execution_result")
        data = source["payload"]
        spec = sandbox.SandboxRequest.model_validate(data["request"])
        result = sandbox.validate_response(spec, data["result"])
        if result.status != "completed" or not spec.tests or result.test_exit_code != 0:
            raise ValueError("Tool proposal requires a successful isolated execution with submitted tests")
        candidate = {"name": request.name, "purpose": request.purpose, "execution_id": str(request.execution_id),
                     "owner_id": str(ctx.owner), "source": sandbox.fingerprint(spec.program),
                     "submitted_test_suite_sha256": sandbox.digest(spec.manifest()["tests"]),
                     "runtime_sha256": result.runtime_sha256, "image": result.image,
                     "status": "independent_review_required", "activation": "none"}
        record = await ctx.store.create("tool_candidate", candidate, parents=[request.execution_id],
                                        metadata={"status": "candidate", "ast_sha256": candidate["source"]["ast_sha256"]})
        return {"record_id": str(record), "candidate_sha256": sandbox.digest(candidate), **candidate}
    if operation == "tool.approve":
        candidate_record = await ctx.store.get(request.candidate_id, kind="tool_candidate")
        candidate = candidate_record["payload"]
        verify_release(request, candidate, ctx.owner)
        # The separate review workload signs its independent run/suite evidence.
        # An identifier without the authenticated review signature conveys no trust.
        record = await ctx.store.create("tool_approval", request.model_dump(mode="json"), parents=[request.candidate_id],
                                        metadata={"status": "approved", "expires_at": request.expires_at.isoformat()})
        return {"record_id": str(record), "candidate_id": str(request.candidate_id), "status": "approved",
                "expires_at": request.expires_at.isoformat(), "activation": "explicit_tool_run_only"}
    if operation == "tool.run":
        approval = await ctx.store.get(request.approval_id, kind="tool_approval")
        release = ToolRelease.model_validate(approval["payload"])
        candidate = await ctx.store.get(release.candidate_id, kind="tool_candidate")
        verify_release(release, candidate["payload"], ctx.owner)
        original = await ctx.store.get(UUID(candidate["payload"]["execution_id"]), kind="execution_result")
        source = sandbox.SandboxRequest.model_validate(original["payload"]["request"])
        spec = sandbox.SandboxRequest(program=source.program, inputs=request.inputs, limits=request.limits)
        if sandbox.fingerprint(spec.program) != candidate["payload"]["source"]:
            raise ValueError("Approved tool source fingerprint changed")
        if (os.getenv("SKYLEE_SANDBOX_IMAGE") != candidate["payload"]["image"]
                or os.getenv("SKYLEE_RUNSC_SHA256") != candidate["payload"]["runtime_sha256"]):
            raise ValueError("Approved tool requires requalification after runtime changes")
        result = await sandbox.execute(spec)
        if result["image"] != candidate["payload"]["image"] or result["runtime_sha256"] != candidate["payload"]["runtime_sha256"]:
            raise ValueError("Approved tool requires requalification after runtime changes")
        record = await ctx.store.create("execution_result", {"request": spec.model_dump(mode="json"), "result": result,
                                        "approval_id": str(request.approval_id)},
                                        parents=[request.approval_id, *request.parents], metadata={"status": result["status"]})
        return {"record_id": str(record), **result}
    # mutation.propose: apply only to an isolated in-memory snapshot, never this repository.
    patched = await asyncio.to_thread(apply_patch_to_snapshot, request.files, request.unified_diff)
    baseline = mutation_specification(request.files, request)
    candidate_run = mutation_specification(patched, request)
    evidence = {"baseline_request": baseline.model_dump(mode="json"), "candidate_request": candidate_run.model_dump(mode="json"),
                "baseline_manifest_sha256": sandbox.digest(baseline.manifest()),
                "candidate_manifest_sha256": sandbox.digest(candidate_run.manifest()),
                "status": "not_executed"}
    if request.run_validation:
        for label, specification in (("baseline_result", baseline), ("candidate_result", candidate_run)):
            observed = await sandbox.execute(specification)
            observed["artifacts"] = [{key: value for key, value in artifact.items() if key != "content_base64"}
                                     for artifact in observed["artifacts"]]
            evidence[label] = observed
        evidence["status"] = "candidate_tests_passed" if evidence["candidate_result"]["status"] == "completed" else "candidate_tests_failed"
    proposal = {"base_revision": request.base_revision, "base_sha256": request.base_sha256,
                "candidate_sha256": sandbox.digest(patched), "patch": request.unified_diff,
                "patch_sha256": hashlib.sha256(request.unified_diff.encode()).hexdigest(),
                "purpose": request.purpose, "verification_suite_sha256": sandbox.digest(request.verification_tests),
                "evidence": evidence, "status": "independent_review_required", "activation": "none",
                "scope": "Caller-supplied tests are reproducible evidence, not an independent release qualification"}
    record = await ctx.store.create("mutation_candidate", proposal, parents=request.parents,
                                    metadata={"status": "candidate", "validation": evidence["status"]})
    return {"record_id": str(record), "base_sha256": request.base_sha256, "candidate_sha256": proposal["candidate_sha256"],
            "patch_sha256": proposal["patch_sha256"], "validation": evidence["status"], "activation": "none"}
