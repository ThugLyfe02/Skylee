"""Run: PYTHONPATH=backend python -m unittest discover -s tests -p 'test_sovereign_execution.py' -v"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import difflib
from fractions import Fraction
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from skylee.sovereign.formal import (CapacityExceeded, Expr, LinearProblem, evaluate, rational,
                                    solve, verify_certificate, verify_witness)
from skylee.sovereign import sandbox
from skylee.sovereign.execution import (MutationRequest, SelfPlayRequest, SimulationRequest, ToolRelease,
                                       apply_patch_to_snapshot, perform, selfplay, simulate, verify_release)


def c(value):
    return {"op": "const", "value": str(value)}


def v(name):
    return {"op": "var", "name": name}


def row(name, left, relation, right):
    return {"id": name, "left": left, "relation": relation, "right": right}


def problem(rows, names=("x",)):
    return LinearProblem.model_validate({"variables": list(names), "constraints": rows})


class FormalTests(unittest.TestCase):
    def test_rational_exact_no_float_rounding(self):
        expression = Expr.model_validate({"op": "add", "args": [c("0.1"), c("0.2")]})
        self.assertEqual(evaluate(expression, {}), Fraction(3, 10))
        with self.assertRaises(ValueError):
            rational("float('nan')")
        with self.assertRaises(ValueError):
            rational("1/0")

    def test_rejects_source_and_unknown_keys(self):
        for payload in ({"op": "exec", "value": "import os"},
                        {"op": "const", "value": "1", "source": "os.system('x')"},
                        {"op": "add", "args": []}, {"op": "var", "name": "__import__"}):
            with self.assertRaises(ValidationError):
                Expr.model_validate(payload)

    def test_sat_reconstruction_and_unused_variable(self):
        p = problem([row("sum", {"op": "add", "args": [v("x"), v("y")]}, "eq", c("3/2")),
                     row("x_min", v("x"), "ge", c("1/2")), row("y_min", v("y"), "ge", c("1/2"))],
                    ("x", "y", "unused"))
        answer = solve(p)
        self.assertEqual(answer["status"], "sat")
        self.assertEqual(answer["witness"]["unused"], "0")
        self.assertTrue(verify_witness(p, answer["witness"]))
        answer["witness"]["x"] = "1000"
        self.assertFalse(verify_witness(p, answer["witness"]))

    def test_unsat_certificate_tamper_and_negative_weight(self):
        p = problem([row("minimum", v("x"), "ge", c("2")), row("maximum", v("x"), "le", c("1"))])
        result = solve(p)
        self.assertEqual(result["status"], "unsat")
        self.assertTrue(verify_certificate(p, result["certificate"]))
        self.assertFalse(verify_certificate(p, {"minimum:ge": "-1", "maximum:le": "1"}))
        self.assertFalse(verify_certificate(p, {"forged:le": "100"}))
        altered = dict(result["certificate"])
        altered[next(iter(altered))] = "2"
        self.assertFalse(verify_certificate(p, altered))

    def test_constant_contradiction_and_one_sided_bound(self):
        self.assertEqual(solve(problem([row("false", c("1"), "le", c("0"))]))["status"], "unsat")
        p = problem([row("minimum", v("x"), "ge", c("11/7"))])
        result = solve(p)
        self.assertTrue(verify_witness(p, result["witness"]))

    def test_rational_proof_intermediates_can_exceed_input_string_length(self):
        big = str(10**80 + 7)
        product = {"op": "mul", "args": [c(big), c(big), c(big), v("x")]}
        p = problem([row("exact", product, "eq", c(1))])
        result = solve(p)
        self.assertGreater(len(result["witness"]["x"]), 100)
        self.assertTrue(verify_witness(p, result["witness"]))

    def test_capacity_is_unknown_not_false_unsat(self):
        p = problem([row("minimum", v("x"), "ge", c("0")), row("maximum", v("x"), "le", c("1"))])
        with self.assertRaises(CapacityExceeded):
            solve(p, max_operations=0)

    def test_rejects_nonlinear_and_undeclared_variables(self):
        p = problem([row("nonlinear", {"op": "mul", "args": [v("x"), v("x")]}, "le", c(1))])
        with self.assertRaises(ValueError):
            solve(p)
        with self.assertRaises(ValidationError):
            problem([row("bad", v("unknown"), "le", c(1))])

    def test_seeded_multivariable_feasibility_properties(self):
        rng = random.Random(20261201)
        for case in range(30):
            target = {name: Fraction(rng.randint(-5, 5), rng.randint(1, 5)) for name in ("x", "y", "z")}
            rows = []
            for i in range(7):
                coefficients = {name: rng.randint(-5, 5) for name in target}
                terms = [{"op": "mul", "args": [c(coefficient), v(name)]}
                         for name, coefficient in coefficients.items()]
                bound = sum((coefficient * target[name] for name, coefficient in coefficients.items()), Fraction(0))
                rows.append(row(f"c{i}", {"op": "add", "args": terms}, "le", c(bound + rng.randint(0, 3))))
            p = problem(rows, tuple(target))
            result = solve(p)
            self.assertEqual(result["status"], "sat", case)
            self.assertTrue(verify_witness(p, result["witness"]), case)
            rows += [row("low", v("x"), "ge", c(target["x"] + 1)),
                     row("high", v("x"), "le", c(target["x"] - 1))]
            p = problem(rows, tuple(target))
            result = solve(p)
            self.assertEqual(result["status"], "unsat", case)
            self.assertTrue(verify_certificate(p, result["certificate"]), case)

    def test_optional_z3_does_not_fabricate_installation(self):
        p = problem([row("exact", v("x"), "eq", c("1/3"))])
        p.check_z3 = True
        result = solve(p)
        self.assertIn(result["z3"]["status"], {"sat", "unavailable", "unknown"})
        if importlib.util.find_spec("z3") is None:
            self.assertEqual(result["z3"]["status"], "unavailable")


def simulation(samples=5000):
    return SimulationRequest.model_validate({"seed": 17, "samples": samples,
        "variables": [{"name": "revenue", "kind": "uniform", "low": 0, "high": 1}],
        "metrics": [{"name": "margin", "expression": v("revenue"), "event_relation": "le", "event_threshold": 0.5}],
        "assumptions": "Independent uniform toy inputs; no empirical forecasting claim."})


class SimulationTests(unittest.TestCase):
    def test_deterministic_mean_and_event_sampling(self):
        first = simulate(simulation())
        self.assertEqual(first, simulate(simulation()))
        metric = first["metrics"]["margin"]
        self.assertAlmostEqual(metric["mean"], 0.5, delta=0.03)
        self.assertLess(metric["event"]["wilson_95pct_interval"][0], 0.5)
        self.assertGreater(metric["event"]["wilson_95pct_interval"][1], 0.5)
        self.assertIn("not model error", first["scope"])

    def test_quantile_band_has_open_tail_with_small_sample(self):
        result = simulate(simulation(100))["metrics"]["margin"]
        self.assertIsNone(result["quantile_95pct_dkw_bands"]["0.05"][0])
        self.assertIsNone(result["quantile_95pct_dkw_bands"]["0.95"][1])

    def test_invalid_distribution_budget_and_zero_division(self):
        request = simulation().model_dump()
        request["variables"] = [{"name": "revenue", "kind": "normal", "mean": 0, "sigma": float("nan")}]
        with self.assertRaises(ValidationError):
            SimulationRequest.model_validate(request)
        request = simulation().model_dump()
        request["metrics"][0]["expression"] = {"op": "div", "args": [v("revenue"), c(0)]}
        with self.assertRaises(ValueError):
            simulate(SimulationRequest.model_validate(request))
        request = simulation().model_dump()
        request["variables"] = [{"name": "revenue", "kind": "discrete", "values": [1, 2], "probabilities": [0.7, 0.7]}]
        with self.assertRaises(ValidationError):
            SimulationRequest.model_validate(request)

    def test_selfplay_verifies_both_chosen_and_falsified_answers(self):
        result = selfplay(SelfPlayRequest(seed=11, count=100))
        self.assertEqual(result, selfplay(SelfPlayRequest(seed=11, count=100)))
        self.assertEqual(len(result["examples"]), 100)
        for item in result["examples"]:
            p = LinearProblem.model_validate(item["prompt"])
            answer = item["chosen"]
            check = verify_certificate(p, answer["certificate"]) if answer["status"] == "unsat" else verify_witness(p, answer["witness"])
            self.assertTrue(check)
            self.assertFalse(verify_witness(p, item["rejected"]["witness"]))
        self.assertEqual(result["activation"], "none")


def response_for(request, **values):
    result = {"request_id": str(request.request_id), "request_sha256": sandbox.digest(request.manifest()),
              "runtime": "gvisor-runsc", "runtime_sha256": "a" * 64,
              "image": "registry.example/skylee@sha256:" + "b" * 64,
              "status": "completed", "exit_code": 0, "test_exit_code": None,
              "stdout": "", "stderr": "", "output_truncated": False, "artifacts": [], "elapsed_ms": 10}
    result.update(values)
    return result


class SandboxContractTests(unittest.IsolatedAsyncioTestCase):
    def test_ast_fingerprint_ignores_layout_but_does_not_claim_safety(self):
        first = sandbox.fingerprint("x = 1 + 2\n")
        second = sandbox.fingerprint("# layout only\nx=1+2\n")
        self.assertEqual(first["ast_sha256"], second["ast_sha256"])
        self.assertNotEqual(first["sha256"], second["sha256"])
        self.assertEqual(sandbox.fingerprint("import os\nos.system('false')\n")["purpose"], "deduplication_only")

    def test_rejects_paths_and_invalid_encoded_inputs(self):
        for path in ("../secrets", "/etc/passwd", "foo/../data", "a//b", ".ssh/key", "a\\b", "./a"):
            with self.assertRaises(ValueError, msg=path):
                sandbox.safe_path(path)
        with self.assertRaises(ValidationError):
            sandbox.SandboxRequest(program="print(1)", inputs={"data.csv": "not-base64"})

    def test_response_binding_artifact_integrity_and_status(self):
        request = sandbox.SandboxRequest(program="print(1)")
        data = b"exact bytes"
        artifact = {"path": "answer.txt", "content_base64": base64.b64encode(data).decode(),
                    "sha256": sandbox.hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        self.assertEqual(sandbox.validate_response(request, response_for(request, artifacts=[artifact])).status, "completed")
        bad = response_for(request, artifacts=[{**artifact, "path": "../escape"}])
        with self.assertRaises(ValueError):
            sandbox.validate_response(request, bad)
        with self.assertRaises(ValueError):
            sandbox.validate_response(request, response_for(request, artifacts=[{**artifact, "sha256": "0" * 64}]))
        with self.assertRaises(ValueError):
            sandbox.validate_response(request, response_for(request, artifacts=[artifact, artifact]))
        with self.assertRaises(ValueError):
            sandbox.validate_response(request, response_for(request, request_sha256="0" * 64))
        with self.assertRaises(ValueError):
            sandbox.validate_response(request, response_for(request, exit_code=1))
        with self.assertRaises(ValueError):
            sandbox.validate_response(request, response_for(request, status="timeout", artifacts=[artifact]))

    async def test_missing_runtime_fails_without_subprocess(self):
        with patch.dict(os.environ, {}, clear=True), patch("asyncio.create_subprocess_exec") as execute_host:
            with self.assertRaises(sandbox.SandboxUnavailable):
                await sandbox.execute(sandbox.SandboxRequest(program="print(1)"))
            execute_host.assert_not_called()

    async def test_broker_builds_only_gvisor_networkless_readonly_run(self):
        path = Path(__file__).resolve().parents[1] / "infra/sandbox/broker.py"
        specification = importlib.util.spec_from_file_location("sandbox_broker_test", path)
        broker = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(broker)
        request = sandbox.SandboxRequest(program="print('never executed by this test')")
        commands = []

        async def fake_command(args, timeout, cap=65536):
            commands.append(args)
            if args[0] == "run":
                self.assertIn("--runtime=runsc", args)
                self.assertIn("--network=none", args)
                self.assertIn("--read-only", args)
                self.assertIn("--log-driver=none", args)
                self.assertNotIn("--privileged", args)
                self.assertEqual(len([arg for arg in args if arg == "--mount"]), 1)
                mount = args[args.index("--mount") + 1]
                self.assertTrue(mount.endswith(",dst=/input,readonly"))
                self.assertNotIn("docker.sock", mount)
                return 0, json.dumps({"status": "completed", "exit_code": 0}).encode(), b""
            return 0, b"", b""

        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"SKYLEE_SANDBOX_SPOOL": folder}), \
                patch.object(broker, "readiness", AsyncMock(return_value=("approved/image@sha256:" + "a" * 64, "b" * 64))), \
                patch.object(broker, "command", fake_command):
            result = await broker.run(request)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(commands[-1][:3], ["rm", "--force", "--volumes"])


class MutationTests(unittest.TestCase):
    def test_patch_exact_snapshot_and_no_host_write(self):
        before = {"calc.py": "def total(a, b):\n    return a - b\n"}
        after = "def total(a, b):\n    return a + b\n"
        diff = "".join(difflib.unified_diff(before["calc.py"].splitlines(True), after.splitlines(True),
                                            fromfile="a/calc.py", tofile="b/calc.py"))
        result = apply_patch_to_snapshot(before, diff)
        self.assertEqual(result["calc.py"], after)
        self.assertIn("a - b", before["calc.py"])
        with self.assertRaises(ValueError):
            apply_patch_to_snapshot({"calc.py": "wrong base\n"}, diff)
        with self.assertRaises(ValueError):
            apply_patch_to_snapshot(before, diff.replace("a/calc.py", "a/../../auth.py"))

    def test_patch_add_delete_and_nonexecuting_ast_validation(self):
        addition = "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+print('candidate only')\n"
        result = apply_patch_to_snapshot({"base.py": "x=1\n"}, addition)
        self.assertEqual(result["new.py"], "print('candidate only')\n")
        deletion = "--- a/new.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-print('candidate only')\n"
        self.assertNotIn("new.py", apply_patch_to_snapshot(result, deletion))
        with self.assertRaises(ValueError):
            apply_patch_to_snapshot({"base.py": "x=1\n"}, addition.replace("print('candidate only')", "if broken"))

    def test_patch_requires_real_snapshot_hash(self):
        with self.assertRaises(ValidationError):
            MutationRequest(base_sha256="0" * 64, base_revision="reviewed-revision",
                            files={"x.py": "x=1\n"}, unified_diff="not a diff", purpose="Reproduce arithmetic bug",
                            verification_tests={"test_x.py": "import unittest\n"})


class ReviewTests(unittest.TestCase):
    def signed(self):
        owner, reviewer = uuid4(), uuid4()
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        candidate = {"submitted_test_suite_sha256": "a" * 64, "owner_id": str(owner)}
        payload = {"candidate_id": str(uuid4()), "candidate_sha256": sandbox.digest(candidate),
                   "reviewer_id": str(reviewer), "independent_suite_sha256": "b" * 64,
                   "independent_run_id": str(uuid4()), "independent_run_sha256": "c" * 64,
                   "independent_passed": True, "security_checks_passed": True,
                   "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(), "key_id": "independent",
                   "signature_base64": ""}
        unsigned = ToolRelease.model_validate(payload).model_dump(mode="json", exclude={"signature_base64"})
        payload["signature_base64"] = base64.b64encode(private.sign(b"skylee-tool-release-v1\x00" + sandbox.canonical(unsigned))).decode()
        keys = {"independent": {"reviewer_id": str(reviewer), "public_key_base64": base64.b64encode(public).decode()}}
        return owner, candidate, payload, keys

    def test_independent_signature_and_tamper_expiry_checks(self):
        owner, candidate, payload, keys = self.signed()
        with patch.dict(os.environ, {"SKYLEE_TOOL_REVIEW_KEYS_JSON": json.dumps(keys)}):
            verify_release(ToolRelease.model_validate(payload), candidate, owner)
            with self.assertRaises(InvalidSignature):
                verify_release(ToolRelease.model_validate({**payload, "independent_run_sha256": "d" * 64}), candidate, owner)
            with self.assertRaises(ValueError):
                verify_release(ToolRelease.model_validate({**payload, "expires_at": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()}), candidate, owner)
            with self.assertRaises(ValueError):
                verify_release(ToolRelease.model_validate(payload), candidate, UUID(payload["reviewer_id"]))
            with self.assertRaises(ValueError):
                verify_release(ToolRelease.model_validate(payload), {**candidate, "changed": True}, owner)

    def test_missing_review_key_fails_closed(self):
        owner, candidate, payload, _ = self.signed()
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                verify_release(ToolRelease.model_validate(payload), candidate, owner)


class OperationTests(unittest.IsolatedAsyncioTestCase):
    async def test_consent_precedes_artifact_execution(self):
        class Context:
            async def require_consent(self, scope):
                raise PermissionError(scope)
        with patch.object(sandbox, "execute", AsyncMock()) as isolated:
            with self.assertRaises(PermissionError):
                await perform(Context(), "artifact.execute", {"execution": {"program": "print(1)"}})
            isolated.assert_not_awaited()

    async def test_formal_record_persists_lineage(self):
        class Store:
            async def create(self, kind, payload, parents, metadata):
                self.record = kind, payload, parents, metadata
                return uuid4()
        class Context:
            store = Store()
        parent = uuid4()
        p = problem([row("one", v("x"), "eq", c(1))])
        result = await perform(Context(), "formal.solve", {"problem": p.model_dump(), "parents": [str(parent)]})
        self.assertEqual(result["status"], "sat")
        self.assertEqual(Context.store.record[2], [parent])


@unittest.skipUnless(os.getenv("SKYLEE_RUN_SANDBOX_TESTS") == "1" and shutil.which("docker") and shutil.which("runsc"),
                     "Real isolation test requires an explicitly enabled dedicated Docker+gVisor execution host")
class RealGvisorTests(unittest.IsolatedAsyncioTestCase):
    async def test_network_and_host_access_denied_and_artifact_captured(self):
        path = Path(__file__).resolve().parents[1] / "infra/sandbox/broker.py"
        specification = importlib.util.spec_from_file_location("real_sandbox_broker", path)
        broker = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(broker)
        program = '''import os, pathlib, socket
assert not pathlib.Path("/var/run/docker.sock").exists()
assert "SKYLEE_SANDBOX_CLIENT_KEY" not in os.environ
try:
    with open("/input/program.py", "w") as f: f.write("tampered")
except OSError:
    pass
else:
    raise AssertionError("input mount is writable")
try:
    socket.create_connection(("198.51.100.1", 443), timeout=0.2)
except OSError:
    pass
else:
    raise AssertionError("network egress was available")
pathlib.Path("/out/proof.txt").write_text("gVisor smoke executed")
'''
        result = await broker.run(sandbox.SandboxRequest(program=program))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["artifacts"][0]["path"], "proof.txt")


if __name__ == "__main__":
    unittest.main()
