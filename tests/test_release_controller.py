"""Kubernetes transport-contract tests. No real cluster or deployment is used."""
from __future__ import annotations

import base64
import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SPEC = importlib.util.spec_from_file_location("skylee_release_controller", Path(__file__).resolve().parents[1] / "scripts" / "release_controller.py")
rc = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rc
SPEC.loader.exec_module(rc)
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


class Clock:
    def __init__(self): self.elapsed = 0.0
    def mono(self): return self.elapsed
    def wall(self): return NOW + timedelta(seconds=self.elapsed)
    def sleep(self, duration): self.elapsed += duration


class Inputs:
    def __init__(self, root):
        self.root = root
        self.key = Ed25519PrivateKey.generate()
        self.template = {
            "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "blue", "namespace": "skylee"},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "skylee"}},
                     "template": {"metadata": {"labels": {"app": "skylee"}}, "spec": {
                         "automountServiceAccountToken": False,
                         "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                         "containers": [{"name": "api", "image": "registry.example/skylee/api@sha256:" + "9" * 64,
                             "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                 "capabilities": {"drop": ["ALL"]}},
                             "resources": {"limits": {"cpu": "1", "memory": "512Mi"}},
                             "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8000}}}]}}}}
        self.write("template.json", self.template)
        self.policy_data = {
            "schema_version": "skylee.release-policy/v1", "api_origin": "https://cluster.example",
            "namespace": "skylee", "service": "skylee-api", "service_uid": str(uuid4()),
            "deployment_prefix": "skylee-api", "container_name": "api", "image_repository": "registry.example/skylee/api",
            "service_selector": {"app": "skylee"}, "template_sha256": rc.digest((root / "template.json").read_bytes()),
            "trusted_ci_keys": {"protected-ci": base64.b64encode(self.key.public_key().public_bytes_raw()).decode()},
            "gates": {gate: {"runner_identity": "protected-" + gate, "suite_sha256": str(i + 1) * 64, "min_tests": 5}
                      for i, gate in enumerate(rc.GATES)},
            "rollout_timeout_seconds": 10, "postcutover_timeout_seconds": 10, "rollback_timeout_seconds": 10,
            "stable_seconds": 1, "poll_seconds": 0.5}
        self.write("policy.json", self.policy_data)
        references = []
        for gate in rc.GATES:
            report = {"schema_version": "skylee.ci-gate/v1", "gate": gate, "runner_identity": "protected-" + gate,
                      "run_id": str(uuid4()), "source_sha256": "b" * 64, "image_digest": "sha256:" + "a" * 64,
                      "suite_sha256": self.policy_data["gates"][gate]["suite_sha256"],
                      "evaluation": "independent_labeled_holdout" if gate == "heldout_regression" else "deterministic_ci",
                      "completed_at": (NOW - timedelta(seconds=10)).isoformat(), "passed": True,
                      "tests_total": 10, "tests_failed": 0, "tests_skipped": 0, "case_regressions": 0,
                      "raw_report_sha256": "c" * 64}
            self.write(gate + ".json", report)
            references.append({"gate": gate, "report_sha256": rc.digest((root / (gate + ".json")).read_bytes())})
        self.claims = {"schema_version": "skylee.release-evidence/v1", "release_id": str(uuid4()), "sequence": 1,
                       "previous_release": "blue", "policy_sha256": self.policy_hash,
                       "template_sha256": self.policy_data["template_sha256"], "image_digest": "sha256:" + "a" * 64,
                       "source_sha256": "b" * 64, "issued_at": NOW.isoformat(),
                       "expires_at": (NOW + timedelta(minutes=30)).isoformat(),
                       "state_compatibility": "backward_compatible", "reports": references}
        self.sign()

    @property
    def policy_hash(self): return rc.digest((self.root / "policy.json").read_bytes())
    def write(self, name, value): (self.root / name).write_bytes(rc.canonical(value))
    def sign(self):
        self.write("evidence.json", {"key_id": "protected-ci", "claims": self.claims,
                                     "signature": base64.b64encode(self.key.sign(rc.canonical(self.claims))).decode()})
    def verify(self, **kwargs):
        return rc.verified_inputs(self.root / "policy.json", self.policy_hash, self.root / "template.json",
                                  self.root / "evidence.json", self.root, now=NOW, **kwargs)


class Cluster:
    """Stateful HTTP fixture checks actual paths, JSON Patch CAS and ownership."""
    def __init__(self, policy, candidate, mode="healthy"):
        self.policy, self.candidate, self.mode = policy, candidate, mode
        self.requests = []
        self.service = {"apiVersion": "v1", "kind": "Service", "metadata": {
            "uid": policy.service_uid, "name": policy.service, "namespace": policy.namespace,
            "resourceVersion": "1", "annotations": {}}, "spec": {"type": "ClusterIP", "selector": {"app": "skylee", rc.LABEL: "blue"}}}
        baseline = copy.deepcopy(candidate)
        baseline["metadata"].update({"name": "skylee-api-blue", "labels": {"app": "skylee", rc.LABEL: "blue"}, "annotations": {}})
        baseline["spec"]["selector"]["matchLabels"][rc.LABEL] = "blue"
        baseline["spec"]["template"]["metadata"]["labels"][rc.LABEL] = "blue"
        self.deployments = {"blue": self.ready(baseline)}
        self.cut = False

    def ready(self, deployment):
        result = copy.deepcopy(deployment)
        result["metadata"].update({"uid": str(uuid4()), "generation": 1, "resourceVersion": "1"})
        result["status"] = {"observedGeneration": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}
        return result

    def result(self, value, status=200): return httpx.Response(status, json=value)

    def __call__(self, request):
        path = request.url.path
        self.requests.append((request.method, path, request.content))
        if request.url.host != "cluster.example" or request.headers.get("authorization") != "Bearer test-controller-token":
            raise AssertionError("credential or origin escaped approved cluster")
        if self.mode == "api_lost" and self.cut:
            raise httpx.ConnectError("test-only API outage", request=request)
        if "/services/" in path:
            if request.method == "GET": return self.result(self.service)
            operations = json.loads(request.content)
            desired_state = operations[3]["value"][rc.ANNOTATION + "state"]
            if self.mode == "cutover_not_applied" and desired_state == "verifying":
                self.mode = "healthy"
                raise httpx.ReadTimeout("test-only lost cutover", request=request)
            if self.mode == "newer_release" and desired_state == "verifying":
                self.service["metadata"]["resourceVersion"] = "20"
                self.service["metadata"]["annotations"] = {rc.ANNOTATION + "sequence": "2", rc.ANNOTATION + "state": "active"}
                self.service["spec"]["selector"][rc.LABEL] = "another-release"
                return self.result({}, 409)
            if operations[0]["value"] != self.service["metadata"]["uid"] or operations[1]["value"] != self.service["metadata"]["resourceVersion"] or operations[2]["value"] != self.service["spec"]["selector"]:
                return self.result({}, 409)
            self.service["metadata"]["annotations"] = operations[3]["value"]
            self.service["spec"]["selector"] = operations[4]["value"]
            self.service["metadata"]["resourceVersion"] = str(int(self.service["metadata"]["resourceVersion"]) + 1)
            if desired_state == "verifying": self.cut = True
            if self.mode == "cutover_response_lost" and desired_state == "verifying":
                self.mode = "healthy"
                raise httpx.ReadTimeout("test-only committed cutover response lost", request=request)
            if self.mode == "same_release_active_race" and desired_state == "active":
                return self.result({}, 409)
            return self.result(self.service)
        query = dict(request.url.params)
        labels = dict(pair.split("=", 1) for pair in query.get("labelSelector", "").split(",") if pair)
        release = labels.get(rc.LABEL)
        if path.endswith("/deployments") and request.method == "POST":
            body = json.loads(request.content)
            release = body["metadata"]["labels"][rc.LABEL]
            created = self.ready(body)
            if self.mode == "adoption_drift":
                created["spec"]["template"]["spec"]["containers"][0]["command"] = ["unexpected-command"]
                self.deployments[release] = created
                return self.result({}, 409)
            if self.mode == "candidate_unready": created["status"]["availableReplicas"] = 0
            self.deployments[release] = created
            return self.result(created, 201)
        if "/deployments/" in path:
            return self.result(next(value for value in self.deployments.values() if value["metadata"]["name"] == path.rsplit("/", 1)[1]))
        deployment = self.deployments.get(release)
        if path.endswith("/deployments"):
            return self.result({"metadata": {}, "items": [deployment] if deployment else []})
        if path.endswith("/replicasets"):
            return self.result({"metadata": {}, "items": [{"metadata": {"uid": "rs-" + release,
                "ownerReferences": [{"kind": "Deployment", "uid": deployment["metadata"]["uid"], "controller": True}]}}]})
        if path.endswith("/pods"):
            spec = copy.deepcopy(deployment["spec"]["template"]["spec"])
            if self.mode == "pod_drift" and release != "blue": spec["hostNetwork"] = True
            return self.result({"metadata": {}, "items": [{"metadata": {"uid": "pod-" + release,
                "ownerReferences": [{"kind": "ReplicaSet", "uid": "rs-" + release, "controller": True}]},
                "spec": spec, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}}]})
        if path.endswith("/endpointslices"):
            selected = self.service["spec"]["selector"][rc.LABEL]
            if self.mode == "postcutover_unready" and selected != "blue": selected = "blue"
            return self.result({"metadata": {}, "items": [{"metadata": {"ownerReferences": [{"kind": "Service", "uid": self.policy.service_uid}]},
                "endpoints": [{"conditions": {"ready": True}, "addresses": ["10.0.0.2"],
                               "targetRef": {"kind": "Pod", "namespace": self.policy.namespace, "uid": "pod-" + selected}}]}]})
        raise AssertionError("unexpected Kubernetes API request")


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.inputs = Inputs(Path(self.temp.name))

    def controller(self, mode="healthy"):
        policy, claims, candidate, evidence_sha = self.inputs.verify()
        clock = Clock()
        cluster = Cluster(policy, candidate, mode)
        api = rc.Kubernetes(policy, "test-controller-token", transport=httpx.MockTransport(cluster), clock=clock.mono)
        self.addCleanup(api.close)
        controller = rc.Controller(policy, claims, candidate, evidence_sha, api, clock=clock.mono, wall=clock.wall, sleep=clock.sleep)
        return controller, cluster, clock

    def test_plan_is_offline_and_contains_only_approved_mutations(self):
        policy, claims, candidate, sha = self.inputs.verify()
        value = rc.plan(policy, claims, candidate, sha)
        self.assertFalse(value["cluster_contacted"])
        self.assertFalse(value["apply_requested"])
        self.assertEqual(candidate["spec"]["template"]["spec"]["containers"][0]["image"], "registry.example/skylee/api@" + claims.image_digest)

    def test_signature_tampering_is_rejected(self):
        envelope = json.loads((self.inputs.root / "evidence.json").read_text())
        envelope["claims"]["source_sha256"] = "d" * 64
        self.inputs.write("evidence.json", envelope)
        with self.assertRaisesRegex(ValueError, "signature"): self.inputs.verify()

    def test_candidate_key_is_not_a_trusted_ci_signer(self):
        other = Ed25519PrivateKey.generate()
        envelope = {"key_id": "protected-ci", "claims": self.inputs.claims,
                    "signature": base64.b64encode(other.sign(rc.canonical(self.inputs.claims))).decode()}
        self.inputs.write("evidence.json", envelope)
        with self.assertRaisesRegex(ValueError, "signature"): self.inputs.verify()

    def test_report_tampering_is_rejected(self):
        (self.inputs.root / "security.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "report digest"): self.inputs.verify()

    def test_signed_failed_gate_is_not_admitted(self):
        value = json.loads((self.inputs.root / "security.json").read_text())
        value["tests_failed"] = 1
        self.inputs.write("security.json", value)
        next(x for x in self.inputs.claims["reports"] if x["gate"] == "security")["report_sha256"] = rc.digest((self.inputs.root / "security.json").read_bytes())
        self.inputs.sign()
        with self.assertRaisesRegex(ValueError, "did not qualify"): self.inputs.verify()

    def test_model_grade_cannot_replace_an_independent_gate(self):
        value = json.loads((self.inputs.root / "heldout_regression.json").read_text())
        value["evaluation"] = "llm_judge"
        self.inputs.write("heldout_regression.json", value)
        next(x for x in self.inputs.claims["reports"] if x["gate"] == "heldout_regression")["report_sha256"] = rc.digest((self.inputs.root / "heldout_regression.json").read_bytes())
        self.inputs.sign()
        with self.assertRaises(ValueError): self.inputs.verify()

    def test_expired_evidence_and_template_drift_rejected(self):
        self.inputs.claims["issued_at"] = (NOW - timedelta(hours=1)).isoformat()
        self.inputs.claims["expires_at"] = (NOW - timedelta(seconds=1)).isoformat()
        self.inputs.sign()
        with self.assertRaises(rc.ExpiredEvidence): self.inputs.verify()
        self.inputs.write("template.json", {})
        with self.assertRaisesRegex(ValueError, "template digest"): self.inputs.verify()

    def test_unknown_model_selected_namespace_and_duplicate_json_rejected(self):
        self.inputs.claims["namespace"] = "kube-system"
        self.inputs.sign()
        with self.assertRaises(ValueError): self.inputs.verify()
        with self.assertRaises(ValueError): rc.strict_json(b'{"a":1,"a":2}')

    def test_healthy_rollout_and_idempotent_reapply(self):
        controller, cluster, _ = self.controller()
        result = controller.run()
        self.assertEqual(result["status"], "active")
        self.assertEqual(cluster.service["spec"]["selector"], controller.selector)
        self.assertIn("blue", cluster.deployments)
        writes = sum(method != "GET" for method, _, _ in cluster.requests)
        self.assertEqual(controller.run()["status"], "already_active")
        self.assertEqual(writes, sum(method != "GET" for method, _, _ in cluster.requests))

    def test_baseline_must_already_use_release_label(self):
        controller, cluster, _ = self.controller()
        del cluster.service["spec"]["selector"][rc.LABEL]
        self.assertEqual(controller.run()["status"], "failed_before_cutover")
        self.assertFalse(any(method != "GET" for method, _, _ in cluster.requests))

    def test_unready_candidate_never_receives_traffic(self):
        controller, cluster, clock = self.controller("candidate_unready")
        self.assertEqual(controller.run()["status"], "failed_before_cutover")
        self.assertEqual(cluster.service["spec"]["selector"], controller.previous)
        self.assertLessEqual(clock.elapsed, controller.policy.rollout_timeout_seconds)

    def test_expiry_during_baseline_wait_prevents_first_mutation(self):
        controller, cluster, clock = self.controller()
        controller.claims = controller.claims.model_copy(update={"expires_at": (NOW + timedelta(seconds=1)).isoformat()})
        original = controller.target_ready
        def delayed(selector, **kwargs):
            result = original(selector, **kwargs)
            clock.sleep(2)
            return result
        controller.target_ready = delayed
        self.assertEqual(controller.run()["status"], "failed_before_cutover")
        self.assertFalse(any(method != "GET" for method, _, _ in cluster.requests))

    def test_crashed_pending_release_resumes_into_rollback_when_expired(self):
        controller, cluster, clock = self.controller()
        cluster.deployments[controller.release] = cluster.ready(controller.candidate)
        controller.patch_service(cluster.service, controller.selector, "verifying")
        clock.sleep(2000)
        result = controller.run()
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["rollback"]["confirmed"])
        self.assertEqual(cluster.service["spec"]["selector"], controller.previous)

    def test_postcutover_endpoint_failure_rolls_back(self):
        controller, cluster, _ = self.controller("postcutover_unready")
        result = controller.run()
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["rollback"]["confirmed"])
        self.assertEqual(cluster.service["spec"]["selector"], controller.previous)
        self.assertEqual(controller.sequence(cluster.service), 1)

    def test_lost_committed_cutover_response_is_reconciled(self):
        controller, _, _ = self.controller("cutover_response_lost")
        self.assertEqual(controller.run()["status"], "active")

    def test_ambiguous_uncommitted_cutover_is_fenced(self):
        controller, cluster, _ = self.controller("cutover_not_applied")
        result = controller.run()
        self.assertEqual(result["status"], "aborted_before_cutover")
        self.assertEqual(controller.sequence(cluster.service), 1)
        self.assertEqual(cluster.service["spec"]["selector"], controller.previous)

    def test_concurrent_newer_release_is_not_rolled_back(self):
        controller, cluster, _ = self.controller("newer_release")
        result = controller.run()
        self.assertEqual(result["status"], "rollback_refused_concurrent_change")
        self.assertEqual(cluster.service["spec"]["selector"][rc.LABEL], "another-release")

    def test_same_release_final_commit_conflict_does_not_rollback(self):
        controller, cluster, _ = self.controller("same_release_active_race")
        self.assertEqual(controller.run()["status"], "active")
        self.assertEqual(cluster.service["spec"]["selector"], controller.selector)

    def test_api_loss_cannot_claim_confirmed_rollback(self):
        controller, _, _ = self.controller("api_lost")
        result = controller.run()
        self.assertEqual(result["status"], "rollback_unconfirmed")
        self.assertFalse(result["rollback"]["confirmed"])

    def test_existing_candidate_and_live_pod_drift_fail_closed(self):
        for mode in ("adoption_drift", "pod_drift"):
            controller, cluster, _ = self.controller(mode)
            self.assertEqual(controller.run()["status"], "failed_before_cutover")
            self.assertEqual(cluster.service["spec"]["selector"], controller.previous)

    def test_privileged_or_cluster_credential_template_is_rejected(self):
        policy, claims, _, sha = self.inputs.verify()
        for addition in ({"hostNetwork": True}, {"automountServiceAccountToken": True},
                         {"initContainers": [{"name": "privileged"}]}):
            template = copy.deepcopy(self.inputs.template)
            template["spec"]["template"]["spec"].update(addition)
            with self.assertRaises(ValueError): rc.candidate_deployment(policy, claims, template, sha)

    def test_ready_predicate_requires_observed_generation(self):
        controller, cluster, _ = self.controller()
        candidate = cluster.ready(controller.candidate)
        candidate["status"]["observedGeneration"] = 0
        self.assertFalse(controller.deployment_ready(candidate))

    def test_api_cannot_follow_redirect_or_escape_namespace(self):
        policy, _, _, _ = self.inputs.verify()
        calls = []
        def redirect(request):
            calls.append(request.url)
            return httpx.Response(307, headers={"Location": "https://unapproved.example/"})
        api = rc.Kubernetes(policy, "token", transport=httpx.MockTransport(redirect))
        self.addCleanup(api.close)
        with self.assertRaises(rc.APIError): api.request("GET", "/api/v1/namespaces/skylee/services/skylee-api")
        self.assertEqual(len(calls), 1)
        with self.assertRaises(ValueError): api.request("GET", "/api/v1/namespaces/kube-system/secrets")

    def test_plan_cli_makes_no_cluster_client(self):
        output = self.inputs.root / "plan.json"
        argv = ["release_controller.py", "--policy", str(self.inputs.root / "policy.json"), "--policy-sha256", self.inputs.policy_hash,
                "--template", str(self.inputs.root / "template.json"), "--evidence", str(self.inputs.root / "evidence.json"),
                "--reports", str(self.inputs.root), "--output", str(output)]
        with patch("sys.argv", argv), patch.object(rc, "utcnow", return_value=NOW), patch.object(rc, "Kubernetes") as kube, patch("builtins.print"):
            self.assertEqual(rc.main(), 0)
            kube.assert_not_called()
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(output.read_text())["status"], "planned")


if __name__ == "__main__":
    unittest.main()
