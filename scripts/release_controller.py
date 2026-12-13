#!/usr/bin/env python3
"""Policy-pinned, independently CI-authorized Kubernetes blue/green release.

Plan is the default. --apply is an explicit unattended-capable deployment action.
The controller accepts no shell command, patch, URL or namespace from a model.
Its Kubernetes credential and independent signing trust root belong outside the
inference, mutation and training environments.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import signal
import ssl
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

LABEL = "skylee.io/release"
ANNOTATION = "skylee.io/release-"
GATES = ("correctness", "security", "heldout_regression")
NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SHA = r"^[0-9a-f]{64}$"
IMAGE_SHA = r"^sha256:[0-9a-f]{64}$"


class ReleaseError(RuntimeError):
    pass


class ExpiredEvidence(ReleaseError):
    pass


class ConcurrentRelease(ReleaseError):
    pass


class APIError(ReleaseError):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Kubernetes API rejected operation (HTTP {status})")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class GatePolicy(Input):
    runner_identity: str = Field(min_length=3, max_length=200)
    suite_sha256: str = Field(pattern=SHA)
    min_tests: int = Field(ge=1, le=1000000)


class Policy(Input):
    schema_version: Literal["skylee.release-policy/v1"]
    api_origin: str
    namespace: str
    service: str
    service_uid: str
    deployment_prefix: str = Field(min_length=1, max_length=30)
    container_name: str
    image_repository: str = Field(min_length=3, max_length=250)
    service_selector: dict[str, str]
    template_sha256: str = Field(pattern=SHA)
    trusted_ci_keys: dict[str, str]
    gates: dict[str, GatePolicy]
    max_replicas: int = Field(default=8, ge=1, le=100)
    maximum_evidence_lifetime_seconds: int = Field(default=3600, ge=60, le=86400)
    rollout_timeout_seconds: int = Field(default=300, ge=10, le=1800)
    postcutover_timeout_seconds: int = Field(default=120, ge=10, le=600)
    stable_seconds: int = Field(default=30, ge=1, le=300)
    rollback_timeout_seconds: int = Field(default=60, ge=10, le=300)
    poll_seconds: float = Field(default=2.0, ge=0.1, le=5.0, allow_inf_nan=False)
    request_timeout_seconds: float = Field(default=10.0, ge=1, le=30, allow_inf_nan=False)

    @model_validator(mode="after")
    def authority_boundaries(self) -> Policy:
        endpoint = urlsplit(self.api_origin)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
                or endpoint.query or endpoint.fragment or endpoint.path not in ("", "/")):
            raise ValueError("Kubernetes API must be a fixed HTTPS origin")
        for value in (self.namespace, self.service, self.deployment_prefix, self.container_name):
            if not NAME.fullmatch(value):
                raise ValueError("invalid fixed Kubernetes resource name")
        UUID(self.service_uid)
        if not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]{1,5})?/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*", self.image_repository):
            raise ValueError("image repository must be an exact registry/repository without tag or URL")
        validate_selector(self.service_selector, include_release=False)
        if not 1 <= len(self.trusted_ci_keys) <= 8 or set(self.gates) != set(GATES):
            raise ValueError("policy requires independent CI keys and all three fixed gates")
        for identity, public in self.trusted_ci_keys.items():
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", identity) or len(base64.b64decode(public, validate=True)) != 32:
                raise ValueError("invalid independent CI Ed25519 public key")
        if len({x.runner_identity for x in self.gates.values()}) != 3:
            raise ValueError("each gate requires its separately identified protected CI job")
        if self.stable_seconds >= self.postcutover_timeout_seconds:
            raise ValueError("stability window must fit within postcutover timeout")
        return self


class ReportReference(Input):
    gate: Literal["correctness", "security", "heldout_regression"]
    report_sha256: str = Field(pattern=SHA)


class Claims(Input):
    schema_version: Literal["skylee.release-evidence/v1"]
    release_id: str
    sequence: int = Field(ge=1, le=2**53 - 1)
    previous_release: str
    policy_sha256: str = Field(pattern=SHA)
    template_sha256: str = Field(pattern=SHA)
    image_digest: str = Field(pattern=IMAGE_SHA)
    source_sha256: str = Field(pattern=SHA)
    issued_at: str
    expires_at: str
    state_compatibility: Literal["backward_compatible"]
    reports: list[ReportReference] = Field(min_length=3, max_length=3)

    @model_validator(mode="after")
    def unique_gates(self) -> Claims:
        UUID(self.release_id)
        if not NAME.fullmatch(self.previous_release) or {x.gate for x in self.reports} != set(GATES):
            raise ValueError("invalid prior release or missing/duplicate CI gates")
        aware_time(self.issued_at)
        aware_time(self.expires_at)
        return self


class Envelope(Input):
    key_id: str = Field(min_length=1, max_length=80)
    claims: Claims
    signature: str = Field(min_length=80, max_length=100)


class GateReport(Input):
    schema_version: Literal["skylee.ci-gate/v1"]
    gate: Literal["correctness", "security", "heldout_regression"]
    runner_identity: str = Field(min_length=3, max_length=200)
    run_id: str
    source_sha256: str = Field(pattern=SHA)
    image_digest: str = Field(pattern=IMAGE_SHA)
    suite_sha256: str = Field(pattern=SHA)
    evaluation: Literal["deterministic_ci", "independent_labeled_holdout"]
    completed_at: str
    passed: StrictBool
    tests_total: int = Field(ge=1, le=1000000)
    tests_failed: int = Field(ge=0, le=1000000)
    tests_skipped: int = Field(ge=0, le=1000000)
    case_regressions: int = Field(ge=0, le=1000000)
    raw_report_sha256: str = Field(pattern=SHA)

    @model_validator(mode="after")
    def report_identity(self) -> GateReport:
        UUID(self.run_id)
        aware_time(self.completed_at)
        return self


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def aware_time(value: str) -> datetime:
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("evidence timestamps require UTC offsets")
    return stamp.astimezone(timezone.utc)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def strict_json(raw: bytes) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON value")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def read_file(path: Path, maximum: int, *, private: bool = False) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum or (private and info.st_mode & 0o077):
            raise ValueError("input must be a bounded regular file; credential files require mode 0600")
        data = bytearray()
        while chunk := os.read(fd, min(65536, maximum + 1 - len(data))):
            data.extend(chunk)
            if len(data) > maximum:
                raise ValueError("input exceeds size limit")
        return bytes(data)
    finally:
        os.close(fd)


def validate_selector(value: dict[str, str], *, include_release: bool) -> None:
    if not isinstance(value, dict) or not 1 <= len(value) <= 9:
        raise ValueError("a bounded explicit Service selector is required")
    if (LABEL in value) != include_release:
        raise ValueError("dedicated release selector is missing or reserved")
    for key, item in value.items():
        if (not isinstance(key, str) or not isinstance(item, str) or len(key) > 253
                or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?", key)
                or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?", item)):
            raise ValueError("invalid fixed label selector")


def verified_inputs(policy_path: Path, policy_sha256: str, template_path: Path,
                    evidence_path: Path, reports_path: Path, *, now: datetime | None = None,
                    allow_expired_recovery: bool = False) -> tuple[Policy, Claims, dict, str]:
    raw_policy = read_file(policy_path, 256000)
    if not re.fullmatch(SHA, policy_sha256) or digest(raw_policy) != policy_sha256:
        raise ValueError("operator policy digest mismatch")
    policy = Policy.model_validate(strict_json(raw_policy))
    raw_template = read_file(template_path, 1024 * 1024)
    if digest(raw_template) != policy.template_sha256:
        raise ValueError("immutable Deployment template digest mismatch")
    template = strict_json(raw_template)
    raw_envelope = strict_json(read_file(evidence_path, 128000))
    envelope = Envelope.model_validate(raw_envelope)
    key = policy.trusted_ci_keys.get(envelope.key_id)
    if key is None:
        raise ValueError("evidence signer is not an independent CI trust root")
    try:
        signature = base64.b64decode(envelope.signature, validate=True)
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True)).verify(signature, canonical(raw_envelope["claims"]))
    except (InvalidSignature, ValueError) as error:
        raise ValueError("invalid CI evidence signature") from error
    claims = envelope.claims
    current = now or utcnow()
    issued, expires = aware_time(claims.issued_at), aware_time(claims.expires_at)
    lifetime = (expires - issued).total_seconds()
    if (claims.policy_sha256 != policy_sha256 or claims.template_sha256 != policy.template_sha256
            or issued.timestamp() > current.timestamp() + 30
            or not 0 < lifetime <= policy.maximum_evidence_lifetime_seconds):
        raise ValueError("evidence is not bound to this policy/template or validity window")
    if current >= expires and not allow_expired_recovery:
        raise ExpiredEvidence("CI evidence expired")
    for reference in claims.reports:
        raw = read_file(reports_path / (reference.gate + ".json"), 1024 * 1024)
        if digest(raw) != reference.report_sha256:
            raise ValueError("independent CI report digest mismatch")
        report = GateReport.model_validate(strict_json(raw))
        required = policy.gates[reference.gate]
        expected_method = "independent_labeled_holdout" if reference.gate == "heldout_regression" else "deterministic_ci"
        if (report.gate != reference.gate or report.runner_identity != required.runner_identity
                or report.source_sha256 != claims.source_sha256 or report.image_digest != claims.image_digest
                or report.suite_sha256 != required.suite_sha256 or report.evaluation != expected_method
                or not report.passed or report.tests_total < required.min_tests
                or report.tests_failed or report.tests_skipped or report.case_regressions
                or aware_time(report.completed_at) > issued
                or (issued - aware_time(report.completed_at)).total_seconds() > policy.maximum_evidence_lifetime_seconds):
            raise ValueError("independent correctness/security/heldout gate did not qualify")
    candidate = candidate_deployment(policy, claims, template, digest(canonical(raw_envelope)))
    return policy, claims, candidate, digest(canonical(raw_envelope))


def candidate_deployment(policy: Policy, claims: Claims, template: dict, evidence_sha256: str) -> dict:
    value = copy.deepcopy(template)
    if (value.get("apiVersion") != "apps/v1" or value.get("kind") != "Deployment"
            or set(value) - {"apiVersion", "kind", "metadata", "spec"}):
        raise ValueError("immutable template must be an apps/v1 Deployment without status")
    metadata, spec = value.setdefault("metadata", {}), value.get("spec", {})
    if set(metadata) - {"name", "namespace", "labels", "annotations"}:
        raise ValueError("template cannot carry server identity or owner references")
    if metadata.get("namespace", policy.namespace) != policy.namespace or spec.get("paused", False):
        raise ValueError("template must target the approved namespace and an active rollout")
    replicas = spec.get("replicas")
    if type(replicas) is not int or not 1 <= replicas <= policy.max_replicas:
        raise ValueError("template requires a bounded explicit replica count")
    pod = spec.get("template", {})
    pod_spec = pod.get("spec", {})
    containers = pod_spec.get("containers", [])
    if len(containers) != 1 or containers[0].get("name") != policy.container_name:
        raise ValueError("template must contain exactly the approved application container")
    container = containers[0]
    security = container.get("securityContext", {})
    pod_security = pod_spec.get("securityContext", {})
    if (pod_spec.get("automountServiceAccountToken") is not False
            or any(pod_spec.get(x, False) for x in ("hostNetwork", "hostPID", "hostIPC"))
            or pod_spec.get("initContainers") or pod_spec.get("ephemeralContainers")
            or security.get("privileged", False) or security.get("allowPrivilegeEscalation") is not False
            or security.get("readOnlyRootFilesystem") is not True
            or security.get("runAsNonRoot", pod_security.get("runAsNonRoot")) is not True
            or "ALL" not in security.get("capabilities", {}).get("drop", [])
            or security.get("capabilities", {}).get("add")
            or security.get("seccompProfile", pod_security.get("seccompProfile", {})).get("type") != "RuntimeDefault"):
        raise ValueError("release template must enforce restricted application privileges and no cluster token")
    for volume in pod_spec.get("volumes", []):
        if "hostPath" in volume or any("serviceAccountToken" in x for x in volume.get("projected", {}).get("sources", [])):
            raise ValueError("host mounts and projected Kubernetes credentials are forbidden")
    if not container.get("readinessProbe") or not all(container.get("resources", {}).get("limits", {}).get(x) for x in ("cpu", "memory")):
        raise ValueError("template needs an actual readiness probe and CPU/memory limits")
    match = spec.setdefault("selector", {})
    if (set(match) - {"matchLabels"}
            or {k: v for k, v in match.get("matchLabels", {}).items() if k != LABEL} != policy.service_selector):
        raise ValueError("template selector must match the approved application identity")
    release = UUID(claims.release_id).hex
    labels = {**policy.service_selector, LABEL: release}
    match["matchLabels"] = labels
    metadata.update({"name": policy.deployment_prefix + "-" + release, "namespace": policy.namespace})
    metadata["labels"] = {**metadata.get("labels", {}), **labels}
    metadata["annotations"] = {**metadata.get("annotations", {}), ANNOTATION + "evidence": evidence_sha256,
                               ANNOTATION + "source": claims.source_sha256, ANNOTATION + "id": claims.release_id}
    pod.setdefault("metadata", {})["labels"] = {**pod.get("metadata", {}).get("labels", {}), **labels}
    container["image"] = policy.image_repository + "@" + claims.image_digest
    return value


def selector_query(selector: dict) -> str:
    return ",".join(f"{key}={value}" for key, value in sorted(selector.items()))


def subset(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and subset(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(subset(a, b) for a, b in zip(expected, actual))
    return expected == actual


def pod_fidelity(expected: dict, actual: dict, *, scheduled: bool = False) -> bool:
    """Reject execution-bearing admission drift; permit known API defaults only.

    The pinned template may explicitly contain additional Kubernetes fields. A
    new field appearing only in a live object must be a documented default.
    Unknown admission mutations require a new reviewed template/policy.
    """
    def compare(wanted: Any, observed: Any, path: tuple[str, ...]) -> bool:
        if isinstance(wanted, list):
            return (isinstance(observed, list) and len(wanted) == len(observed)
                    and all(compare(a, b, path + ("*",)) for a, b in zip(wanted, observed)))
        if not isinstance(wanted, dict):
            return wanted == observed
        if not isinstance(observed, dict) or any(key not in observed or not compare(value, observed[key], path + (key,))
                                               for key, value in wanted.items()):
            return False
        for key in observed.keys() - wanted.keys():
            value = observed[key]
            defaults: dict[str, Any] = {}
            if not path:
                defaults = {"restartPolicy": "Always", "dnsPolicy": "ClusterFirst", "schedulerName": "default-scheduler",
                            "terminationGracePeriodSeconds": 30, "enableServiceLinks": True,
                            "serviceAccountName": "default", "serviceAccount": wanted.get("serviceAccountName", "default"),
                            "preemptionPolicy": "PreemptLowerPriority", "priority": 0}
                if scheduled and key == "nodeName" and isinstance(value, str) and re.fullmatch(r"[a-z0-9.-]{1,253}", value):
                    continue
                if scheduled and key == "tolerations":
                    expected_tolerations = [
                        {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300},
                        {"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}]
                    if value == expected_tolerations:
                        continue
            elif path == ("containers", "*"):
                defaults = {"imagePullPolicy": "IfNotPresent", "terminationMessagePath": "/dev/termination-log",
                            "terminationMessagePolicy": "File"}
            elif path[-1:] in (("readinessProbe",), ("livenessProbe",), ("startupProbe",)):
                defaults = {"timeoutSeconds": 1, "periodSeconds": 10, "successThreshold": 1, "failureThreshold": 3}
            elif path[-1:] == ("httpGet",):
                defaults = {"scheme": "HTTP"}
            elif path[-1:] == ("fieldRef",):
                defaults = {"apiVersion": "v1"}
            elif path[-2:] == ("ports", "*"):
                defaults = {"protocol": "TCP"}
            elif path[-1:] == ("resources",) and key == "requests" and value == wanted.get("limits"):
                continue
            if key not in defaults or value != defaults[key]:
                return False
        return True
    return compare(expected, actual, ())


class Kubernetes:
    def __init__(self, policy: Policy, token: str, *, ca_file: Path | None = None,
                 transport: httpx.BaseTransport | None = None, clock=time.monotonic):
        if not token or len(token) > 16384 or any(x.isspace() for x in token):
            raise ValueError("invalid Kubernetes bearer token")
        tls = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        self.policy, self.clock, self.deadline = policy, clock, None
        self.http = httpx.Client(base_url=policy.api_origin.rstrip("/"), verify=tls, transport=transport,
                                 headers={"Authorization": "Bearer " + token}, trust_env=False,
                                 follow_redirects=False, timeout=policy.request_timeout_seconds)

    def close(self):
        self.http.close()

    def request(self, method: str, path: str, body: dict | list | None = None,
                *, params: dict | None = None, patch: bool = False) -> dict:
        allowed = (f"/api/v1/namespaces/{self.policy.namespace}/", f"/apis/apps/v1/namespaces/{self.policy.namespace}/",
                   f"/apis/discovery.k8s.io/v1/namespaces/{self.policy.namespace}/")
        if not any(path.startswith(prefix) for prefix in allowed) or ".." in path or "?" in path or "#" in path:
            raise ValueError("request escaped compiled namespace API paths")
        remaining = self.policy.request_timeout_seconds if self.deadline is None else self.deadline - self.clock()
        if remaining <= 0:
            raise ReleaseError("bounded API phase deadline exceeded")
        headers = {"Content-Type": "application/json-patch+json"} if patch else None
        with self.http.stream(method, path, json=body, params=params, headers=headers,
                              timeout=min(self.policy.request_timeout_seconds, remaining)) as response:
            if response.status_code >= 300:
                raise APIError(response.status_code)
            content = bytearray()
            for chunk in response.iter_bytes():
                content.extend(chunk)
                if len(content) > 8 * 1024**2 or (self.deadline is not None and self.clock() >= self.deadline):
                    raise ReleaseError("Kubernetes response exceeded time/size budget")
            return strict_json(bytes(content))

    def items(self, path: str, selector: dict) -> list[dict]:
        response = self.request("GET", path, params={"labelSelector": selector_query(selector), "limit": "500"})
        if response.get("metadata", {}).get("continue") or len(response.get("items", [])) > 500:
            raise ReleaseError("resource list exceeds bounded controller scope")
        return response.get("items", [])


class Controller:
    def __init__(self, policy: Policy, claims: Claims, candidate: dict, evidence_sha256: str,
                 api: Kubernetes, *, clock=time.monotonic, wall=utcnow, sleep=time.sleep):
        self.policy, self.claims, self.candidate, self.evidence_sha256 = policy, claims, candidate, evidence_sha256
        self.api, self.clock, self.wall, self.sleep = api, clock, wall, sleep
        self.release = UUID(claims.release_id).hex
        self.selector = {**policy.service_selector, LABEL: self.release}
        self.previous = {**policy.service_selector, LABEL: claims.previous_release}
        self.service_path = f"/api/v1/namespaces/{policy.namespace}/services/{policy.service}"
        self.deployments_path = f"/apis/apps/v1/namespaces/{policy.namespace}/deployments"
        self.candidate_path = self.deployments_path + "/" + candidate["metadata"]["name"]
        self.events: list[dict] = []
        self.cutover_attempted = False

    def fresh(self):
        if self.wall() >= aware_time(self.claims.expires_at):
            raise ExpiredEvidence("independent CI evidence expired before release completion")

    def service(self) -> dict:
        service = self.api.request("GET", self.service_path)
        metadata = service.get("metadata", {})
        selector = service.get("spec", {}).get("selector", {})
        validate_selector(selector, include_release=True)
        if (metadata.get("uid") != self.policy.service_uid or metadata.get("name") != self.policy.service
                or metadata.get("namespace") != self.policy.namespace or not metadata.get("resourceVersion")
                or {k: v for k, v in selector.items() if k != LABEL} != self.policy.service_selector
                or service.get("spec", {}).get("type") == "ExternalName"):
            raise ReleaseError("Service identity or routing scope changed")
        return service

    def annotations(self, service: dict) -> dict:
        value = service["metadata"].get("annotations", {})
        if not isinstance(value, dict):
            raise ReleaseError("invalid Service annotations")
        return value

    def sequence(self, service: dict) -> int:
        value = self.annotations(service).get(ANNOTATION + "sequence", "0")
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,16}", value):
            raise ReleaseError("invalid release sequence")
        return int(value)

    def owned(self, service: dict) -> bool:
        marks = self.annotations(service)
        return (marks.get(ANNOTATION + "id") == self.claims.release_id
                and marks.get(ANNOTATION + "evidence") == self.evidence_sha256
                and self.sequence(service) == self.claims.sequence)

    def patch_service(self, service: dict, selector: dict, state: str) -> dict:
        marks = {**self.annotations(service), ANNOTATION + "id": self.claims.release_id,
                 ANNOTATION + "sequence": str(self.claims.sequence), ANNOTATION + "evidence": self.evidence_sha256,
                 ANNOTATION + "previous-selector": canonical(self.previous).decode(), ANNOTATION + "state": state,
                 ANNOTATION + "deadline": self.claims.expires_at}
        patch = [{"op": "test", "path": "/metadata/uid", "value": self.policy.service_uid},
                 {"op": "test", "path": "/metadata/resourceVersion", "value": service["metadata"]["resourceVersion"]},
                 {"op": "test", "path": "/spec/selector", "value": service["spec"]["selector"]},
                 {"op": "add", "path": "/metadata/annotations", "value": marks},
                 {"op": "replace", "path": "/spec/selector", "value": selector}]
        return self.api.request("PATCH", self.service_path, patch, patch=True)

    def candidate_identity(self, value: dict) -> None:
        if (not value.get("metadata", {}).get("uid")
                or not subset(self.candidate["metadata"]["labels"], value.get("metadata", {}).get("labels", {}))
                or not subset(self.candidate["metadata"]["annotations"], value.get("metadata", {}).get("annotations", {}))
                or not subset(self.candidate["spec"], value.get("spec", {}))
                or self.candidate["spec"]["template"].get("metadata", {}).get("annotations", {})
                   != value.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
                or not pod_fidelity(self.candidate["spec"]["template"]["spec"], value.get("spec", {}).get("template", {}).get("spec", {}))):
            raise ReleaseError("candidate Deployment differs from the signed immutable plan")

    def deployment_ready(self, deployment: dict) -> bool:
        spec, status = deployment.get("spec", {}), deployment.get("status", {})
        if any(x.get("type") == "Progressing" and x.get("status") == "False" for x in status.get("conditions", [])):
            raise ReleaseError("Deployment progress failed")
        replicas = spec.get("replicas", 0)
        return (type(replicas) is int and replicas >= 1
                and status.get("observedGeneration", 0) >= deployment.get("metadata", {}).get("generation", 1)
                and all(status.get(key, 0) >= replicas for key in ("updatedReplicas", "readyReplicas", "availableReplicas"))
                and status.get("unavailableReplicas", 0) == 0)

    def target_ready(self, selector: dict, *, endpoints: bool) -> bool:
        deployments = self.api.items(self.deployments_path, selector)
        if len(deployments) != 1:
            raise ReleaseError("release selector must identify exactly one Deployment")
        deployment = deployments[0]
        if selector == self.selector:
            self.candidate_identity(deployment)
        if not self.deployment_ready(deployment):
            return False
        uid = deployment["metadata"]["uid"]
        replica_sets = self.api.items(f"/apis/apps/v1/namespaces/{self.policy.namespace}/replicasets", selector)
        owned_sets = {r["metadata"]["uid"] for r in replica_sets if any(
            owner.get("kind") == "Deployment" and owner.get("uid") == uid and owner.get("controller") is True
            for owner in r.get("metadata", {}).get("ownerReferences", []))}
        pods = self.api.items(f"/api/v1/namespaces/{self.policy.namespace}/pods", selector)
        ready_uids = set()
        for pod in pods:
            metadata, spec, status = pod.get("metadata", {}), pod.get("spec", {}), pod.get("status", {})
            if metadata.get("deletionTimestamp"):
                continue
            if not any(x.get("kind") == "ReplicaSet" and x.get("uid") in owned_sets and x.get("controller") is True
                       for x in metadata.get("ownerReferences", [])):
                raise ReleaseError("Service selector matched a Pod outside the approved Deployment")
            if selector == self.selector:
                images = {x["name"]: x.get("image") for x in spec.get("containers", [])}
                if images.get(self.policy.container_name) != self.policy.image_repository + "@" + self.claims.image_digest:
                    raise ReleaseError("candidate Pod image differs from approved digest")
                if not pod_fidelity(self.candidate["spec"]["template"]["spec"], spec, scheduled=True):
                    raise ReleaseError("candidate Pod execution fields differ from the approved template")
                if metadata.get("annotations", {}) != self.candidate["spec"]["template"].get("metadata", {}).get("annotations", {}):
                    raise ReleaseError("candidate Pod annotations differ from the approved template")
            if (status.get("phase") == "Running" and any(x.get("type") == "Ready" and x.get("status") == "True"
                                                        for x in status.get("conditions", []))):
                ready_uids.add(metadata["uid"])
        if len(ready_uids) < deployment["spec"]["replicas"]:
            return False
        if not endpoints:
            return True
        slices = self.api.items(f"/apis/discovery.k8s.io/v1/namespaces/{self.policy.namespace}/endpointslices",
                                {"kubernetes.io/service-name": self.policy.service})
        routed = set()
        for entry in slices:
            if not any(x.get("kind") == "Service" and x.get("uid") == self.policy.service_uid
                       for x in entry.get("metadata", {}).get("ownerReferences", [])):
                raise ReleaseError("EndpointSlice does not belong to the pinned Service")
            for endpoint in entry.get("endpoints", []):
                conditions = endpoint.get("conditions", {})
                if conditions.get("ready") is not True or conditions.get("terminating", False):
                    continue
                target = endpoint.get("targetRef", {})
                if (target.get("kind") != "Pod" or target.get("namespace") != self.policy.namespace
                        or target.get("uid") not in ready_uids or not endpoint.get("addresses")
                        or conditions.get("serving") is False):
                    return False
                routed.add(target["uid"])
        return len(routed) >= deployment["spec"]["replicas"]

    def wait_ready(self, selector: dict, *, timeout: float, endpoints: bool, stable: float = 0,
                   verify_route: bool = False, freshness: bool = False):
        previous_deadline = self.api.deadline
        deadline, stable_since = self.clock() + timeout, None
        if previous_deadline is not None:
            deadline = min(deadline, previous_deadline)
        self.api.deadline = deadline
        try:
            while self.clock() < deadline:
                if freshness:
                    self.fresh()
                if verify_route:
                    service = self.service()
                    if not self.owned(service) or service["spec"]["selector"] != selector:
                        raise ConcurrentRelease("Service routing changed during verification")
                healthy = self.target_ready(selector, endpoints=endpoints)
                if healthy:
                    stable_since = self.clock() if stable_since is None else stable_since
                    if self.clock() - stable_since >= stable:
                        return
                else:
                    stable_since = None
                self.sleep(min(self.policy.poll_seconds, max(0, deadline - self.clock())))
            raise ReleaseError("readiness did not stabilize before the bounded deadline")
        finally:
            self.api.deadline = previous_deadline

    def rollback(self) -> dict:
        """Rollback only this transaction; a later release is never overwritten."""
        self.api.deadline = self.clock() + self.policy.rollback_timeout_seconds
        try:
            for _ in range(4):
                service = self.service()
                selector = service["spec"]["selector"]
                if self.owned(service) and selector in (self.selector, self.previous):
                    state = "rolled_back"
                elif (selector == self.previous and self.sequence(service) == self.claims.sequence - 1
                      and self.annotations(service).get(ANNOTATION + "state") != "verifying"):
                    # A response-lost cutover could still be in flight. Updating
                    # resourceVersion here fences its old JSON-Patch precondition.
                    state = "aborted"
                else:
                    return {"status": "rollback_refused_concurrent_change", "confirmed": False}
                try:
                    self.patch_service(service, self.previous, state)
                    check = self.service()
                    if not self.owned(check) or check["spec"]["selector"] != self.previous:
                        return {"status": "rollback_unconfirmed", "confirmed": False}
                    self.wait_ready(self.previous, timeout=self.policy.rollback_timeout_seconds, endpoints=True)
                    check = self.service()
                    if not self.owned(check) or check["spec"]["selector"] != self.previous:
                        return {"status": "rollback_refused_concurrent_change", "confirmed": False}
                    return {"status": "rolled_back" if state == "rolled_back" else "aborted_before_cutover", "confirmed": True}
                except APIError as error:
                    if error.status not in (409, 422) and error.status < 500:
                        raise
                except httpx.TransportError:
                    # Resolve an ambiguous rollback by reading our marker again.
                    continue
            return {"status": "rollback_unconfirmed", "confirmed": False}
        except (Exception, KeyboardInterrupt) as error:
            return {"status": "rollback_unconfirmed", "confirmed": False, "error_code": type(error).__name__}
        finally:
            self.api.deadline = None

    def run(self) -> dict:
        try:
            service = self.service()
            marks = self.annotations(service)
            if self.owned(service):
                if service["spec"]["selector"] == self.selector and marks.get(ANNOTATION + "state") == "active":
                    return {"status": "already_active", "applied": False, "events": self.events}
                if service["spec"]["selector"] == self.previous and marks.get(ANNOTATION + "state") in ("rolled_back", "aborted"):
                    return {"status": "already_rolled_back", "applied": False, "events": self.events}
                if service["spec"]["selector"] != self.selector or marks.get(ANNOTATION + "state") != "verifying":
                    raise ConcurrentRelease("owned release marker has inconsistent state")
                self.cutover_attempted = True
                self.events.append({"stage": "resumed_verification"})
            else:
                self.fresh()
                if (service["spec"]["selector"] != self.previous or self.sequence(service) != self.claims.sequence - 1
                        or marks.get(ANNOTATION + "state") == "verifying"):
                    raise ConcurrentRelease("signed baseline or monotonic sequence does not match Service")
                self.wait_ready(self.previous, timeout=self.policy.rollout_timeout_seconds, endpoints=True)
                self.fresh()
                try:
                    created = self.api.request("POST", self.deployments_path, self.candidate)
                except APIError as error:
                    if error.status != 409:
                        raise
                    created = self.api.request("GET", self.candidate_path)
                except httpx.TransportError:
                    # Creation is keyed by immutable release UUID, never repeated under a new name.
                    created = self.api.request("GET", self.candidate_path)
                self.candidate_identity(created)
                self.events.append({"stage": "candidate_created_or_reconciled", "deployment": self.candidate["metadata"]["name"]})
                self.wait_ready(self.selector, timeout=self.policy.rollout_timeout_seconds, endpoints=False, freshness=True)
                service = self.service()
                self.fresh()
                if (service["spec"]["selector"] != self.previous or self.sequence(service) != self.claims.sequence - 1
                        or self.annotations(service).get(ANNOTATION + "state") == "verifying"):
                    raise ConcurrentRelease("Service changed before cutover")
                self.cutover_attempted = True
                try:
                    self.patch_service(service, self.selector, "verifying")
                except (APIError, httpx.TransportError):
                    observed = self.service()
                    if not self.owned(observed) or observed["spec"]["selector"] != self.selector:
                        raise
                self.events.append({"stage": "selector_cutover"})
            self.wait_ready(self.selector, timeout=self.policy.postcutover_timeout_seconds, endpoints=True,
                            stable=self.policy.stable_seconds, verify_route=True, freshness=True)
            service = self.service()
            self.fresh()
            if not self.owned(service) or service["spec"]["selector"] != self.selector:
                raise ConcurrentRelease("Service changed before successful publication")
            try:
                self.patch_service(service, self.selector, "active")
            except (APIError, httpx.TransportError):
                observed = self.service()
                if (not self.owned(observed) or observed["spec"]["selector"] != self.selector
                        or self.annotations(observed).get(ANNOTATION + "state") != "active"):
                    raise
            self.events.append({"stage": "postcutover_readiness_stable"})
            return {"status": "active", "applied": True, "events": self.events,
                    "previous_deployment_retained": True, "readiness_is_quality_proof": False}
        except (Exception, KeyboardInterrupt) as error:
            result = {"status": "failed_before_cutover", "applied": False,
                      "error_code": type(error).__name__, "events": self.events}
            if self.cutover_attempted:
                recovery = self.rollback()
                result.update({"status": recovery["status"], "rollback": recovery})
            return result


def plan(policy: Policy, claims: Claims, candidate: dict, evidence_sha256: str) -> dict:
    return {"schema_version": "skylee.release-plan/v1", "status": "planned", "apply_requested": False,
            "namespace": policy.namespace, "service": policy.service, "service_uid": policy.service_uid,
            "release_id": claims.release_id, "sequence": claims.sequence, "previous_release": claims.previous_release,
            "image": policy.image_repository + "@" + claims.image_digest, "source_sha256": claims.source_sha256,
            "evidence_sha256": evidence_sha256, "expires_at": claims.expires_at,
            "gates": [x.model_dump() for x in claims.reports], "candidate": candidate,
            "actions": ["check_signed_baseline", "create_candidate", "wait_ready", "compare_and_swap_selector",
                        "verify_endpoint_slices_and_stability", "rollback_owned_selector_on_failure"],
            "cluster_contacted": False, "model_grade_admission": False}


def open_output(path: Path):
    path = path.absolute()
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(descriptor, "w+b")


def write_journal(handle, value: dict):
    data = canonical(value) + b"\n"
    handle.seek(0)
    handle.write(data)
    handle.truncate()
    handle.flush()
    os.fsync(handle.fileno())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--policy-sha256", required=True)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--ca-file", type=Path)
    args = parser.parse_args()
    policy, claims, candidate, evidence_sha = verified_inputs(
        args.policy, args.policy_sha256, args.template, args.evidence, args.reports,
        allow_expired_recovery=args.apply)
    value = plan(policy, claims, candidate, evidence_sha)
    with open_output(args.output) as journal:
        write_journal(journal, value)
        if args.apply:
            if not args.token_file:
                parser.error("--apply requires an independent controller --token-file")
            token = read_file(args.token_file, 16384, private=True).decode().strip()
            api = Kubernetes(policy, token, ca_file=args.ca_file)
            def interrupted(signum, frame):
                raise KeyboardInterrupt("release controller interrupted")
            old_handler = signal.signal(signal.SIGTERM, interrupted)
            try:
                value["apply_requested"] = True
                value["cluster_contacted"] = True
                value["status"] = "applying"
                write_journal(journal, value)
                value["outcome"] = Controller(policy, claims, candidate, evidence_sha, api).run()
                value["status"] = value["outcome"]["status"]
                write_journal(journal, value)
            finally:
                signal.signal(signal.SIGTERM, old_handler)
                api.close()
    print(json.dumps({"status": value["status"], "report": str(args.output.absolute()), "apply_requested": args.apply}))
    return 0 if value["status"] in ("planned", "active", "already_active") else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, ReleaseError) as error:
        # Neither raw reports, Kubernetes error bodies nor bearer tokens enter logs.
        print(json.dumps({"status": "rejected", "error_code": type(error).__name__}))
        raise SystemExit(2)
