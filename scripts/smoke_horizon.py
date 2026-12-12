#!/usr/bin/env python3
"""V6 live-stack smoke over source-bound dialect, governor and spatial workflows.

Requires running API, ingestion and durable workflow workers plus distinct
MEMBER_TOKEN/OTHER_MEMBER_TOKEN identities in one tenant. Use disposable
development identities: the script enables memory/artifact_execution consent
when needed, uploads synthetic data, and deletes its own tasks and source.

No service is substituted. No generative LLM call or external dispatch is made;
normal source ingestion still invokes the stack's actual local document models.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from html.parser import HTMLParser
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4


OPERATIONS = (
    "dialect.fit", "dialect.encode", "dialect.decode",
    "governor.plan", "governor.review", "spatial.compile", "spatial.export",
)
TRAINING = ("Keep exact citations and explicit assumptions. " * 24).strip()
ENCODING = "New synthetic passage: " + ("Keep exact citations and explicit assumptions. " * 14).strip()
OBSERVATION = "Synthetic owner observation: current detail 0.2 and challenge 0.8; desired detail 0.7 and challenge 0.3."
NODE_A = "Synthetic node A represents a reviewed input; its declared risk is 0.2."
NODE_B = "Synthetic node B represents a reviewed output; its declared risk is 0.4."
NODE_C = "Synthetic node C is an isolated reference; its declared risk is 0.0."
EDGE_AB = "Synthetic relation A to B is a declared dependency, not an inferred causal relationship."
SOURCE = "\n\n".join(("V6 synthetic smoke data; no real person or business facts.",
                       TRAINING, ENCODING, OBSERVATION, NODE_A, NODE_B, NODE_C, EDGE_AB)) + "\n"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not forward authentication to an unexpected redirected origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, base, token, other_token, deadline_seconds):
        parsed = urllib.parse.urlsplit(base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("SKYLEE_API must be an HTTP(S) API base URL without credentials, query or fragment")
        self.base = base.rstrip("/")
        self.token = token
        self.other_token = other_token
        self.deadline_seconds = deadline_seconds
        self.opener = urllib.request.build_opener(NoRedirect())
        self.tasks = []

    def request(self, path, body=None, method=None, *, other=False, mime="application/json", headers=None):
        data = json.dumps(body, allow_nan=False).encode() if isinstance(body, dict) else body
        auth = self.other_token if other else self.token
        request = urllib.request.Request(self.base + path, data=data, method=method,
            headers={"Authorization": "Bearer " + auth, "Content-Type": mime, **(headers or {})})
        with self.opener.open(request, timeout=30) as response:
            content = response.read(8 * 1024 * 1024 + 1)
        if len(content) > 8 * 1024 * 1024:
            raise ValueError("API response exceeds smoke reader capacity")
        return json.loads(content)

    def unavailable(self, path, *, other=False):
        try:
            self.request(path, other=other)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return
            raise
        raise AssertionError("Unavailable or cross-owner resource was readable: " + path)

    def job(self, operation, payload):
        body = {"operation": operation, "payload": payload, "idempotency_key": str(uuid4())}
        task_id = self.request("/v1/sovereign/tasks", body, "POST")["task_id"]
        self.tasks.append(task_id)
        same = self.request("/v1/sovereign/tasks", body, "POST")
        require(same["task_id"] == task_id, "Idempotent task submission returned a different task")
        self.unavailable("/v1/sovereign/tasks/" + task_id, other=True)
        deadline = time.monotonic() + self.deadline_seconds
        while time.monotonic() < deadline:
            task = self.request("/v1/sovereign/tasks/" + task_id)
            if task["state"] == "complete":
                result = task["result"]
                record = self.request("/v1/sovereign/records/" + result["record_id"])
                require(record["payload_sha256"] == result["payload_sha256"], "Published record digest differs from the operation result")
                self.unavailable("/v1/sovereign/records/" + result["record_id"], other=True)
                return result
            if task["state"] in {"failed", "cancelled"}:
                raise RuntimeError(f"{operation} task {task_id} ended as {task['state']}; error code {task.get('error_code')}")
            time.sleep(.5)
        raise TimeoutError(f"{operation} task {task_id} exceeded the durable workflow deadline")

    def source(self, raw):
        return self.request("/v1/files", raw, "POST", mime="text/plain",
            headers={"X-Filename": "skylee-v6-smoke.txt"})

    def wait_for_source(self, file_id):
        deadline = time.monotonic() + self.deadline_seconds
        while time.monotonic() < deadline:
            row = next((x for x in self.request("/v1/files")["files"] if x["id"] == file_id), None)
            if row and row["state"] == "ready":
                value = self.request("/v1/sovereign/records/" + file_id)
                self.unavailable("/v1/sovereign/records/" + file_id, other=True)
                return value
            if row and row["state"] == "failed":
                raise RuntimeError("Real ingestion of the synthetic source failed")
            time.sleep(.5)
        raise TimeoutError("Real source ingestion exceeded the deadline")


def quote(source, text):
    parsed = source["payload"]["text"]
    start = parsed.find(text)
    require(start >= 0, "The actual parsed source does not preserve the synthetic test passage")
    return {"source_id": source["id"], "payload_sha256": source["payload_sha256"],
            "pointer": "/text", "start": start, "text": text}


def artifact_bytes(artifact):
    raw = base64.b64decode(artifact["content_base64"], validate=True)
    require(len(raw) == artifact["bytes"], "Artifact size mismatch")
    require(hashlib.sha256(raw).hexdigest() == artifact["sha256"], "Artifact SHA-256 mismatch")
    return raw


def offline_policy(raw):
    class PolicyReader(HTMLParser):
        def __init__(self):
            super().__init__()
            self.policies = []

        def handle_starttag(self, tag, attributes):
            attributes = dict(attributes)
            if tag == "meta" and attributes.get("http-equiv", "").lower() == "content-security-policy":
                self.policies.append(attributes.get("content", ""))

    reader = PolicyReader()
    reader.feed(raw.decode("utf-8"))
    require(len(reader.policies) == 1, "Viewer requires one unambiguous CSP")
    directives = {item.strip() for item in reader.policies[0].split(";")}
    require("connect-src 'none'" in directives, "Offline viewer lost its no-network CSP")


def exercise(client, source):
    fitted = client.job("dialect.fit", {"passages": [quote(source, TRAINING)],
        "assumptions": "Finite synthetic repetition tests the codec only; it is not a claim about document comprehension.",
        "owner_approved": True, "max_entries": 4, "max_candidates": 16, "max_ngram": 5})
    encoded = client.job("dialect.encode", {"dictionary_id": fitted["record_id"],
        "passages": [quote(source, ENCODING)], "measure_local_tokenizer": False})
    packet = base64.b64decode(encoded["result"]["packet_base64"], validate=True)
    costs = encoded["result"]["cost"]
    require(hashlib.sha256(packet).hexdigest() == encoded["result"]["packet_sha256"], "Codec packet digest mismatch")
    require(costs["total_codec_bytes"] == len(packet), "Codec accounting does not include the complete packet")
    require(costs["raw_utf8_bytes"] == len(ENCODING.encode()), "Raw UTF-8 accounting mismatch")
    require(costs["header_bytes"] + costs["dictionary_bytes"] + costs["data_bytes"] == len(packet), "Codec framing accounting mismatch")
    require(encoded["result"]["document_sha256"] == [hashlib.sha256(ENCODING.encode()).hexdigest()], "Reconstructed document commitment mismatch")
    decoded = client.job("dialect.decode", {"packet_id": encoded["record_id"]})
    require(decoded["result"]["documents"] == [ENCODING], "Frozen dictionary round trip changed source text")
    require(decoded["result"]["exact_utf8_reconstruction_verified"] is True, "Codec reconstruction was not checked")

    planned = client.job("governor.plan", {"observed": {"detail": .2, "challenge": .8},
        "target": {"detail": .7, "challenge": .3}, "horizon": 5,
        "observation": quote(source, OBSERVATION), "owner_declared_observations": True,
        "assumptions": "These are explicitly selected synthetic presentation levels and linear dynamics, not measurements of a person's cognition."})
    require(len(planned["result"]["path"]) == 5, "Governor horizon mismatch")
    for step in planned["result"]["path"]:
        require(all(0 <= v <= 1 for v in step["predicted"].values()), "Governor escaped the declared presentation range")
    selected = {"detail": .65, "challenge": .35}
    reviewed = client.job("governor.review", {"plan_id": planned["record_id"],
        "plan_sha256": planned["payload_sha256"], "selected": selected,
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "owner_approved": True, "note": "The synthetic owner explicitly chooses these presentation settings for this smoke test."})
    require(all(reviewed["result"][key] == value for key, value in selected.items()), "Review ignored the owner's selected levels")
    require(reviewed["result"]["automatic_chat_override"] is False, "Review silently installed a chat override")

    compiled = client.job("spatial.compile", {"title": "V6 synthetic source constellation", "nodes": [
        {"key": "A", "label": "Reviewed input", "declared_risk": .2, "evidence": quote(source, NODE_A)},
        {"key": "B", "label": "Reviewed output", "declared_risk": .4, "evidence": quote(source, NODE_B)},
        {"key": "C", "label": "Isolated reference", "declared_risk": 0, "evidence": quote(source, NODE_C)}],
        "edges": [{"source": "A", "target": "B", "relation": "declared_dependency", "weight": 1,
                   "evidence": quote(source, EDGE_AB)}], "iterations": 16, "seed": 41,
        "owner_approved": True, "assumptions": "The graph is synthetic owner-declared structure; layout does not establish semantic distance or causation."})
    require(compiled["result"]["connected_components"] == [["A", "B"], ["C"]], "Declared graph components mismatch")
    require({row["key"]: row["degree"] for row in compiled["result"]["nodes"]} == {"A": 1, "B": 1, "C": 0}, "Declared graph degree mismatch")
    require(all(math.isfinite(row[axis]) for row in compiled["result"]["nodes"] for axis in ("x", "y")), "Nonfinite graph coordinates")
    initial_html = artifact_bytes(compiled["artifacts"][0])
    offline_policy(initial_html)
    exported = client.job("spatial.export", {"graph_id": compiled["record_id"],
        "graph_sha256": compiled["payload_sha256"], "formats": ["html", "svg", "json"]})
    files = {item["path"]: artifact_bytes(item) for item in exported["artifacts"]}
    require(set(files) == {"skylee-spatial.html", "skylee-spatial.svg", "skylee-spatial.json"}, "Spatial export formats mismatch")
    require(files["skylee-spatial.html"] == initial_html, "Deterministic viewer changed during checked export")
    require(json.loads(files["skylee-spatial.json"])["result"] == compiled["result"], "JSON export differs from the checked graph")
    require(exported["result"] == compiled["result"], "Graph replay changed during export")
    return [row["record_id"] for row in (fitted, encoded, decoded, planned, reviewed, compiled, exported)], costs


def run(client):
    owner = client.request("/v1/me")
    other = client.request("/v1/me", other=True)
    require(owner["tenant_id"] == other["tenant_id"] and owner["user_id"] != other["user_id"],
        "The smoke requires distinct disposable owners in the same tenant")
    catalog = client.request("/v1/sovereign/capabilities")
    available = {row["operation"] for row in catalog["operations"]}
    require(catalog["version"] == "6.0" and len(available) >= 191 and set(OPERATIONS) <= available,
        "The running stack does not expose the complete V6 operation registry")
    prior = {row["scope"]: row["enabled"] for row in client.request("/v1/sovereign/consents")["consents"]}
    enabled, file_id = [], None
    try:
        for scope in ("memory", "artifact_execution"):
            if not prior.get(scope):
                client.request("/v1/sovereign/consents/" + scope, {"enabled": True, "acknowledged": True}, "PUT")
                enabled.append(scope)
        uploaded = client.source(SOURCE.encode())
        file_id = uploaded["file_id"]
        require(uploaded["sha256"] == hashlib.sha256(SOURCE.encode()).hexdigest(), "Uploaded file commitment differs from the sent bytes")
        source = client.wait_for_source(file_id)
        records, codec_costs = exercise(client, source)
        deleted_id = file_id
        client.request("/v1/files/" + file_id, method="DELETE")
        file_id = None
        client.unavailable("/v1/sovereign/records/" + deleted_id)
        for record_id in records:
            client.unavailable("/v1/sovereign/records/" + record_id)
        result = {"status": "PASS", "operations_checked": list(OPERATIONS), "families_checked": 3,
            "checks": ["real_source_ingestion", "source_hash_binding", "same_tenant_owner_isolation",
                "durable_worker_completion", "idempotent_submission", "exact_utf8_round_trip",
                "complete_codec_cost", "explicit_owner_review", "graph_components_and_degrees",
                "artifact_commitments", "deterministic_export_replay", "source_deletion_invalidates_descendants"],
            "codec_costs": codec_costs, "generative_inference_calls": 0, "external_dispatch": False,
            "local_ingestion_models_required": True, "services_substituted": False}
    finally:
        # Delete only resources created by this run. Restore only scopes this
        # run enabled; never revoke a consent that was already present.
        original_failure = sys.exc_info()[0] is not None
        failures = []
        cleanup = [("/v1/sovereign/tasks/" + identifier, None, "DELETE") for identifier in reversed(client.tasks)]
        if file_id:
            cleanup.append(("/v1/files/" + file_id, None, "DELETE"))
        cleanup.extend(("/v1/sovereign/consents/" + scope, {"enabled": False, "acknowledged": False}, "PUT") for scope in reversed(enabled))
        for path, body, method in cleanup:
            try:
                client.request(path, body, method)
            except Exception as error:
                failures.append(path + " (" + type(error).__name__ + ")")
        if failures:
            message = "Smoke cleanup requires attention: " + ", ".join(failures)
            if original_failure:
                print(message, file=sys.stderr)
            else:
                raise RuntimeError(message)
    result["cleanup"] = "own_tasks_cancelled; own_source_deleted; newly_enabled_consents_restored"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default=os.getenv("SKYLEE_API", "http://localhost:8000"), help="Running API base URL (default: SKYLEE_API or localhost:8000)")
    parser.add_argument("--deadline-seconds", type=int, default=180, help="Deadline for each ingestion/workflow wait (30..1800)")
    args = parser.parse_args()
    if not 30 <= args.deadline_seconds <= 1800:
        parser.error("--deadline-seconds must be between 30 and 1800")
    token, other = os.getenv("MEMBER_TOKEN"), os.getenv("OTHER_MEMBER_TOKEN")
    if not token or not other:
        parser.error("Set MEMBER_TOKEN and OTHER_MEMBER_TOKEN for two disposable members in the same tenant")
    try:
        result = run(Client(args.api, token, other, args.deadline_seconds))
    except Exception as error:
        print(f"V6 smoke FAILED: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
