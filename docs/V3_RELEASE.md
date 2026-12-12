# V3 independent autonomous release controller

`scripts/release_controller.py` completes an optional, unattended deployment path for reviewed code/image candidates. It creates an immutable Kubernetes candidate Deployment, waits for readiness, switches one approved Service selector, verifies stable routing and automatically restores the previous selector when verification fails. A protected CI job can invoke `--apply` under an established operator policy without requesting a human decision for every release.

The inference, mutation and training processes receive **no Kubernetes credential or CI signing key**. A model-generated patch or model judge score cannot directly authorize deployment. The authorization boundary is an independently signed CI evidence bundle tied to the actual source and image digests and the operator's exact deployment policy.

## Separate trust domains

```mermaid
flowchart TD
    A[Mutation or training candidate] --> B[Isolated build]
    B --> C[Protected independent CI gates]
    C --> D[Signed evidence and immutable image]
    P[Operator policy and pinned template] --> R[Independent release controller]
    D --> R
    R --> G[Candidate Deployment]
    G --> V[Replica and Pod readiness]
    V --> S[Service selector cutover]
    S --> H[EndpointSlice stability checks]
    H --> OK[Active release]
    H --> RB[Guarded selector rollback]
```

**Run the controller itself from a separately pinned, operator-owned image or checkout. Never execute the credentialed controller from the candidate source tree.** A candidate that could rewrite its own verifier would bypass the intended separation. Keep the controller binary, policy, immutable template, public-key bundle, CI workflow definitions, confidential holdout suite and private signing key outside mutation/training write access. The repository contains the controller source for review and packaging; shipping that source inside a candidate application image does not authorize using that copy as the release authority.

The independent CI signer attests that its configured runners executed the required gates. The signature authenticates that attestation and the bound artifacts. It is not a mathematical proof that tests were sufficient or that a trusted CI runner cannot be compromised.

## Inputs and immutable authority

The controller requires four operator/CI inputs and an independently supplied policy digest:

| Input | What is checked |
|---|---|
| Operator policy JSON | Its exact file bytes match `--policy-sha256`; allowed HTTPS API origin, namespace, Service name/UID, image repository, application container, selector and budgets are fixed here |
| Deployment template JSON | Exact file SHA-256 equals the digest in policy; only the release name/labels, approved image digest and controller annotations are changed |
| Signed evidence JSON | Ed25519 signature from a policy-approved CI key; exact policy/template/source/image digests, prior release, monotonic sequence and expiration |
| Three local gate reports | Exact file digests match signed evidence; protected runner identity, pinned suite, passing minimum tests, zero failures/skips/case regressions and correct source/image binding |

The evidence contains no URL, namespace, command, Service name or deployment patch. The candidate digest is combined with the single allowed registry/repository from policy. Any unrecognized input field fails schema validation.

All policy and report schemas are available directly from the source, without a cluster connection:

```bash
PYTHONPATH=scripts python - <<'PY'
import json
from release_controller import Policy, Envelope, GateReport
for name, model in [('policy', Policy), ('evidence', Envelope), ('report', GateReport)]:
    print(json.dumps({'name': name, 'schema': model.model_json_schema()}, indent=2))
PY
```

### Policy fields

`schema_version` is `skylee.release-policy/v1`. Required fields are:

- `api_origin`: exact HTTPS origin, with no user information, path, query or fragment.
- `namespace`, `service`, `service_uid`: the existing target Service's identity. Recreating the Service requires a new reviewed policy because its UID changes.
- `deployment_prefix`, `container_name`, `image_repository`: fixed deployment namespace/name scope and exact repository. Images are always addressed by `@sha256:...`.
- `service_selector`: fixed application labels excluding the reserved `skylee.io/release` label.
- `template_sha256`: actual SHA-256 of the immutable JSON template file.
- `trusted_ci_keys`: key identifier to standard-base64 raw 32-byte Ed25519 public key. Private keys are never passed to the controller.
- `gates`: exactly `correctness`, `security` and `heldout_regression`. Each specifies its protected `runner_identity`, independently pinned `suite_sha256` and `min_tests`. Runner identities must be distinct.

Bounded optional settings include maximum replica count, evidence lifetime, rollout timeout, postcutover timeout, stability window, rollback timeout, poll interval and individual request timeout. Defaults are eight replicas, one-hour evidence validity, 300-second rollout phases, 120-second postcutover verification with 30 seconds of stable readiness, a 60-second rollback phase, two-second polling and ten-second HTTP requests. Poll intervals are at most five seconds. An API phase cannot silently extend its deadline when it enters a nested readiness check.

Policy hashes must be supplied by the protected operator/CI configuration, not read from the untrusted candidate. Hashing whatever policy a candidate supplied would provide no authorization boundary.

### Deployment template requirements

The immutable template is an `apps/v1` Deployment with an explicit replica count and a single approved application container. It must provide an actual readiness probe and CPU/memory limits. It requires nonroot execution, read-only root filesystem, disabled privilege escalation, dropped capabilities, runtime-default seccomp and `automountServiceAccountToken=false`. Host networking/PID/IPC, privileged execution, host-path volumes, init/ephemeral containers and projected Kubernetes credentials are rejected.

Application secret references may be part of the reviewed template when the application needs them. The controller's Kubernetes credential must never be mounted into that workload. No candidate-derived command, argument, volume or credential reference is added by the controller.

The Service must already select its baseline release using the fixed application labels **and** `skylee.io/release`. For example, an established baseline can use the release label `blue`. A Service selecting only the application label is rejected because newly created candidate Pods would otherwise receive traffic before approval. Baseline Deployment metadata and Pod labels must both expose the same release selector.

Observed candidate Deployments and Pods are compared with the approved template. Known server defaults are accepted narrowly; added execution fields or unknown admission mutations fail closed. Exact template Pod annotations are also checked. Dynamic CNI annotations, injected sidecars, custom mutation webhooks or additional Kubernetes defaults may therefore require explicitly reviewed compatibility work. Do not remove those checks wholesale to make a cluster pass.

### Evidence and CI reports

The signed envelope has `key_id`, `claims` and `signature`. The signature is standard base64 of the Ed25519 signature over UTF-8 JSON of the **claims object**, serialized with sorted keys, compact separators, `ensure_ascii=false` and nonfinite values forbidden. Duplicate JSON keys are rejected.

Claims use `schema_version="skylee.release-evidence/v1"` and contain:

- A UUID `release_id` and integer `sequence`.
- `previous_release`, which must match the current Service's release selector.
- The exact `policy_sha256`, `template_sha256`, `source_sha256` and `image_digest`.
- Timezone-aware `issued_at` and `expires_at`.
- `state_compatibility="backward_compatible"`, an explicit CI attestation that the release remains compatible with the retained prior version and its state.
- Three report references, each containing its fixed gate name and exact file SHA-256.

Report filenames are compiled into the controller: `correctness.json`, `security.json` and `heldout_regression.json`. They cannot redirect the controller to an arbitrary file or URL. Each report uses `schema_version="skylee.ci-gate/v1"` and includes gate, protected runner identity, UUID run ID, source/image/suite digests, completion time, pass flag, test count, failure/skip/regression counts and the raw underlying test report's digest. The heldout report requires `evaluation="independent_labeled_holdout"`; the other reports require `evaluation="deterministic_ci"`. A model-judge evaluation type is rejected. The controller verifies gate summaries; CI must preserve the underlying reports and enforce that summary generation cannot manufacture passing results.

A protected signing job can produce the envelope using the same canonical bytes. A complete signing primitive is shown below; it belongs in the independent CI environment, never in the mutation sandbox:

```python
import base64, json, os
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

claims = json.loads(Path(os.environ['RELEASE_CLAIMS_FILE']).read_text())
key = load_pem_private_key(Path(os.environ['CI_ED25519_KEY_FILE']).read_bytes(), password=None)
if not isinstance(key, Ed25519PrivateKey):
    raise TypeError('Independent CI requires an Ed25519 key')
canonical = json.dumps(claims, sort_keys=True, ensure_ascii=False,
                       separators=(',', ':'), allow_nan=False).encode()
envelope = {'key_id': os.environ['CI_KEY_ID'], 'claims': claims,
            'signature': base64.b64encode(key.sign(canonical)).decode()}
fd = os.open(os.environ['RELEASE_EVIDENCE_FILE'], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as handle:
    json.dump(envelope, handle, ensure_ascii=False, separators=(',', ':'))
```

The environment paths and key ID refer to real protected CI artifacts. No keys, model revisions or passing report digests are generated on behalf of a production deployment by this repository.

## Plan and unattended apply

Dependencies are Python 3.12+, `httpx`, `cryptography` and Pydantic v2. Resolve them in the independently pinned controller environment. The existing backend environment already uses these libraries; the controller imports no inference or training modules.

The default command verifies local inputs and writes a mode-0600 plan. It does not instantiate a Kubernetes client or contact the cluster:

```bash
python scripts/release_controller.py \
  --policy "$OPERATOR_POLICY" --policy-sha256 "$APPROVED_POLICY_SHA256" \
  --template "$IMMUTABLE_DEPLOYMENT_TEMPLATE" \
  --evidence "$SIGNED_CI_EVIDENCE" --reports "$CI_GATE_REPORT_DIRECTORY" \
  --output "$NEW_RELEASE_PLAN_PATH"
```

The following is the authorized, unattended-capable action. It must execute the independently pinned controller copy:

```bash
python scripts/release_controller.py \
  --policy "$OPERATOR_POLICY" --policy-sha256 "$APPROVED_POLICY_SHA256" \
  --template "$IMMUTABLE_DEPLOYMENT_TEMPLATE" \
  --evidence "$SIGNED_CI_EVIDENCE" --reports "$CI_GATE_REPORT_DIRECTORY" \
  --output "$NEW_RELEASE_RESULT_PATH" --apply \
  --token-file "$CONTROLLER_TOKEN_FILE" --ca-file "$CLUSTER_CA_FILE"
```

The controller credential must be in a bounded regular file with private permissions. Kubernetes projected service-account credentials are commonly symlinked; copy or securely provision the selected short-lived token into a private controller-only regular file if using this CLI. The credential is sent only to the fixed TLS-verified API origin. Redirect following and environment proxy inheritance are disabled. Error output contains error categories rather than Kubernetes response bodies or bearer tokens.

Every output path must be new. The controller reserves its local report before any mutation, persists the plan, then records the final outcome. Full template contents belong in that private report and are not printed to standard output.

## Actual release transaction

1. Validate the pinned Service UID, exact selector shape, signed prior release and next monotonic sequence.
2. Confirm baseline Deployment/Pods and current Service EndpointSlices are healthy.
3. Recheck evidence freshness before creating the candidate. Create it under a UUID-derived deterministic name. A duplicate-name response is reconciled only if the existing object matches the approved candidate.
4. Wait for the Deployment controller's observed generation and updated/ready/available replicas. Verify each selected Pod belongs through its ReplicaSet to that Deployment, uses the approved image, satisfies template constraints and is ready.
5. Recheck evidence freshness and baseline state. Apply one JSON Patch testing Service UID, `resourceVersion` and the old selector before replacing the selector. Store the transaction ID, evidence hash, sequence, previous selector, deadline and `verifying` state in Service annotations.
6. Check the selected Deployment and Pods throughout the stability window. Ready EndpointSlice entries must belong to the pinned Service and resolve exclusively to ready Pods of the selected release. A healthy Deployment with stale endpoints is insufficient.
7. Mark the exactly owned transaction `active`. A conflicted or lost final response is reconciled against an already-active matching transaction rather than incorrectly rolling it back.

Old Deployments remain running. This permits rollback and avoids terminating existing SSE connections simply because the Service selector changed. Namespace quota and a separately governed drain/retention cleanup process are required; the controller does not guess when old sessions can be killed. Selector changes are not proof of zero interruption for every connection or network implementation.

## Rollback, races and recovery

On a failure after cutover was attempted, the controller rereads the Service and restores the signed previous selector only while the transaction is still owned by the same release/evidence/sequence. A newer release is not overwritten. Rollback uses fresh UID/resourceVersion/selector tests, then verifies the previous endpoints and rechecks ownership before reporting success.

A lost cutover response is ambiguous. If the candidate selector and transaction marker are present, verification continues. If the old selector is still present, a guarded recovery write changes its resource version and consumes the failed sequence; that fences a delayed original patch from committing against its old version. A new signed release must use the next sequence. API loss yields `rollback_unconfirmed`, never a fabricated success.

The Service annotations provide crash recovery across controller processes. Re-running `--apply` with the same signed evidence resumes a `verifying` release. Expired evidence cannot authorize a new Deployment, but it can trigger rollback of a matching already-started transaction. Successful and already-rolled-back transactions are handled idempotently. CI should retry the same evidence after a controller crash and alert on `rollback_unconfirmed` or `rollback_refused_concurrent_change`. SIGTERM/keyboard interruption attempts guarded recovery; SIGKILL and cluster outages can prevent immediate rollback.

The controller does not perform irreversible database migrations. CI's compatibility gate must cover mixed old/new versions and rollback-safe schema/state changes. Readiness is an operational signal, not a substitute for correctness/security evaluation, a quantitative performance benchmark or application-level transaction verification.

## Cluster permissions

Give only the dedicated controller service account these permissions in the approved namespace:

| API group | Resources | Verbs |
|---|---|---|
| Core | The named Service (`resourceNames` restricted) | `get`, `patch` |
| Core | Pods | `list` |
| `apps` | Deployments | `get`, `list`, `create` |
| `apps` | ReplicaSets | `list` |
| `discovery.k8s.io` | EndpointSlices | `list` |

No Secret reads, Pod exec, arbitrary Job creation, cluster-role mutation, namespace creation, application Deployment patch or workload deletion is needed. Kubernetes RBAC cannot restrict a top-level create operation to a resource-name prefix. Enforce the allowed namespace/template/image/security posture with admission policy in addition to running the pinned controller; a stolen namespace-level create credential must not be treated as equivalent to this code's narrower checks. Keep the controller service account out of the application template and all generated sandboxes.

## Verification performed and remaining deployment work

The included **24 transport-contract tests passed**. They exercise real Ed25519 verification, exact report/template binding, rejected model grades, blocked unapproved namespace data, healthy blue/green transition, stale generation, readiness failure, rollback, lost-response reconciliation, newer-release protection, same-release final-commit races, expired pending recovery, strict runtime drift, redirect refusal and offline planning. Kubernetes state and time are test fixtures behind `httpx.MockTransport`; production uses the actual HTTPS API client.

```bash
python -m unittest discover -s tests -p test_release_controller.py -v
python -m py_compile scripts/release_controller.py
```

No actual Kubernetes cluster was accessed, no image was deployed and no CI signature was minted for a production release in the authoring environment. Before enabling unattended production apply, run the controller on the target Kubernetes version with actual TLS/RBAC/admission policy, immutable registry artifacts, protected CI jobs, representative application probes, live EndpointSlice convergence, rollout/rollback fault injection, mixed-version data compatibility and SIGKILL/restart recovery. The single script does not supply a managed cluster, CI service, protected signing key infrastructure or application-specific benchmark corpus.

Primary API references: [Deployment API](https://kubernetes.io/docs/reference/kubernetes-api/apps/deployment-v1/), [Deployment lifecycle](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/), [Kubernetes API resource-version semantics](https://kubernetes.io/docs/reference/using-api/api-concepts/), and [RBAC restrictions](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).
