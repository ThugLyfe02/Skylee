# Skylee V3 runbook

V3.1 adds the guided `/intelligence` Studio, `intelligence.analyze`, analysis-aware chat and native cloud adapters. Follow [V31_INTEGRATION.md](V31_INTEGRATION.md) for the connected workflow and upgrade notes, and [V31_PROVIDERS.md](V31_PROVIDERS.md) for cloud identity and approval enrollment. No new DDL is required for an existing V3 database. Rebuild API, worker and frontend together. Changed evidence policies and provider fingerprints require independent requalification before qualified routing.

## Clean local installation

Use Python 3.12+, Docker Engine/Compose v2 and a machine sized for the selected document and language models. The default profile uses CPU inference; useful response time depends on model size and hardware. The setup profile downloads model artifacts. Normal application containers use those artifacts offline.

From the extracted `skylee` directory:

```sh
python scripts/bootstrap.py init
docker compose --profile setup run --rm weights
docker compose --profile setup run --rm llm-download
docker compose up -d --build
docker compose ps
curl -fsS http://localhost:8000/healthz
```

The bootstrap command creates local secrets once and refuses to overwrite `.env`. Model downloads are substantial. The source archive does not contain model weights, credentials, trained adapters, runtime binaries or a configured cloud account.

Generate your identity and a short-lived development token:

```sh
TENANT=$(python scripts/bootstrap.py uuid)
MEMBER=$(python scripts/bootstrap.py uuid)
MEMBER_TOKEN=$(python scripts/bootstrap.py token --tenant "$TENANT" --user "$MEMBER" --role member)
```

Authenticate at `http://localhost:5173`, then open **Sovereign Lab** (`/lab`). The live registry exposes every operation and its exact JSON schema. Try `formal.solve` using the complete request in `V3_EXECUTION.md`, or `readiness.assess` with the prefilled sample. Neither requires model inference. `workflow.review` and graph extraction require the local language models. Memory retrieval requires the local embedding model.

Enable only the optional uses you want in the Lab. Enabling a scope is an explicit acknowledgement. It does not automatically publish a private document. Sharing and matching operations require a separate selected publication payload. Revocation invalidates in-platform derivatives; it does not revoke an exported file or untrain an existing adapter.

## Upgrade an existing V2 installation

Preserve `.env`, encryption keys and data volumes. Back up the database and encrypted objects through your established process, and verify a restore before a production rollout. Replace source files with this release, merge only the newly documented configuration variables, stop API/worker traffic for migration, and run the additive script as the database owner:

```sh
docker compose stop api worker
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U skylee_owner -d skylee -f /schema/sovereign_schema.sql
docker compose up -d --build api worker frontend
```

The `db` directory is mounted at `/schema` by Compose. A fresh database initializes all schemas from `schema.sql`. An existing V2 database should run only `sovereign_schema.sql`; rerunning the full original schema would attempt to recreate V1 tables. The V3 migration can be reapplied.

Production configuration still requires OIDC, the expected admin authentication context, IP restrictions, TLS, KMS and SSE-KMS. V3 additionally requires `RECEIPT_SIGNING_KEY`, a separately managed base64url-encoded 32-byte Ed25519 seed. The locally derived signing key is labeled `local_development`; do not use it as an enterprise trust anchor. Pin the receipt public key out of band when verifying exported receipts.

## Workflow API

Submit one of the registered operations:

```sh
TASK_KEY=$(python scripts/bootstrap.py uuid)
curl -fsS http://localhost:8000/v1/sovereign/tasks \
  -H "Authorization: Bearer $MEMBER_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"operation\":\"readiness.assess\",\"idempotency_key\":\"$TASK_KEY\",\"payload\":{\"problem\":\"Design a recoverable job queue with explicit tenant isolation and retry limits.\",\"required_sections\":[\"isolation\",\"retry\"]}}"
```

Poll the returned task UUID under `/v1/sovereign/tasks/{id}`. The archive also contains an exact solver example, simulation schema, local research operations, preference export flow and execution broker examples in their respective guides. Errors omit raw provider responses, documents and exception tracebacks; operation schemas are the detailed input contract.

The queue is durable and uses lease generations. Retryable infrastructure failures retry with backoff; invalid inputs/withdrawn sources fail closed. A cancellation prevents publication and invalidates produced records. It does not claim to instantaneously stop a remote sandbox or recover compute already spent.

### Adversarial review in chat

```sh
curl -N http://localhost:8000/v1/chat/completions \
  -H "Authorization: Bearer $MEMBER_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"model":"skylee","messages":[{"role":"user","content":"Review the failure modes of a renewable-lease job queue and propose recovery controls."}],"stream":true,"assurance":"review","max_tokens":1536}'
```

The reviewed answer is buffered until the bounded draft/critique/synthesis workflow finishes. `dialectic` adds an alternative branch. Branches sharing a single-slot model endpoint serialize instead of contending for the same compute lease. Context is reserved for intermediate findings, and an oversized task fails explicitly. Do not interpret reviewed output as a mathematical proof.

## Optional runtimes

### Isolated artifacts

Use `docs/V3_EXECUTION.md` to deploy `infra/sandbox/` on a separate Linux host. Configure the `SKYLEE_SANDBOX_*` variables, `SKYLEE_RUNSC_SHA256` and independently controlled `SKYLEE_TOOL_REVIEW_KEYS_JSON`. Mount the client CA/certificate/key into the worker as read-only files, using your secret-management/deployment system. The main Compose file deliberately mounts no execution-host socket or credentials by default.

The default worker is on the internal Compose network. To reach a separate execution host, provide a reviewed network route/proxy that permits only the configured broker endpoint. The same principle applies to public research: private-by-default networking must be explicitly connected to an approved egress proxy/network. Code-level URL checks complement network policy; they do not create network reachability.

### Public research

Set `PUBLIC_SOURCE_ALLOWLIST_JSON` to exact, reviewed HTTPS URLs. Empty means no public fetches. No wildcard hosts, redirects, credentials, private/reserved IPs or arbitrary URL construction are accepted. Private questions are never used as external search strings.

`research.gaps` records explicit approved public topics and URLs. `research.schedule` records a bounded due plan and atomically enqueues `research.run_schedule` for the selected time. The worker rechecks consent and source liveness before running. Plans expire; bounded partial reports identify requests not attempted within the time budget. No external notification is sent.

### Offline training and steering experiments

Use `docs/V3_LEARNING.md`. Optional libraries are imported only by the offline runner. Its documented TRL version is pinned because trainer APIs change. Use reviewed local safetensors weights, verify the model-tree digest, export only owner-authorized preference pairs, and preserve source-disjoint holdout groups. Training and activation-vector experiments produce **unqualified artifacts**. The production service never loads them automatically.

### Private vLLM serving

`docker-compose.vllm.yml` adds a private GPU service. Supply a reviewed digest-pinned `VLLM_IMAGE` and a local `VLLM_MODEL_DIR`; update `PROVIDERS_JSON` to a local provider using `http://vllm:8000/v1`, model name `skylee-local`, a real model revision digest and a capacity supported by your GPU. Keep Ollama configured if it remains an intended fallback.

The overlay enables bounded LoRA serving support but does not register an unreviewed adapter or enable the public dynamic-loading API. Speculative decoding is not enabled by default: draft-model/head compatibility and acceptance rates must be benchmarked on your actual workload before adding that serving configuration. No latency claim is inferred from the presence of a flag.

### Confidential-compute policy

`infra/confidential/kms.tf` creates a KMS policy using your supplied role ARNs and measured non-debug PCR0. `NitroRecipientKMS.generate` requests `CiphertextForRecipient` and refuses a plaintext data key. Provisioning, enclave image builds, actual NSM quotes, certificate/PCR verification, attested inference and enclave shutdown are deployment work requiring real hardware. This adapter does not transform the ordinary gateway into an enclave or attest an unrelated vendor's retention.

### Independently controlled autonomous releases

`scripts/release_controller.py` supplies a separate Kubernetes blue/green controller. Follow `docs/V3_RELEASE.md` to establish the operator-pinned policy, immutable Deployment template, trusted CI signer and three independent gate reports. Plan mode is offline and makes no cluster calls. The explicit `--apply` mode can run unattended in authorized CI; it verifies qualification, stages the candidate, checks readiness, uses resource-version fencing for Service cutover, and attempts an ownership-checked rollback if post-cutover validation fails.

Keep the controller, policy, signing keys and deployment credentials outside candidate source checkouts, inference workers and sandboxes. The controller requires backward-compatible application state and an existing release-labeled baseline. It does not make arbitrary schema migrations reversible, create missing infrastructure, or prove that a signer's report is truthful. No cluster deployment was performed during construction.

### Local folder agent

On a POSIX client with Python and httpx, create a private token file (mode 0600), enable `desktop_sync`, and explicitly choose a folder and a separate state file:

```sh
python scripts/folder_agent.py --help
```

The `watch` subcommand uploads changed allowed files as new vault versions; it has a `--once` option for a reviewable one-pass run. It ignores hidden paths, rejects symlinks/traversal, bounds file size and requires consent before each upload. The `download` subcommand verifies an execution artifact's digest and writes only to a new output path. It never overwrites an existing user file. Remote servers require mTLS. No clipboard, keystroke listener, Git mutation, shell execution or automatic desktop edit is installed.

## Verification commands

Install the minimal tests without downloading model weights:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-test.txt
PYTHONPATH=backend pytest -q
python -m compileall -q backend scripts infra/sandbox
cd frontend
npm ci --ignore-scripts
npm run build
```

For the real stack, generate a second member in the same tenant and export `MEMBER_TOKEN` and `OTHER_MEMBER_TOKEN`, then run `python scripts/smoke_sovereign.py`. That script submits a real solver job, verifies idempotency and denies cross-owner access. It requires PostgreSQL, Redis, API and worker; it does not substitute test services. Existing `smoke.py` and `smoke_intelligence.py` cover actual document/model paths.

The opt-in PostgreSQL integration tests require a disposable test database and separate owner/app/worker DSNs, as documented in their module. `docs/V3_DATABASE_VALIDATION.md` records the actual single-user engine assertions and gives commands for repeating them on that networked database. The gVisor smoke test requires a configured real broker and its opt-in flag. Training/GPU tests require the separate optional environment and real reviewed weights. Release-controller tests use a test-only Kubernetes HTTP transport; the release runbook identifies the live-cluster qualification still required.

Consult `VALIDATION.md` for exactly which checks ran during construction. Passing isolated tests is not evidence that production SSO, KMS policies, object storage, egress routing, GPU memory pressure or cloud failover have been exercised.
