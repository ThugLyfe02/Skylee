# Skylee V4 deployment and upgrade guide

V4 exposes **80 typed sovereign operations**, including 30 new operations presented in ten Frontier workspaces. It extends the existing gateway, durable queue, encrypted owner records and Intelligence Studio. The default installation remains local inference with optional sharing, execution, research, connectors and CKKS disabled until their applicable configuration and consent gates are satisfied.

This guide describes executable deployment commands and prerequisites. **Docker services, live GPU serving, production SSO, cloud KMS, live cloud inference and the optional gVisor analyzers were not exercised in the authoring environment.** Consult `VALIDATION.md` for the separately recorded Python, frontend, real PostgreSQL-engine and cryptographic checks. Passing those checks is not a production rollout certificate.

## 1. Fresh local installation

Use Python 3.12+, Docker Engine with Compose v2, and enough disk/RAM for the selected document and language models. The default Compose deployment uses CPU inference and a single PostgreSQL/Redis/object-store instance. It is a local deployment, not an HA topology. Run these commands from the extracted `skylee` directory:

```sh
python scripts/bootstrap.py init
docker compose config --quiet
docker compose --profile setup run --rm weights
docker compose --profile setup run --rm llm-download
docker compose up -d --build
docker compose ps
curl -fsS http://localhost:8000/healthz
```

`bootstrap.py init` creates `.env` with random local secrets and mode `0600`, and refuses to overwrite an existing file. Preserve `LOCAL_MASTER_KEY`, the database/object credentials, the graph key if explicitly configured, and any receipt signing key. Losing a wrapping key can make existing ciphertext unrecoverable. Do not rerun initialization as an upgrade or troubleshooting step.

The setup profile downloads public model artifacts into named volumes. Normal workers use those assets offline. The source archive contains no model weights, cloud credentials, trained adapters or execution-host binaries. The download commands currently use repository/model names; production qualification must independently bind and retain the actual downloaded revisions and digests.

A fresh PostgreSQL volume runs `db/init.sh`, creates the restricted `skylee_app` and `skylee_worker` roles, and applies `db/schema.sql`. That script includes the intelligence, sovereign and **frontier schemas in order**. Do not apply the full original schema again to an existing installation.

Only the frontend and API publish host ports, bound to loopback: `http://localhost:5173` and `http://localhost:8000`. PostgreSQL, Redis, MinIO and Ollama remain on the private Compose network. The `weights` and `llm-download` setup services have network access for provisioning; they are not normal processing workers.

### Local identities and initial checks

Generate distinct member and operator identities within the same local tenant:

```sh
TENANT=$(python scripts/bootstrap.py uuid)
MEMBER=$(python scripts/bootstrap.py uuid)
OTHER_MEMBER=$(python scripts/bootstrap.py uuid)
OPERATOR=$(python scripts/bootstrap.py uuid)
export MEMBER_TOKEN=$(python scripts/bootstrap.py token --tenant "$TENANT" --user "$MEMBER" --role member --minutes 60)
export OTHER_MEMBER_TOKEN=$(python scripts/bootstrap.py token --tenant "$TENANT" --user "$OTHER_MEMBER" --role member --minutes 60)
export OPERATOR_TOKEN=$(python scripts/bootstrap.py token --tenant "$TENANT" --user "$OPERATOR" --role super_admin --minutes 60)

curl -fsS http://localhost:8000/v1/sovereign/capabilities \
  -H "Authorization: Bearer $MEMBER_TOKEN"
python scripts/smoke_sovereign.py
```

The capabilities response identifies version `4.0`, the live operation schemas, defaults and receipt public key. The sovereign smoke submits an actual queued exact-solver job, checks idempotency and rejects the second owner's task access. It requires the running API, database and worker; it has no simulated-service fallback.

For the separate document/model/grant checks, after models and ingestion are ready:

```sh
python scripts/smoke.py
python scripts/smoke_intelligence.py
```

These scripts use synthetic content but run real ingestion and inference. They can take time on CPU. Tokens expire after at most 60 minutes; issue fresh tokens if needed. The bootstrap signer works only in local mode and is not enterprise SSO or hardware MFA.

## 2. Upgrade an existing V3.1 installation

Preserve the existing Compose project name, `.env`, volumes, object bucket, model assets and cryptographic keys. Replace the source with V4 without overwriting deployment-specific overlays or secrets. Compare `.env.example` and merge the new nonsecret configuration keys listed below; preserve existing values for all previously configured keys.

Plan a maintenance window. Stop API traffic and all workers that access this database, including independently deployed replicas. Complete a consistent, restorable backup of the database, encrypted object store and associated key/configuration material. The following database dump is only one part of that backup:

```sh
docker compose stop api worker frontend
umask 077
mkdir -p backup-v4
docker compose exec -T postgres pg_dump -U skylee_owner -d skylee -Fc > backup-v4/skylee-v31.dump
```

Store that backup under the deployment's encrypted backup policy and complete the object/key backup before migration. Verify restore procedures on a separate environment. Do not use `docker compose down -v`; it removes the volumes being preserved.

The minimal migration from the delivered V3.1 schema is **only** `frontier_schema.sql`:

```sh
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 \
  -U skylee_owner -d skylee -f /schema/frontier_schema.sql
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 \
  -U skylee_owner -d skylee \
  -c "SELECT to_regclass('skylee.threshold_vaults'), to_regclass('skylee.sovereign_crypto_claims'), to_regprocedure('skylee.claim_job(text)');"
docker compose up -d --build api worker frontend
docker compose ps
curl -fsS http://localhost:8000/healthz
```

The source `db` directory is mounted at `/schema`. If an installation mounts a different directory, update that mount to the reviewed V4 migration before executing it. The new script is additive and repeatable. No `sovereign_schema.sql` helper definitions were changed for this V4 upgrade. Earlier V2 deployments must first follow the V3 migration path; this sequence assumes V3.1 is already installed.

The migration adds replay claims, threshold policy state, monotonic state constraints, restricted grants, maintenance and the lane-aware queue claim function. It retains the no-argument `claim_job()` compatibility wrapper, which claims the general lane. Keep the API and workers on the same release when reopening traffic. An application rollback does not authorize deleting the new tables, claims or user records; use a tested compatibility/restore plan.

### Configuration to merge

| Setting | Default / deployment responsibility |
|---|---|
| `SKYLEE_CONNECTORS_JSON` | `[]`; exact owner-bound reviewed connector enrollments |
| `SKYLEE_ANALYZERS_JSON` | `[]`; exact owner-bound analyzer image/program enrollments |
| `ENABLE_EXPERIMENTAL_CKKS` | `false`; explicit permission to admit the experimental encrypted-cohort operations |
| `WORKER_LANE` | `general`; the base Compose services explicitly use this lane |
| `SERVICE_ROLE` | `worker` inside worker containers; not a replacement for distinct database credentials |

Keep the existing `ALLOW_EXTERNAL_INFERENCE=false` unless separately enrolling and enabling cloud models. V4 connector enrollment does not authorize inference providers, and inference approval does not authorize a connector.

## 3. Workbench, Studio and processing permissions

Authenticate at `http://localhost:5173`. The routes are:

| Route | Purpose |
|---|---|
| `/frontier` | Ten V4 capability families, 30 operation contracts, durable results, exports and exact source bindings |
| `/intelligence` | Guided `intelligence.analyze` synthesis and follow-up chat context |
| `/lab` | Full 80-operation catalog, JSON schemas, processing consents and owner records |
| `/admin/inspector` | Authorized operational visibility and grant-based private-content inspection |

The Frontier request editor imports operation **payload JSON**, not a complete task envelope. Its generated required-field skeleton must be completed with actual source IDs, explicit assumptions and required approvals. It is not a fabricated successful example. The source helper obtains the server's `payload_sha256`, lets the owner select an exact text span and exports its JSON pointer and offset binding. It rejects opaque `exchange.*` and `threshold.*` material as evidence.

Completed eligible results offer **Use in Intelligence Studio**. A checked proof populates `proof_record_ids`; an intervention/counterfactual result populates `causal_record_ids`; an activated preference profile populates `twin_profile_id`; other eligible reports become ordinary `source_ids`. Studio accepts at most two proof records, two causal records, one utility profile and sixteen combined ordinary files/records. Memory/proof/profile use requires `memory`; causal replay requires `simulation`. **`twin.fit` requires both `memory` and `training` consent, with both current consent revisions captured at task admission.** The backend revalidates record ownership, provenance, approval and validity; selecting a UI item is not permission to bypass those checks.

Consent remains off until the owner acknowledges the intended use. For example, an owner who has chosen threshold memory processing can enable it explicitly:

```sh
curl -fsS -X PUT http://localhost:8000/v1/sovereign/consents/memory \
  -H "Authorization: Bearer $MEMBER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled":true,"acknowledged":true}'
```

Use `shared_patterns` for the encrypted cohort, `artifact_execution` for connector execution/deep analysis, `public_research` for approved public collection, and `simulation` for causal workflows. Static binary/capture/SQLite inspection requires source ownership but no optional execution consent. Enabling a scope does not itself publish a file or contribute a vector.

## 4. Optional CKKS worker

Read [V4_CRYPTO.md](V4_CRYPTO.md) before enabling this path. It is a trusted, enrolled, single-key-custodian experiment, with no MPC, zero-knowledge or hostile-client security claim.

The base API and general worker do not execute native CKKS jobs. Only `exchange.import_cohort` and `exchange.evaluate` use `claim_job('crypto')`; contribution and alert checks use the general lane. A crypto worker has `SERVICE_ROLE=worker`, `WORKER_LANE=crypto`, the restricted worker database identity and `ENABLE_EXPERIMENTAL_CKKS=true`. It skips document-model and object-storage initialization. Database access and at-rest key access still place this service in the trusted computing base.

After reviewing the deployment and enrolled clients, set `ENABLE_EXPERIMENTAL_CKKS=true` in the existing `.env`, then:

```sh
docker compose -f docker-compose.yml -f docker-compose.crypto.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.crypto.yml up -d --build api worker crypto-worker
docker compose -f docker-compose.yml -f docker-compose.crypto.yml ps
```

The overlay builds `infra/crypto/Dockerfile`, installs the existing core hash lock plus the two optional hash-locked add-ons, uses a separate UID, and applies read-only filesystem, capability, PID, CPU, memory and tmpfs limits. It does not mount the model volume or pass the local object-store credentials. Its network remains private. Subprocess resource limits and a separate container **are not a native exploit isolation proof**. A hostile-input deployment requires a separately hardened host/VM and independently restricted credentials, process visibility and egress; enabling the checkbox does not establish that boundary.

Missing crypto workers leave admitted crypto jobs queued; the general lane does not silently take them over. To stop new admissions, set the flag back to `false`, recreate the API/general worker using the base Compose file, and stop the optional worker. Cancel unwanted queued tasks through the owner task API. Disabling a feature is not a key-erasure operation.

### Standalone client environment

On the custodian/recipient client, create a Python 3.12 environment and install the actual prerequisites:

```sh
python -m venv .venv-crypto
. .venv-crypto/bin/activate
python -m pip install -r requirements-test.txt
python -m pip install --require-hashes --no-deps -r requirements-crypto.lock
python scripts/private_exchange.py --help
python scripts/threshold_vault.py --help
PYTHONPATH=backend pytest -q tests/test_v4_crypto.py
```

`requirements-test.txt` supplies the shared cryptography/Pydantic/NumPy prerequisites without model weights. The two-package crypto lock is an add-on lock, not a complete standalone environment. Production images instead use the full existing backend lock first. Exact client key generation, enrollment, contribution, finalization and quorum-recovery commands are in [V4_CRYPTO.md](V4_CRYPTO.md). Keep encrypted private contexts, passphrases, recipient keys and recovered data on their designated clients. Import only the public/signed payload files into Frontier or the API.

## 5. Optional connector enrollment and network access

Prepare a reviewed JSON OpenAPI 3.0/3.1 specification and separate approval evidence. Compute hashes over their actual bytes:

```sh
sha256sum approved-openapi.json approval-evidence.json
```

An operator adds a compact JSON array to `SKYLEE_CONNECTORS_JSON`. Each record binds `connector_id`, exact `tenant_id` and `owner_id`, public HTTPS `origin`, optional `base_path`, `spec_sha256`, `approval_sha256`, timezone-aware `expires`, and exact GET `operations` containing `operation_id`, `path` and `read_only_attested:true`. Authenticated modes additionally bind `auth_mode`, a dedicated `secret_ref` named `SKYLEE_CONNECTOR_SECRET_...`, and `auth_header` for API-key mode. See [V4_CONNECTORS_BINARY.md](V4_CONNECTORS_BINARY.md) for the strict schema and bounds.

Review actual remote behavior: a GET method or an OpenAPI description does not prove the operation has no side effects. The approval hash is a commitment to retained evidence, not an independently verified signature over that evidence.

The referenced secret is **not automatically forwarded by Compose**. Supply it only to the appropriate worker through an operator-owned overlay/secret manager, explicitly mapping its approved environment reference. Do not use `.env` as a task payload, place credentials in the uploaded specification, or reuse model-provider/MinIO credentials. Recreate API and worker after changing their operator registries; a policy change requires recompilation of affected contracts.

The default general worker is attached only to the internal `private` network. Configuration does not create connectivity. Provide a reviewed deployment overlay that joins it to an existing restricted egress network, and enforce destination/DNS controls outside the application. The connector validates all resolved addresses, pins one public numeric address for the connection, verifies the original TLS hostname and disables redirects, cookies, environment proxies and retries. Setting `HTTPS_PROXY` will not enable this executor.

There is no preconfigured egress overlay shipped because the permitted destinations and workload identity are deployment-specific. After preparing an operator-owned `operator-egress.yml` that supplies those actual controls:

```sh
docker compose -f docker-compose.yml -f operator-egress.yml config --quiet
docker compose -f docker-compose.yml -f operator-egress.yml up -d --build api worker
```

A generic bridge network alone is not a destination allowlist. Keep the crypto worker off public egress, and authorize public research and cloud inference separately. Avoid enabling shell tracing or printing resolved Compose configuration containing secrets.

Upload the approved specification as `application/json`, `application/openapi+json` or `text/plain`. Use Protocol Forge to run `connector.compile`, inspect the generated contract/TypeScript client, then run `connector.validate`. Execute only after explicit `artifact_execution` consent and reviewed parameters. The service makes one bounded enrolled request; unrecognized schema features and altered fingerprints fail rather than being silently ignored.

## 6. Optional tshark/Ghidra analysis

Static ELF/PE, PCAP/PCAPNG and SQLite inspection work through bounded built-in readers and require no external analyzer. Uploaded executable files are treated as data. Deeper analysis requires a separate execution host and the existing mutually authenticated gVisor broker; there is no host execution fallback.

Follow [V3_EXECUTION.md](V3_EXECUTION.md) to provision reviewed Docker/runsc, cgroup limits, private CA identities and the broker. The execution host must be separate from gateway/database/KMS hosts and must not have production vault credentials. Start the broker through its actual TLS entrypoint:

```sh
PYTHONPATH=backend python infra/sandbox/broker.py
```

That command requires the guide's provisioned `SKYLEE_SANDBOX_SERVER_CERT`, `SKYLEE_SANDBOX_SERVER_KEY`, `SKYLEE_SANDBOX_CLIENT_CA`, approved image/runtime and host configuration. It is not a broker bootstrap command.

Build the optional analysis runtime from an independently reviewed **digest-pinned** base that already contains Python, tshark, a compatible JDK and Ghidra:

```sh
docker build -f infra/analysis/Dockerfile.runtime \
  --build-arg ANALYSIS_BASE="$ANALYSIS_BASE" \
  -t "$ANALYSIS_IMAGE_TAG" .
PYTHONPATH=backend python - <<'PY'
import hashlib
from skylee.sovereign.binary_intelligence import ANALYZER_PROGRAM
print(hashlib.sha256(ANALYZER_PROGRAM.encode()).hexdigest())
PY
```

The image recipe performs no downloads and does not supply the base image. Publish the result through the deployment's reviewed registry process, obtain its actual immutable repository digest, and pre-pull that exact image on the broker host. The broker uses `--pull=never` and does not accept a mutable image tag for execution.

Set `SKYLEE_SANDBOX_IMAGE` to that same immutable image identity in worker and broker configuration, and pin the actual runsc binary through `SKYLEE_RUNSC_SHA256`. Add `SKYLEE_ANALYZERS_JSON` records with `analyzer` (`tshark` or `ghidra`), exact owner/tenant, `image`, the computed `program_sha256` and timezone-aware `expires`.

The worker also needs `SKYLEE_SANDBOX_ENDPOINT`, `SKYLEE_SANDBOX_CA`, `SKYLEE_SANDBOX_CLIENT_CERT` and `SKYLEE_SANDBOX_CLIENT_KEY`. These variables are paths/origin configuration; the base Compose file does **not** mount the certificate files. An operator overlay must mount the actual CA and client files read-only and permit only the approved mTLS broker connection. The credentials never enter the sandbox. Check the broker's authenticated `/healthz` before enabling `analysis.deep`.

Deep jobs use the fixed shipped program and arguments with a three-MiB input cap, 55-second deadline and 512-MiB memory request. Ghidra/JDK startup may not fit that envelope for an intended sample; qualify it on actual hardware before enrollment. Failure does not permit silently increasing authority or moving execution onto the ordinary worker.

## 7. Threshold release, retention and revocation

The general worker performs periodic maintenance and schedules due threshold release jobs. Registration binds a package to the current memory-consent revision and source ancestry. Heartbeats extend an armed policy with compare-and-swap revision checks; due, cancelled and expired policies cannot be revived by re-enabling consent. Keep at least one general worker running even when a crypto worker is enabled.

Retrieve current state with the authenticated owner identity:

```sh
curl -fsS "http://localhost:8000/v1/sovereign/threshold/$VAULT_ID" \
  -H "Authorization: Bearer $MEMBER_TOKEN"
```

A released, still-valid vault can receive a fresh five-minute signed certificate from that endpoint, after original consent/source checks. Retrieval is audited. Every recovery participant must use the same certificate and its authenticated revision; capsules from different certificate issues cannot be combined. `threshold_vault.py release-share` and `recover` require `--expected-revision`. Independently pin the owner's signing key and deployment release key. A receipt key rotation without a compatible recovery plan can prevent outstanding packages from obtaining usable receipts.

The endpoint remains owner authenticated. An unattended succession arrangement still needs a separately authorized delegate handoff for the package, current certificate and recipient capsules. The server has no recipient private keys and cannot satisfy a quorum itself.

**The shorter applicable lifetime wins.** `MAX_CONTENT_AGE_DAYS`, linked source/file retention, source deletion, consent revision changes, task cancellation or record revocation may invalidate a package before its declared threshold expiry. `RETENTION_DAYS` is the grace interval before a user-deleted resource's queued purge, default 30 days; access is blocked before that physical purge. `MAX_CONTENT_AGE_DAYS`, default 90, also bounds retained content/tasks through maintenance. Coordinate those deployment values with promised recovery periods, lawful retention and backup policy instead of assuming the vault deadline overrides them.

Expiry and withdrawal block future in-platform use and publication. They do not erase exported ciphertext, decryptions, copied private keys, previously distributed recipient capsules, already-trained weights, external-service requests or backups. Replay-claim tombstones intentionally have no application UPDATE/DELETE grant, including after source revocation; revocation does not make a consumed protocol identifier reusable. A sufficient colluding quorum can recover outside the software's time policy. A CKKS key custodian can decrypt vectors it holds. Neither protocol is a cryptographic deletion or external non-retention certificate.

## 8. Release gates and validation

Run source checks in the appropriate prepared Python/Node environments:

```sh
PYTHONPATH=backend pytest -q
python -m compileall -q backend scripts infra/sandbox
cd frontend
npm ci --ignore-scripts
npm run build
```

Optional cryptographic packages must be installed to execute their tests; skips do not qualify CKKS or threshold recovery. The networked PostgreSQL integration suite requires an exclusively allocated disposable database whose name ends in `_test`, the three `SKYLEE_TEST_DB_OWNER_URL`, `SKYLEE_TEST_DB_APP_URL`, `SKYLEE_TEST_DB_WORKER_URL` variables and `SKYLEE_RUN_DATABASE_TESTS=1`. Follow [V3_DATABASE_VALIDATION.md](V3_DATABASE_VALIDATION.md) and the test module; never point that fixture-creating suite at the retained deployment database. V4's additive migration and restricted queue/state assertions are recorded in the release validation.

Before admitting production data, close these concrete deployment gates:

| Gate | Required evidence |
|---|---|
| Identity and access | Real production OIDC validation, expected admin assurance claim, CIDRs, revocation and cross-owner/grant rejection; local tokens are insufficient |
| Keys and storage | Actual KMS/SSE-KMS policy tests, separate workload identities, receipt/graph key custody, rotation and complete database/object/key restore drill |
| Provider sovereignty | Current exact-account/model/region approval evidence and endpoint controls; no cryptographic claim about an unrelated provider's retention |
| Worker isolation | General/crypto queue separation, stale-lease and cancellation races, dedicated native worker threat model and bounded resource failure behavior |
| External tools | Real DNS/egress denials, expired enrollment, credential rotation, mTLS failure, broker identity mismatch, analyzer limits and malicious artifact handling |
| Provenance and lifecycle | Source/consent withdrawal during work, publication expiry after locks, exported-copy retirement and realistic threshold recovery drills |
| Quality and capacity | Representative parsing/retrieval/proof/SCM workloads, independently qualified model revisions, measured p50/p95/p99 latency and concurrent load |
| Operations | Reviewed dependency/image/model digests and SBOMs, patching, alerting, backup expiry, HA/failover and a tested rollback path |

The optional vLLM GPU overlay and independently signed CI blue/green release controller retain their separate prerequisites in [V3_RUNBOOK.md](V3_RUNBOOK.md) and [V3_RELEASE.md](V3_RELEASE.md). Inference workers do not receive cluster credentials or approve their own production mutations. Hardware confidential computing, GPU/training qualification, cloud-provider accounts and organization-specific compliance remain separate deployments to verify.
