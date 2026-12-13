# SKYLEE / sovereign intelligence gateway

## V7.7: AXIOM constitutional intelligence

Eight new operations; 248 catalog entries and 85 replay families. See [implementation and independent audit custody](docs/V77_CONSTITUTION.md) and [executed validation](docs/validation/v77/REPORT.md). No migration.

## V7.6: AXIOM institutional lifecycle

Nine new operations; 240 catalog entries and 77 replay families. See [implementation and upgrade guide](docs/V76_INSTITUTION.md) and [validation](docs/validation/v76/REPORT.md). No migration.

## V7.5: AXIOM institutional intelligence genome

Ten additional operations; 231 catalog entries and 69 replay families. See [implementation and upgrade guide](docs/V75_GENOME.md) and [validation](docs/validation/v75/REPORT.md). No database migration.

## V7.4: AXIOM operational assurance

Includes V7.3 and V7.4; 221 inherited operation contracts retained. See [operational controls and upgrade guide](docs/V74_ASSURANCE.md) and [actual validation](docs/validation/v74/REPORT.md). No database migration.

## V7.2: AXIOM qualification frontier

Nine new typed operations and eight replay adapters; 221 catalog entries and 59 replay families. See [V7.2 architecture and limitations](docs/V72_FRONTIER.md) and [executed validation](VALIDATION.md). No schema migration from V7.1.

## V7.1: AXIOM epistemic hardening

Ten new typed operations, eight replay adapters, and a deterministic canonical claim gate in strict AXIOM review. 212 operation contracts; 51 replay families. No database migration. Open `/horizon` → AXIOM epistemic hardening for source-bound measurements, live local review, and explicit record revocation. See [V7.1 design and limits](docs/V71_EPISTEMIC_HARDENING.md) and [current validation](VALIDATION.md). The historical V7 report is in [docs/validation/v7/ROOT_VALIDATION.md](docs/validation/v7/ROOT_VALIDATION.md).

## V7: AXIOM reasoning and verification

Eleven new bounded operations and an optional five-call strict final audit in chat and Studio (default selected in the Studio UI). The catalog contains 202 operations; 43 replay families. No database migration from V6. See [V7 architecture and limits](docs/V7_AXIOM.md), [actual V7 validation](docs/validation/v7/ROOT_VALIDATION.md), and the [historical V6 validation](docs/validation/v6/ROOT_VALIDATION.md). The new workflow is local-only and cannot grant execution, egress, or deployment authority.

## V6: Horizon systems

V6 adds **50 typed operations across twenty capability families**, bringing the preserved platform to **191 operations**. The new `/horizon` workbench connects private compression, exact finite knowledge attribution, reviewed presentation control, canary exercises, survival models, visible voice capture, invention evidence, deterministic chaos models, hardware parsing, recipient-encrypted portable context, spectral analysis, conjecture search, extraction admission, spatial artifacts, finite jurisdiction structuring, memory consolidation, passive automata learning, signed verification credentials, explicit preferences and compute economics.

**Seventeen new families feed checked calculations into Intelligence Studio**, for 32 replay families in total. The controller reopens source records, verifies calculations and consent, includes material assumptions and citations in local synthesis, and rechecks publication authority. Portable ciphertext and credential-private records remain excluded from model evidence. The browser microphone has explicit start/stop, a twelve-second cap and a separate preview/upload action. Generic audio ingestion and voice transcription share a pinned local ASR loader.

Start with [the V6 architecture blueprint](docs/V6_BLUEPRINT.md), [the complete capability matrix](docs/V6_CAPABILITY_MATRIX.md), [deployment and upgrades](docs/V6_DEPLOYMENT.md), [integration review](docs/V6_REVIEW.md), and [the executed validation record](VALIDATION.md). Detailed guides cover [numerical methods](docs/V6_NUMERICAL.md), [engineering methods](docs/V6_ENGINEERING.md), [experience methods](docs/V6_EXPERIENCE.md), and [control/accounting/cryptography](docs/V6_CONTROL.md). Generated contracts are `docs/operation_catalog.json` and `docs/openapi.json` at application version **0.6.0**.

**Upgrading from V5 requires only `db/horizon_schema.sql`.** Fresh `db/schema.sql` already includes it. Preserve existing secrets, volumes, accounting state and model assets. The three new tables enforce a funded noncash credit pool, append-only allocation journals, unique outcomes and deferred conservation. `SKYLEE_ROYALTY_POOLS_JSON` defaults to empty. The new `CHAT_REFILL_PER_MINUTE`, `CHAT_BURST` and `SKYLEE_VOICE_ASR_SHA256` settings are forwarded to API and worker by Compose; speech requires actual reviewed model enrollment.

The portable CLI performs real recipient encryption and signed, conflict-preserving return edits. The credential CLI independently checks software signatures, audience/expiry and disclosed Merkle membership against a pinned key. The compute executor uses a selected enrolled local model; it provisions no cloud capacity. [The capability matrix](docs/V6_CAPABILITY_MATRIX.md) states every implemented algorithm and unimplemented aspirational mechanism. These methods establish no lossless neural compression percentage, psychological diagnosis, exact future prediction, legal infallibility, hardware/zkVM attestation, upstream deletion proof or zero compute cost.

The sections below preserve the platform's version history; their operation totals describe those earlier releases. V6 retains their functionality and adds the Horizon layer. The source archive is a complete standalone implementation baseline requiring environment-specific production qualification.

## V5: discovery and executable decision systems

V5 adds **61 typed operations across twenty capability families**, bringing Skylee to **141 registered operations**. The new `/discovery` console connects the methods to the existing encrypted durable worker engine. Fifteen computational families can feed checked results into Intelligence Studio; the controller reopens sources, verifies the calculation, carries its assumptions into local synthesis and requires the appropriate result citations.

The release implements hyperbolic geometry and exact graph-curvature transport, bounded state exploration, finite belief planning, document diagnostics, reversible MDL archives, reviewed local shards, project trajectory forecasts, MAP-Elites search, information-gain questions, executable offline artifacts, relational matching, VCG allocation, tensor trains, calibrated advisory detectors, virtual-credit LMSR markets, central differential privacy, reviewed narrative analysis, approval-bound external tasks, dated jurisdiction rules and private goal hypotheses.

Start with [the V5 blueprint](docs/V5_BLUEPRINT.md), [the twenty-family capability matrix](docs/V5_CAPABILITY_MATRIX.md), [deployment and upgrades](docs/V5_DEPLOYMENT.md), [the integration review](docs/V5_REVIEW.md), and [the preserved V5 validation record](docs/validation/v5/REPORT.md). Detailed method guides are [decision systems](docs/V5_DECISION.md), [geometry and memory](docs/V5_GEOMETRY_MEMORY.md), [assurance and external tasks](docs/V5_ASSURANCE.md), and [artifacts, trajectories, tournaments, markets and goal models](docs/V5_WORKFLOWS.md). V5 introduced HTTP API version `0.5.0`; the generated current contracts at the same paths now include V6.

**Upgrading from V4 requires `db/assurance_schema.sql` followed by `db/discovery_schema.sql`.** Fresh `db/schema.sql` includes both. Preserve all keys and volumes, stop all API/worker replicas during the additive migration, and follow the upgrade guide. The two new operator registries, `SKYLEE_PRIVACY_COHORTS_JSON` and `SKYLEE_BOUNTIES_JSON`, default to empty. No external dispatch is authorized by installing the release.

The artifact compiler emits real standalone HTML with sliders, seeded sensitivity analysis and JSON/CSV/XLSX/DOCX/Python downloads. It uses a fixed arithmetic runtime, complete-range interval checks and a restricted iframe. Market transitions, privacy spending and external-task receipts use six new role-separated database tables with immutable identity bindings and monotonic state checks.

These are bounded computational implementations. Model assumptions remain explicit; private owner data is not silently pooled. Numerical summaries keep their interpretive parameters but omit large internal vectors and tensor cores. This release does not establish predictive arbitrage, mathematical legal infallibility, hidden personal intent, hardware-enclave secrecy or external-provider deletion. Its [capability matrix](docs/V5_CAPABILITY_MATRIX.md) records the unimplemented mechanisms precisely. The single-node deployment remains an implementation baseline requiring environment-specific production qualification.

## V4 foundation: verified frontier workflows

V4 adds **30 integrated operations**, bringing the platform to **80 typed operations**, and introduces the `/frontier` Workbench. The new workflows cover encrypted contributor convergence, source-bound portable proofs, explicit structural causal models, recipient canaries, private pairwise utility profiles, static binary/capture/database inspection, multilingual evidence retrieval, threshold recovery policies, empirical divergence scoring and operator-enrolled read connectors.

Completed proofs, causal computations and approved utility profiles feed directly into `/intelligence`. The controller rechecks their source snapshots and computation results before local synthesis, then applies current consent, source, lease and expiry checks before publication. All new workflows use the existing encrypted durable task engine; cryptographic records remain excluded from language-model evidence.

Start with [the V4 blueprint](docs/V4_BLUEPRINT.md), [the capability and limits matrix](docs/V4_CAPABILITY_MATRIX.md), [the deployment guide](docs/V4_DEPLOYMENT.md), [the focused review](docs/V4_REVIEW.md) and [the V4 validation record](docs/validation/v4/REPORT.md). The current operation contracts are generated in `docs/operation_catalog.json`; HTTP contracts are in `docs/openapi.json`.

**Upgrading from V3.1 requires only the additive `db/frontier_schema.sql` migration.** Preserve keys and volumes; do not reapply the fresh-install `db/schema.sql` to an existing database. The migration adds durable replay claims, threshold-policy state and separate general/crypto job lanes. Fresh initialization includes it automatically. Experimental CKKS processing is off by default and requires the dedicated `docker-compose.crypto.yml` overlay, trusted enrolled contributors and an explicitly enabled crypto worker. Connector/analyzer access requires operator enrollment and a separately configured network boundary.

The delivered code performs real bounded computations and exposes its assumptions. CKKS uses a single trusted cohort custodian, formal certificates prove the reviewed linear encoding, causal outputs depend on the approved SCM, canary matches identify variants, and learned utility weights describe supplied preferences. This release does not claim MPC, hidden access patterns, real-world infallibility, external-provider deletion proofs or measured production latency. See the linked module guides for exact scope.

## V3.1: integrated intelligence

The V3/V3.1 foundation extended the supplied V2 codebase with **50 typed operations**, a durable encrypted workflow engine, consent/source/lease publication barriers, a `/lab` React console, adversarial chat review, explicit temporal memory, hypergraph and document-dependency workflows, verified computation, a separate gVisor broker, private preference training exports, offline DPO/ORPO and activation-steering experiments, permissioned matching, public research scheduling, and software-signed receipts.

**V3.1 connects these capabilities through the guided `/intelligence` Studio and `intelligence.analyze` workflow.** Selected documents and records, optional owner memory/corrections, explicitly supplied formal constraints and simulations, local synthesis, bounded adversarial review, citation validation and source-bound publication run as one durable task. A completed analysis can become mandatory, authorized follow-up chat context. Native Azure OpenAI, Bedrock ConverseStream and regional Vertex adapters now join the existing providers; external use still requires account/model/endpoint enrollment and the application egress gate.

Start with [the integrated V3.1 guide](docs/V31_INTEGRATION.md), [the Studio guide](docs/V31_STUDIO.md), [cloud enrollment](docs/V31_PROVIDERS.md), [the full capability map](docs/V3_ARCHITECTURE.md), [the deployment runbook](docs/V3_RUNBOOK.md), and [the validation record](VALIDATION.md). The additive migration is `db/sovereign_schema.sql`; V3.1 needs no additional DDL over V3. The generated operation contract is `docs/operation_catalog.json`. Preserve existing keys and volumes. The evidence policy and provider fingerprints changed in V3.1: existing qualifications require independent requalification. A separately operated [CI release controller](docs/V3_RELEASE.md) can perform unattended blue/green deployment after independently signed qualification. Hardware enclave deployment, model/GPU experiments and production SLOs require actual environment-specific validation; inference workers cannot approve or deploy their own mutations.

## V2: eight adaptive intelligence engines

This release adds live epistemic evidence reporting, scoped temporal knowledge assertions, adaptive retrieval, context-density optimization, controlled paired counterfactual evaluation, an independent regression firewall, failure-stage observability and a model market with shared compute admission. The Mission Control intelligence panel and user evidence indicator are connected to the backend.

**Read [docs/INTELLIGENCE_V2.md](docs/INTELLIGENCE_V2.md)** for the additive database migration, model qualification protocol, synthetic benchmark, exact limits and smoke-test instructions. Preserve existing `.env` secrets and data volumes when upgrading.


This repository is a **standalone implementation baseline**, not a certified production deployment. It runs against real PostgreSQL, Redis, S3-compatible storage, local inference and local document models; there is no simulated production provider. The default stack is local-only. External model inference is disabled until an operator explicitly configures an approved provider and enables it. See `docs/ARCHITECTURE.md` and `docs/OPERATIONS.md` before handling real user data.

## Run locally

Prerequisites: Docker Engine and Compose v2, Python 3.12+ (bootstrap itself needs only the standard library), sufficient disk for several model weights and CPU/RAM. The default hash-locked backend targets Linux x86_64/glibc with CPU PyTorch; other architectures need a separately resolved lock. A GPU is advisable for useful inference latency; this Compose file uses CPU by default. The first setup downloads public model artifacts, not user content. Do not start production traffic until artifacts are provisioned and verified. [Dependency scope and regeneration](docs/V31_DEPENDENCIES.md) includes the resolved component inventory.

```sh
python scripts/bootstrap.py init
# Download local embedding, reranker, NER, OCR/layout and speech model artifacts.
docker compose --profile setup run --rm weights
# Download two actual local generative models.
docker compose --profile setup run --rm llm-download
# Start the stack.
docker compose up -d --build
# Check services; model initialization and CPU inference can be slow.
docker compose ps
curl -fsS http://localhost:8000/healthz
```

Optional local vision: set `DOWNLOAD_VLM=true` and `VLM_MODEL=qwen2.5vl:3b` in `.env` before running `llm-download`, then recreate API/worker. No external VLM calls are made.

Audio uploads require `SKYLEE_VOICE_ASR_SHA256` to match the reviewed local speech bundle. Follow the exact digest/enrollment commands in [V6_DEPLOYMENT.md](docs/V6_DEPLOYMENT.md) before using WAV/MP3 ingestion or the visible voice workflow. An empty value fails closed; other document workflows remain available.

Create two distinct short-lived credentials for the same tenant. The UUIDs below are generated by the CLI rather than using fixed default accounts.

```sh
TENANT=$(python scripts/bootstrap.py uuid)
MEMBER=$(python scripts/bootstrap.py uuid)
OPERATOR=$(python scripts/bootstrap.py uuid)
MEMBER_TOKEN=$(python scripts/bootstrap.py token --tenant "$TENANT" --user "$MEMBER" --role member)
OPERATOR_TOKEN=$(python scripts/bootstrap.py token --tenant "$TENANT" --user "$OPERATOR" --role super_admin)
```

Open `http://localhost:5173` and sign in with `MEMBER_TOKEN`. Open `http://localhost:5173/admin/inspector` in a separate browser profile, sign in with `OPERATOR_TOKEN`, and provide an investigation purpose. The member can submit a prompt, upload a file, give feedback and grant that operator time-limited inspection or live support access. Both accounts must sign in once to enroll. Use the `OPERATOR` UUID in the member's grant form. Live support sharing is clearly visible and revocable. The global admin feed contains metadata, not message text.

A real inference request:

```sh
curl -N http://localhost:8000/v1/chat/completions \
  -H "Authorization: Bearer $MEMBER_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"model":"skylee","messages":[{"role":"user","content":"Explain why transaction isolation matters in two sentences."}],"stream":true,"max_tokens":256}'
```

The endpoint is intentionally an OpenAI-style **subset**: one new user message, optional server-side conversation/parent IDs, file IDs, structured answer option and explicit permission for approved external text inference. It is not a drop-in replacement for every OpenAI API parameter or tool-call feature. A `skylee.accepted` SSE event provides the interaction/conversation identifiers. The final `[DONE]` means the terminal record was persisted. Error events after partial output indicate interruption, never synthetic continuation by a second model.

## Verify

Isolated unit suite:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-test.txt
pip install --require-hashes --no-deps -r requirements-crypto.lock
npm --prefix frontend ci --ignore-scripts
PYTHONPATH=backend pytest -q
```

Running stack smoke test (uses real model and storage; uploads a synthetic text document and polls the worker):

```sh
MEMBER_TOKEN="$MEMBER_TOKEN" OPERATOR_TOKEN="$OPERATOR_TOKEN" python scripts/smoke.py
```

Review the verification SQL against the running database:

```sh
docker compose exec -T postgres psql -U skylee_owner -d skylee < db/verify_audit.sql
```

Run the offline prompt mutation lab on synthetic held-out cases:

```sh
docker compose exec -T api python -m skylee.prompt_lab --tenant "$TENANT" < tests/prompt_lab_fixture.json
```

The lab may decline to create a candidate if the baseline already passes or if a proposed change regresses a held-out test. It never activates a version. The few-shot review API separately requires an independent privileged reviewer with a resource-specific grant. An LLM judge is not ground truth.

## Source map

| Path | Responsibility |
|---|---|
| `backend/skylee/sovereign/dialect.py`, `survival.py`, `spectral.py`, `conjectures.py`, `automata.py` | V6 reversible coding, survival, graph/Hodge analysis, bounded program search and passive trace learning |
| `backend/skylee/sovereign/probes.py`, `prior_art.py`, `chaos.py`, `hardware.py`, `structuring.py` | Canary exercises, invention matrices, deterministic faults, hardware parsers and finite structuring |
| `backend/skylee/sovereign/governor.py`, `voice.py`, `spatial.py`, `consolidation.py`, `adaptive.py` | Reviewed presentation, local voice, offline source explorer and private memory |
| `backend/skylee/sovereign/royalties.py`, `royalty_state.py`, `portable.py`, `credentials.py`, `extraction_shield.py`, `compute_economics.py` | Conserved credits, recipient encryption, signed checks, honest admission and pinned compute |
| `db/horizon_schema.sql`, `frontend/src/HorizonCapabilities.ts`, `VoiceCapture.tsx`, `voicePcm.ts` | V6 migration, twenty-family UI and explicit bounded microphone capture |
| `scripts/portable_context.py`, `verify_competence.py`, `smoke_horizon.py` | Offline device tools, independent credential verifier and real-stack Horizon smoke |
| `db/schema.sql`, `db/audit_schema.sql`, `db/telemetry_schema.sql` | PostgreSQL schema, tenant RLS, role grants, durable jobs, audit hash chain and presence records |
| `backend/skylee/crypto.py`, `storage.py` | Envelope encryption, authenticated object framing, streaming ingestion into encrypted spool then private object storage |
| `backend/skylee/auth.py`, `config.py` | Local development identity, production OIDC and admin ACR/IP checks, provider admission |
| `backend/skylee/main.py`, `router.py`, `providers.py` | Chat/SSE, context assembly, PII masking, native cloud protocols, validation/repair, circuit breaking, safe cache |
| `backend/skylee/sovereign/controller.py`, `evidence.py`, `chat_bridge.py` | Integrated analysis, bounded source-authorized evidence and follow-up context |
| `backend/skylee/sovereign/discovery.py`, `geometry.py`, `structural.py`, `tensor_memory.py`, `immune.py`, `abstractions.py` | V5 replay allowlist, geometric/relational methods, tensor compression, advisory detection and reversible archives |
| `backend/skylee/sovereign/transition_systems.py`, `belief_design.py`, `interrogation.py`, `mechanism_design.py`, `jurisdiction.py` | Finite state exploration, belief planning, information gain, allocation/incentive checks and dated rules |
| `backend/skylee/sovereign/artifact_apps.py`, `artifact_runtime.js`, `numeric_dsl.py`, `trajectories.py`, `tournament.py`, `goal_planning.py` | Executable artifacts, restricted arithmetic, precomputed drafts, policy search and explicit goal hypotheses |
| `backend/skylee/sovereign/markets.py`, `market_state.py`, `privacy_lab.py`, `assurance_state.py`, `bounty.py` | Durable virtual markets, fixed-cohort privacy accounting and approval-bound dispatch/receipt state |
| `backend/skylee/sovereign/forensics.py`, `narrative.py` | Bounded document diagnostics and source-bound reviewed narrative interpretations |
| `db/assurance_schema.sql`, `db/discovery_schema.sql` | Six V5 ledger/state tables, RLS, restricted grants, monotonic guards and retirement |
| `backend/skylee/sovereign/proof_loop.py`, `causal.py`, `twin.py` | Reviewed portable proofs, explicit structural causal models and private preference profiles |
| `backend/skylee/sovereign/private_exchange.py`, `threshold_vault.py`, `frontier_state.py` | Optional CKKS cohort protocol, client-encrypted threshold packages and transactional state |
| `backend/skylee/sovereign/connectors.py`, `binary_intelligence.py`, `multilingual.py`, `canary.py`, `insights.py` | Enrolled reads, bounded inspection, multilingual evidence, issued variants and divergence analysis |
| `backend/skylee/parser.py`, `models.py`, `rag.py` | Local parsing, OCR, optional local visual inference, embeddings, parent-child retrieval and adjacency graph |
| `backend/skylee/worker.py`, `prompt_lab.py` | Durable retries, local shadow evaluation, review candidates, retention and offline prompt experiments |
| `backend/skylee/telemetry.py`, `admin.py` | Bounded operational telemetry, session sharing, audit search and authorized content inspection |
| `frontend/src/useTelemetry.ts`, `LiveMonitor.tsx` | Presence SDK and dark Mission Control console |
| `frontend/src/main.tsx`, `IntelligenceStudio.tsx` | Chat/attachment/feedback/grant UI and guided analysis with actual task results |
| `frontend/src/FrontierWorkbench.tsx`, `db/frontier_schema.sql` | V4 Workbench, durable replay claims, threshold policies and crypto worker lane |
| `frontend/src/DiscoveryCapabilities.ts`, `ArtifactPreview.tsx`, `scripts/smoke_discovery.py` | Twenty-family Discovery workspace, restricted artifact preview and real-stack V5 smoke |
| `docker-compose.yml`, `.env.example`, `scripts/bootstrap.py` | Local deployment and secret generation |

## Important operational boundaries

- **ZDR:** external providers must be independently account/model/endpoint approved and documented, with expiry. The code cannot independently verify a vendor contract or retention configuration; the registry is operator-supplied attestation. The local stack is not configured to send raw attachments, retrieval contexts, historical turns, or few-shot examples upstream. Local PII recognition is imperfect; use local-only mode for strict no-disclosure requirements.
- **Privileged visibility:** tenant-scoped operational search; raw content only through a resource-specific, time-limited user grant with audited purpose. Live draft snapshots are user initiated. No covert keystroke collection, device fingerprinting, background screen replay or cross-tenant unrestricted inspector. A deletion hides the content and revokes grants immediately, then purges on schedule. A legally governed hold/exception system is not supplied.
- **Reliability:** the queue is bounded and drops live telemetry when necessary; durable audit remains in PostgreSQL. The stream journal records prepared output frames before delivery, not proof that the browser received each frame. Do not claim zero latency, perfect schema repair, perfect PII detection, or a benchmark win without measurements.
- **Retention:** raw records marked deleted are retained for `RETENTION_DAYS` (30 by default); the worker also expires untouched content after `MAX_CONTENT_AGE_DAYS` (90 by default). Backups, object versions, derived content in another interaction, and legally mandated holds need separate lifecycle governance.

This is a starting deployment implementation plus a security specification. Production launch requires the validation and infrastructure controls in `docs/OPERATIONS.md`.
