# Skylee V3 — Sovereign intelligence workflows

V3 extends the supplied V2 platform. It adds typed, durable operations, an owner-facing Sovereign Lab, local adversarial review in chat, explicit memory recall, source-linked learning, verifiable computation, permissioned knowledge exchange, and software-signed receipts. The repository contains working implementations and separately configured runtime integrations. It does not assert that every experimental idea has demonstrated a capability gain or that a local test run certifies a production deployment.

## Architecture blueprint

```mermaid
flowchart TD
  UI["Workspace and Sovereign Lab"] --> ID["OIDC, owner scope and consent"]
  ID --> EDGE["FastAPI admission"]
  EDGE --> LEDGER["Encrypted PostgreSQL ledger"]
  EDGE --> OBJECTS["Private encrypted object vault"]
  EDGE --> CHAT["Retrieval and context assembly"]
  LEDGER --> QUEUE["Leased durable jobs"]
  QUEUE --> CONTROL["Typed workflow controller"]
  CONTROL --> KNOW["Documents, graph and memory"]
  CONTROL --> VERIFY["Formal solver and simulations"]
  CONTROL --> LOCAL["Local models and review DAG"]
  CONTROL --> BROKER["mTLS execution broker"]
  BROKER --> SANDBOX["gVisor, no network, bounded resources"]
  CHAT --> LOCAL
  CHAT --> EGRESS["Approved stateless egress"]
  EGRESS --> PROVIDER["Approved upstream account"]
  KNOW --> BARRIER["Lease, consent and source barrier"]
  VERIFY --> BARRIER
  LOCAL --> BARRIER
  SANDBOX --> BARRIER
  BARRIER --> RESULTS["Encrypted results and provenance"]
  RESULTS --> UI
  RESULTS --> LEARN["Explicit preferences and holdout datasets"]
  LEARN --> EVAL["Offline training and regression evaluation"]
  EVAL --> REVIEW["Independent CI qualification"]
  REVIEW --> RELEASE["Separate blue/green controller"]
  RELEASE --> LOCAL
```

The egress path is separate from the local workflow path. V3 workflows never enable external inference. Existing V2 chat permits approved external inference only when the request, server policy, provider approval and context policy all permit it. Private documents, history, examples and V3 memory remain on local inference. Provider account approval is an administrative control, not a machine-verifiable deletion certificate.

The shipped provider adapters are local OpenAI-compatible Ollama/vLLM, OpenAI Chat Completions, OpenRouter Chat Completions, and, as of V3.1, native Azure OpenAI, Bedrock ConverseStream and regional Vertex streaming. See [V31_PROVIDERS.md](V31_PROVIDERS.md) for exact enrollment, authentication, protocol controls and retention limitations. [V31_INTEGRATION.md](V31_INTEGRATION.md) describes the new integrated analysis workflow and source-bound follow-up chat. The durable workflow queue uses leased PostgreSQL jobs, and audit partitions use PostgreSQL's native partitioning; this archive does not install Temporal/Celery or pg_partman. These are explicit implementation choices, not claims that those other services have been integrated or tested.

### Trust and encryption boundaries

Submitted prompts, exact compiled requests, PII maps, output frames, parsed document pages, workflow inputs/results, memory, learning datasets and contribution fields use the existing record-level envelope vault. AES-GCM additional authenticated data binds tenant, owner, resource and purpose. Production envelope keys use KMS; the local profile uses a generated development master key. The object vault uses authenticated encrypted framing, with SSE-KMS required by production settings.

Raw content is not written to ordinary diagnostics. Some V2 retrieval projections are locally redacted plaintext to support lexical and vector search. Redaction is not anonymization: uncommon phrases, unrecognized entities and embeddings can remain sensitive. Database administrators must therefore be treated as privileged infrastructure operators even when they lack payload decryption keys. Service administrators with application/KMS privileges are part of the trusted computing base. A real confidential-compute deployment would change that boundary; the ordinary Compose deployment does not.

The execution broker runs on a **separate host**. The gateway never receives a Docker socket and never evaluates generated Python locally. The broker checks its configured runsc binary digest, fixed image digest, mTLS identity and resource capabilities; the sandbox has no network. Those checks identify the configured software stack. They are not hardware remote attestation or a guarantee against every kernel/hypervisor flaw.

### Request and result lifecycle

1. A signed identity determines the tenant and owner. Optional uses default off. Inputs are validated against the exact operation's Pydantic schema.
2. Admission encrypts the input and inserts the task and queue job in one PostgreSQL transaction. Idempotency keys bind to a canonical operation/payload hash. Reusing a key with different content fails. An owner can have at most 16 queued/running workflows.
3. The worker claims a leased job, carries a unique generation token, and rechecks the consent revisions captured at admission. The workflow deadline is 240 seconds; local inference has an independent 180-second budget, two concurrent calls, six reserved model calls and 16,384 reserved output tokens. Structured repair reserves its three-call worst case.
4. New records remain staged and generation-bound. Raw parent references are owner-checked. Shared ancestors resolve only through explicitly published workspace contributions. Publication fields, private evidence and private identities have separate representations.
5. Before results become active, the transaction checks the current job lease, current task generation, consent revisions and source liveness. Matching side effects are applied in this same commit. Cancellation or withdrawal prevents publication even if isolated work continues until its deadline.
6. Result reads validate source dependencies again. Source deletion invalidates derivatives across records, conversation attachments/history, memory-backed interactions, training examples and shared publications. Retention maintenance scrubs expired encrypted payloads. Exports already downloaded and weights already trained cannot be recalled by database revocation; such artifacts require independent retirement.

The queue gives recoverable, bounded, at-least-once execution. It does not promise exactly-once external effects. The sandbox protocol carries request identity/digests, and public research is read-only and allowlisted. Partial artifacts remain unpublished. Network delivery cannot retract a frame that a user already received; authorization checks linearize before publication.

### Chat integration

`POST /v1/chat/completions` retains its V2 SSE contract and adds:

- `assurance: "standard" | "review" | "dialectic"`. Standard mode streams normally. Review builds a draft, critiques it, synthesizes a response and checks citation identifiers before publishing. Dialectic additionally runs an independent alternative. The controller exposes the actual distinct-model count; a second sample from the same model is not labeled independent model consensus. Reviewed modes buffer the full draft, trading time-to-first-output for pre-release review.
- `use_memory: true`. Requires the owner's current memory consent. Only that owner's selected, decayed memories are considered. Memory text is labeled an untrusted owner assertion, not factual evidence. The compiled request retains memory IDs, and per-frame checks prevent further publication after a source or consent is withdrawn.
- `skylee.assurance` and `skylee.receipt` SSE events. The owner can fetch an encrypted-at-rest receipt from `/v1/interactions/{id}/receipt`.

Review and structured mode are separate modes in this release. There is no midstream replacement of already delivered text or automatic rewriting of a completed answer. A critic can miss errors. Citation identifier integrity establishes that an identifier was supplied; it does not prove that an entire sentence follows from its cited text.

## The eight V2 intelligence advantages, retained and extended

| Engine | V2 implementation retained | V3 extension |
|---|---|---|
| Epistemic Intelligence Engine | Citation coverage, conflicts and exact quote checks | Reviewed answers, explicit correction certificates, truthful receipt scope |
| Temporal Knowledge Graph | Owner-scoped dated assertions and effective-date retrieval | Evidence-linked hyperedges, temporal dossiers and document dependency graphs |
| Counterfactual Evaluation Engine | Paired frozen-fixture baseline/candidate evaluation | Seeded scenario evaluation, exact formal counterexamples and offline steering comparisons |
| Adaptive Retrieval Controller | Dense/sparse/graph retrieval and bounded expansion | Hypergraph RRF, source-scoped standing queries and memory recall |
| Context Information-Density Optimizer | Budget-aware context packing and parent/child retrieval | Hierarchical memory lineage and explicit memory selection |
| Intelligence Regression Firewall | Independent evaluation prerequisites and expiring qualification | Signed tool releases and a separate CI release controller; unqualified candidates cannot activate themselves |
| Causal Failure Observatory | Stage traces, retries and diagnosable failure categories | Durable workflow diagnostics and assumption-labeled stress simulations |
| Model Market & Compute Scheduler | Deterministic candidates, qualification, context/cost admission and leases | Shared workflow budgets, optional private vLLM endpoint and explicit prediction/precompute |

The term “causal” does not make a trace correlation a causal identification result. Simulations and model scores retain their assumptions and evidence basis.

## Capability map for the expanded specification

“Implemented” below describes software paths in this archive. Model-driven paths still need local weights; external runtimes need their separately configured hosts. Test evidence and deployment prerequisites are in the companion reports.

| Requested capability | Delivered behavior | Boundary or further experiment |
|---|---|---|
| Burn-after-reading enclave | Recipient-only KMS adapter, PCR0-bound Terraform policy, truthful receipt fields | No automatic enclave-per-tab runtime. No proof of upstream deletion or RAM erasure from Python/tab-close events. |
| Shadow knowledge distillation | Local structured graph extraction, exact evidence quote checks, hypergraph traversal and reciprocal rank fusion | Cross-owner use requires selected publication. No secret master graph or claimed 40 ms latency. |
| Synthetic preference/DPO flywheel | Exact submitted-edit pairs, low-confidence behavior signals, source-group holdout export, local DPO/ORPO LoRA CLI | Copies/dwell time do not become gold labels. Training is explicit and model promotion is separate. |
| Red-team twin | Local draft/critique/synthesis DAG with pre-release validation | No claim that a critique proves correctness; no proprietary-model hidden-state access or entropy-gated MCTS. |
| Cognitive-twin continuity | Owner memory, exponential decay, explicit pinned principles, expiry and exact lineage | Not an unrestricted personal dossier; recall is bounded and fallible. |
| Ambient cross-pollination | Descriptive tag-density trends over explicitly contributed data | Not covert market intelligence, anonymity certification or a BERTopic performance claim. |
| Cache/micro-model routing | Exact-context cache, deterministic V2 routing, budgeted local precompute, optional vLLM deployment | Semantic similarity alone cannot substitute answers. No zero-cost or guaranteed speculative-decoding speedup. |
| Sandboxed artifacts | Real mTLS broker, fixed runsc/image identities, bounded code/tests/files, artifact digest verification | Requires dedicated gVisor host. No host fallback. Assertions prove only what they test. |
| Proof-of-signal gate | Identity-controlled access, owner queue limits, explicit input-readiness diagnostics | No user worth/intelligence classifier or fabricated sub-15 ms admission benchmark. Invitations stay with your identity provider. |
| AST self-rewriting core | Exact snapshot patch proposals, AST fingerprints, isolated baseline/candidate tests and independently signed CI-controlled blue/green deployment | Candidate generation cannot self-approve. The separate controller requires a pinned policy/template and independent correctness, security and holdout evidence. No real cluster cutover was performed here. |
| Latent activation vault | Offline contrastive vector extraction and norm-bounded paired steering evaluation | Research harness; not SAE feature interpretation, “injected expertise” or production activation steering. |
| Self-play gym | Seeded formal problems with independently checked witnesses/certificates and verified negative cases | No claimed millions of trajectories, autonomous GRPO or recurring model merge without evaluation. |
| PDF vision forensics | Actual PDF metadata/layer/hidden-text/redaction diagnostics, existing OCR/Docling pipeline | Diagnostics do not reconstruct genuinely removed data or establish authenticity; no 98% OCR guarantee. |
| Dynamic agent topology | Typed acyclic review/dialectic plans, bounded concurrency, deadlines and failure propagation | Policy-compiled topology, not a trained reinforcement-learning meta-controller. |
| Split-knowledge inference | Local PII and explicit-term privacy planner with encrypted mappings and risk labels | Plans do not dispatch shards. Pseudonyms are not FHE/secret sharing; numerical relationships are not promised. |
| Predictive pre-computation | Owner transition statistics, explicitly approved next actions, pinned-local speculative outputs and exact frozen-context eligibility | No automatic unseen follow-up spending, opaque mind-reading or cross-user cache reuse. |
| Epistemic immune index | Owner correction rules, source-quote verification, expiry and bounded checks | Assertions remain scoped and reviewable; no universal hallucination immunity or midstream erasure. |
| Shadow-twin simulation | Reproducible bounded Monte Carlo, rational expression DSL, sampling intervals and assumption record | Conditional scenario analysis, not calibrated real-world causal prediction or arbitrary human-agent simulation. |
| Hierarchical/infinite memory | Source-linked hierarchical summaries and existing context compaction | Lossy/bounded compression; no infinite context, gist-token equivalence or near-perfect recall claim. |
| Dark-data research | Explicit gap ranking, exact URL allowlist, DNS/IP-pinned HTTPS, bounded fetches and durable scheduled plans | Private prompts never become external search strings. This is approved-source retrieval, not unrestricted autonomous crawling. |
| Ambient local sync | Opt-in rooted-folder agent, mTLS for remote service, symlink-safe reads and no-overwrite artifact output | No clipboard/keystroke capture. Local agent is Python/POSIX, not a Rust/CRDT daemon or automatic desktop rewrite. |
| Private matchmaking | Workspace-scoped published offers, bidirectional similarity candidates and atomic double opt-in | Not cryptographic PSI or zero knowledge. Offered text is visible by explicit permission; identity disclosure requires both acceptances. |
| Formal co-processor | Exact rational linear constraint solver, independently checked SAT witnesses/UNSAT certificates | Proves properties of the supplied encoding. Natural-language requirements are not automatically proven correct; arbitrary Lean/CVXPY domains are outside this DSL. |
| Counterparty dossier | Explicitly selected entity keys/labels, evidence and valid-time assertions in owner-private graphs | No cross-customer behavioral profiling or unsupported probabilistic entity merges. |
| Dialectical collider | Multiple local alternatives when configured, structured critique/synthesis, Brier scoring and log opinion pooling | Owner-reviewed labels can be wrong; correlated models can agree incorrectly. Pooling is not factual proof. |
| Living document dependencies | Canonical content hashes, Merkle roots, typed dependency DAGs, revision comparison and downstream impact | No automatic mutation of arbitrary spreadsheets or legally binding documents. |
| Micro-domain LoRA cartridges | Local preference training artifacts, explicit research manifests, optional private vLLM LoRA serving | No unmeasured 5 ms swaps, automatic adapter fusion or unrestricted live adapter loading. |
| Omission detector | Explicit reference checklist and graph-completeness differences tied to selected evidence | Flags missing specified structure, not malicious intent or all possible omissions. |
| Provenance receipts | Salted content commitments, domain-separated Merkle root, Ed25519 signature and pinned-key verifier | Software gateway statement, not hardware inference attestation, upstream deletion proof or public transparency-log anchoring. |
| Reverse RAG | Persistent, expiring owner queries evaluated against approved publications/public sources | Explicit scans yield review candidates. No legal conclusion or automatic external notifications. |
| Black-swan stress tests | Seeded bounded shocks, deterministic expression evaluation, uncertainty intervals and stored results | No implied empirical calibration or causal identification without observed data and an appropriate model. |

## Database schema

`db/schema.sql` initializes the complete platform and includes `audit_schema.sql`, `telemetry_schema.sql`, `intelligence_schema.sql` and `sovereign_schema.sql`. V3 is additive and independently rerunnable.

| V3 relation | Purpose |
|---|---|
| `sovereign_consents` | Per-owner opt-ins, versioned changes and revocation |
| `sovereign_tasks` | Encrypted request/result, idempotency, consent snapshot, source sets, lease generation and state |
| `sovereign_records` | Encrypted content/metadata, type, private/shared ancestry, generation staging and revocation |
| `sovereign_contributions` | Separately encrypted, explicitly selected publication fields and current grant/expiry |
| `sovereign_matches` | Canonically ordered parties, pending/accepted state and encrypted candidate summary |
| `sovereign_receipts` | Owner-only signed software records linked to an interaction |
| `interaction_logs.sovereign_source_ids` | Exact memory/artifact lineage used in a conversation turn |

Tenant RLS and exact owner predicates are both used. Application and worker database roles have different V2 privileges; both receive the V3 relations they need. Database roles are service credentials, not end-user logins. The database owner/superuser remains outside RLS protection, so OS/network/KMS controls matter.

The existing audit log is append-only at the application-role boundary and hash-chained. The owner/superuser can change database state; a separately operated immutable checkpoint/log would be required to detect every privileged rewrite. This release does not claim a public Rekor/Trillian anchor that has not actually been published.

## API and console

`/lab` is an authenticated React workbench: live operation catalog, input schemas, JSON editor, durable job status, encrypted result inspection/export and explicit consent controls. It displays actual API responses; it has no simulated user counts or successful-inference fixtures.

| Endpoint | Behavior |
|---|---|
| `GET /v1/sovereign/capabilities` | Live registry and exact input schemas, defaults and receipt public key |
| `GET/PUT /v1/sovereign/consents[/scope]` | Inspect or explicitly change optional uses |
| `POST /v1/sovereign/tasks` | Validate/encrypt/queue with a UUID idempotency key |
| `GET /v1/sovereign/tasks[/id]` | Owner task list or provenance-checked result |
| `DELETE /v1/sovereign/tasks/id` | Cancel publication and invalidate derived records |
| `GET /v1/sovereign/records?kind=...` | Owner record metadata by type |
| `GET/DELETE /v1/sovereign/records/id` | Read or revoke an owner record and its derivatives |
| `GET/DELETE /v1/sovereign/contributions[/id]` | Inspect or withdraw the owner's explicit publications |
| `GET /v1/sovereign/matches` | Participant-visible matching state |
| `GET /v1/interactions/id/receipt` | Signed gateway receipt for an owned interaction |

The generated `docs/operation_catalog.json` is a snapshot of every operation's exact Pydantic schema. It includes examples of the shape, constraints and consent scope without duplicating hand-maintained request models in the UI.

## Deployment and verification

Use `docs/V3_RUNBOOK.md` for clean installation, V2 migration, credentials, runtime configuration and test commands. Separate guides describe the execution broker, local training/research harness, knowledge pipeline and independently operated release controller. The validation report distinguishes actual unit/property/PDF/database/transport-contract checks from unrun model inference, GPU training, hardware attestation, real Kubernetes release and full Compose deployment.

None of the new local model calls use provider training APIs. Any production activation still requires real workload evaluation, independently controlled release approval, deployment monitoring and rollback evidence. This release supplies mechanisms for gathering that evidence; it does not invent it.

## Primary technical references

- AWS KMS attested calls and recipient-only ciphertext: https://docs.aws.amazon.com/kms/latest/developerguide/attested-calls.html
- Nitro measurements and policy conditions: https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html
- gVisor security scope: https://gvisor.dev/docs/architecture_guide/security/
- OpenAI API retention controls and ZDR eligibility: https://developers.openai.com/api/docs/guides/your-data
- vLLM speculative decoding constraints: https://docs.vllm.ai/en/latest/features/speculative_decoding/
- TRL DPO/ORPO: the offline runner pins a reviewed API version; see `docs/V3_LEARNING.md`.

These references explain external mechanisms. The code, migration and test report are the evidence for what this repository actually implements.
