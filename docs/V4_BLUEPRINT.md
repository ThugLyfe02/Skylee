# Skylee V4: verified frontier workflows

## Release objective

V4 extends the V3.1 sovereign gateway with thirty durable operations, a Frontier Workbench and direct integration into Intelligence Studio. The complete registry now has eighty typed operations. This release turns the latest ten requested feature families into bounded, inspectable workflows whose outputs retain their inputs, authority, assumptions and expiry.

The implementation is runnable source with real algorithms and executable regression coverage. It is not a certified production deployment. The [validation record](../VALIDATION.md) states exactly what ran, including actual cryptography and PostgreSQL, and what requires a deployed stack. The [capability matrix](V4_CAPABILITY_MATRIX.md) distinguishes implemented mechanisms from larger research objectives.

## 1. Architecture and trust boundaries

```mermaid
flowchart TD
    subgraph Client[Owner-controlled clients]
        W[Frontier Workbench]
        I[Intelligence Studio]
        K[Crypto ceremony CLI]
    end
    subgraph Gateway[Private gateway]
        A[Identity and typed admission]
        D[Encrypted tasks and lineage]
        G[General worker]
        C[Dedicated crypto worker]
        F[Publication transaction]
    end
    subgraph Computation[Bounded computation]
        P[Proof and causal engines]
        U[Utility and divergence]
        R[Local multilingual synthesis]
        E[Enrolled connector and analyzer]
    end
    subgraph Data[Private data services]
        DB[PostgreSQL encrypted records]
        O[Encrypted object store]
        L[Local model runtime]
    end
    W --> A
    I --> A
    K --> A
    A --> D
    D --> G
    D --> C
    G --> P
    G --> U
    G --> R
    G --> E
    R --> L
    P --> F
    U --> F
    R --> F
    E --> F
    C --> F
    F --> DB
    F --> W
    F --> I
    G --> O
```

The diagram separates a worker lane from a cryptographic security boundary. The dedicated crypto container reduces shared credentials and work contention. It does not provide an enclave, MPC, oblivious memory access or a proof of hostile-native-parser safety. External connector and analyzer access uses separate operator enrollment and network controls. All new LLM synthesis stays local through the existing bounded router; these workflows do not silently enroll an external model.

The pre-existing chat gateway retains its explicit external-inference consent, provider enrollment and ZDR account/endpoint configuration boundary. A local signature or ciphertext receipt does not prove that an independent upstream service erased its copies. Provider retention remains an account, endpoint, contract and operational-verification requirement.

### Durable task lifecycle

```mermaid
stateDiagram-v2
    [*] --> Queued: Typed request and consent snapshot
    Queued --> Running: Leased worker claim
    Running --> Queued: Retryable failure
    Running --> Complete: Source, consent, lease and expiry checks
    Running --> Failed: Permanent failure or exhausted attempts
    Queued --> Cancelled: Owner or consent withdrawal
    Running --> Cancelled: Publication permission revoked
    Complete --> Cancelled: Consent revision changes
    Complete --> [*]
    Failed --> [*]
    Cancelled --> [*]
```

Admission validates the Pydantic operation schema, bounds the request at 8 MiB, captures required consent revisions and encrypts the task input before queue insertion. An owner may have at most sixteen queued/running tasks. An idempotency UUID binds one operation and its canonical payload; reusing it with different content is rejected.

The worker claims a lease and a new generation, then executes trusted bounded code. New records are staged under that generation. The publication transaction locks and rechecks current sources, consent revisions and lease ownership; applies durable replay/policy effects; encrypts the result; checks the fence again; and performs a final state/generation/expiry-guarded update. A failure rolls back the publication transaction. Computation may finish after cancellation, but it cannot publish as an authorized completed result.

Runtime source snapshots include exact payload hashes and citation offsets. Source withdrawal remains transitive through parent lineage. Revoking and re-enabling permission creates a new revision rather than reviving an old grant. Expiry-sensitive artifacts and operator approvals register deadlines against the authoritative database clock, including time spent waiting for source locks or encrypting the final result.

## 2. Data model and migration

The release uses the existing encrypted `sovereign_records`, `sovereign_tasks`, `sovereign_consents`, source-lineage tables, audit ledger and PostgreSQL job queue. It adds only the policy state that needs atomic database enforcement.

| Object | Purpose | Invariants |
|---|---|---|
| `sovereign_crypto_claims` | Durable consumption of signed crypto statements | Unique tenant/owner/namespace/nonce; owner-bound record FK; no worker UPDATE or DELETE grant |
| `threshold_vaults` | Armed/released/cancelled/expired policy state | Immutable package and recovery bindings; monotonic revision; bounded heartbeat; release-window checks |
| `threshold_monotonic_v4()` | Database defense for vault transitions | Terminal rows cannot be rearmed; policy identity cannot change; a heartbeat cannot move release earlier |
| `claim_job(text)` | General and crypto work separation | Only the crypto lane claims cohort import/evaluation; general workers exclude those operations |
| `frontier_maintenance()` | Retire unserviceable armed policies | Expiry or loss of the original consent/source record ends eligibility |

Sensitive CKKS packages, contributions, results and threshold envelopes stay in encrypted records. The policy table contains no secret key or share. Tenant RLS is defense in depth; service queries also bind owner identity. Database superusers remain a trusted infrastructure boundary for metadata and availability. They cannot be made powerless merely by adding an application SQL policy.

For an existing V3.1 instance, apply **only `db/frontier_schema.sql`** as the migration owner after backup. For a fresh database, `db/schema.sql` includes the full ordered schema. The V4 migration is idempotent in the tested existing-schema environment. The fresh-install schema is not an upgrade script. See [deployment](V4_DEPLOYMENT.md) for exact commands and role requirements.

## 3. The ten integrated capability families

### Encrypted contributor convergence

The optional experiment uses real TenSEAL CKKS encrypted vectors under one trusted cohort custodian. Fixed parameters admit at most 384 dimensions. A signed cohort contains three to six distinct members and their declared diversity labels. Each member supplies one signed, cohort/model/context-bound contribution. Evaluation computes a fixed aggregate over all pairs, never arbitrary subsets or individual pair-score queries. The custodian turns the encrypted aggregate into a coarse signed verdict; the gateway verifies and imports it for the enrolled contributors.

The gateway has the public context rather than the custodian secret. Signatures bind origin and protocol context, not honest embedding generation or non-collusion. A custodian holding the key can decrypt individual contributions. The experiment is disabled by default and deliberately does not advertise a blind auction, threshold FHE, MPC, differential privacy or ORAM. [Crypto protocol guide](V4_CRYPTO.md).

### Portable source-bound proofs

A local model may propose a rational linear encoding of selected source quotations. The proposal retains symbol meanings, unit labels, premise interpretations and source hashes. An owner explicitly approves one exact proposal digest. The checker first proves the premises are consistent, then produces either an implication certificate or a counterexample. Inconsistent premises yield their own status and never become a useful affirmative claim.

The implementation uses exact rational arithmetic and bounded Fourier–Motzkin elimination. A portable standard-library verifier independently checks certificates, witnesses and optional complete source snapshots. Tests compare generated cases against exact vertex enumeration and real Z3. This does not execute Lean/Coq, arbitrary generated code or unrestricted SMT-LIB. The proof establishes the reviewed encoding's implication, not the truth or completeness of a legal/tax/engineering interpretation. [Proof and causal guide](V4_PROOF_CAUSAL.md).

### Structural causal intervention and counterfactuals

An owner approves a finite, source-bound linear additive-noise SCM with explicit graph, coefficients, units, time indices and noise distributions. An intervention replaces a node's equation. Paired simulations share exogenous noise between worlds and report model means, Monte Carlo error and outcome quantiles separately. Fully observed unit counterfactuals use exact abduction, action and prediction, retaining the same reconstructed residuals.

The engine replays stored requests before supplying a result to synthesis. It does not infer causation by extracting co-occurrence edges from documents, discover industry-scale DAGs or estimate all omitted causal uncertainties. Graph structure and coefficients remain reviewable assumptions. [Proof and causal guide](V4_PROOF_CAUSAL.md).

### Recipient canaries

An owner issues signed recipient-specific variants and retains a private encrypted recipient manifest. UTF-8 issuance preserves the original bytes as a prefix and appends a visible receipt. PDF issuance preserves content pages and appends a receipt page; the serialized PDF bytes change. The engine never secretly changes numbers, contractual wording or mathematical inputs.

Inspection checks explicitly selected owner-authorized issuances and distinguishes exact artifact equality from token presence. A copied token does not identify the person who leaked it. Removal, retyping, OCR and third-party rewriting can defeat a visible receipt; this module makes no robust watermarking claim. Downloaded artifact lengths and hashes are checked by the Workbench.

### Private utility profiles

Explicit pairwise choices over declared features feed an L2-regularized logistic optimizer with Newton/line-search convergence checks. Training and held-out decisions must use separate groups, contexts and source identifiers. Activation requires a held-out threshold and an owner-approved immutable profile with expiry. Both `memory` and `training` consent are needed for fitting.

Approved weights can rank supplied alternatives and guide Studio's presentation preferences. They do not recover a person's true utility function, authorize action on their behalf or make their judgments correct. This is a transparent pairwise preference model; the release does not represent it as MaxEnt IRL, personal LoRA serving or behavioral impersonation.

### Binary, capture and SQLite inspection

Local bounded parsers inspect actual ELF, PE, PCAP, PCAPNG and SQLite bytes, retaining file hashes and source provenance. They check framing and sizes before reading content and never execute an uploaded binary. SQLite access uses bounded inspection rather than arbitrary supplied queries. Safe inspection reports can enter the document retrieval pipeline.

Deeper analysis uses an operator-enrolled, hash-bound program through the separate isolation broker. The repository includes a Ghidra/tshark analysis runtime recipe and bounded Ghidra function-export script. Executing them requires the separately provisioned image, policy, mTLS and host isolation. Those binaries and the broker were not run here. [Connector and binary guide](V4_CONNECTORS_BINARY.md).

### Multilingual evidence collection and retrieval

Exact-URL allowlisted public collection attaches caller-declared language, jurisdiction and publication metadata. Local translation protects literal numbers, URLs and citations; it rejects newly introduced protected literals. The original passage and source binding remain attached. Metadata supplied by a caller is not transformed into independently verified provenance.

Cross-lingual retrieval uses bounded local query translation, Unicode-aware lexical tokens/CJK bigrams and reciprocal rank fusion over selected records. This is an implemented retrieval path, not a claim of deployed SONAR or 200-language embedding quality. Semantic translation fidelity still needs evaluation on the deployment's model and language set.

### Threshold recovery and timed policy

The owner-side CLI encrypts a package and splits its wrapping key using Shamir sharing. Each custodian's share is encrypted to their X25519 key. The gateway stores opaque ciphertext and a signed recovery policy. A durable heartbeat postpones release within its allowed lifetime; cancel and expiry are terminal. Automatic due work can produce a short-lived signed release certificate, which the custodians bind into their release capsules.

Recovery needs the configured quorum, the intended recovery key and the same exact current certificate/revision. The local package sealer necessarily handles the initial key/shares. Exported shares, quorum-recovered plaintext and previously released copies cannot be revoked by changing a server record. This is neither CP-ABE nor a hardware-enforced time lock. [Crypto protocol guide](V4_CRYPTO.md).

### Empirical divergence analysis

The owner supplies a normalized categorical baseline and source-bound observations with declared independent groups. Duplicate groups cannot multiply support. The engine computes KL, Jensen–Shannon and total-variation distances, a smoothed categorical posterior and seeded conditional credible intervals. Support mismatches produce an explicit infinite-KL status instead of a finite invented number.

Divergence measures disagreement with a specified baseline. It is not truth, guaranteed profit, calibration of a forecast or access to a model's hidden internet prior. No contrastive-logit serving is claimed.

### Restricted schema-derived connectors

The compiler admits a bounded JSON OpenAPI subset and derives a typed operation manifest and deterministic TypeScript client. GraphQL, Postman and YAML compilation are outside this release. Only an operator can enroll the exact specification digest, owner, origin, operation IDs, credential reference, expiry and explicit read-only attestation. Documents cannot grant themselves permission to contact a host or use a token.

Execution validates schemas, operation types and sizes; pins DNS/IP resolution; blocks disallowed addresses, redirects, mutations and unapproved URLs; bounds responses; and rejects reflected secrets. GET semantics alone cannot prove that a vendor API has no side effects. No arbitrary generated client code is run, and no universal formally verified connector or live credential-destruction attestation is claimed. [Connector and binary guide](V4_CONNECTORS_BINARY.md).

## 4. One synthesis path

```mermaid
flowchart TD
    S[Selected source snapshots] --> P[Checked proof]
    S --> C[Approved causal computation]
    U[Approved utility profile] --> A[Intelligence controller]
    P --> V[Recheck certificate and source bindings]
    C --> R[Replay exact model and request]
    V --> A
    R --> A
    A --> L[Local synthesis and bounded critique]
    L --> Q[Citation and computation validation]
    Q --> F[Current publication fence]
    F --> I[Saved analysis and authorized chat context]
```

The controller accepts up to two checked proof records, two causal records and one approved utility profile, in addition to its existing evidence and optional computation inputs. A record ID cannot be smuggled between roles. Conditional processing consent is captured at admission. Mandatory computations must fit in context; truncating away a caveat or equation is not a fallback.

The Workbench exposes the actual operation catalog, scoped consent state, typed JSON input, durable task history, cancellation, result inspection and verified artifact downloads. Its source-binding helper uses the server's canonical payload digest and Unicode character offsets. Completed records can move directly into Studio in their correct role. A proof bundle can be exported separately for the independent verifier. Unsaved Workbench input survives navigation to the Permissions screen.

## 5. What compounds and what must be measured

Reusable value comes from explicitly authorized source lineage, reviewed formal encodings, versioned causal assumptions, declared preference observations and verified connector manifests. Each is inspectable and revocable inside the platform. The system does not assume that new private data may be shared across users or used for training merely because it arrived at the gateway.

The appropriate release measurements are task correctness, citation integrity, permission revocation, expiry behavior, schema failure rates, retrieval quality by language/domain, cryptographic error margins, broker isolation, resource cost and latency under load. The source tests establish several correctness properties; they do not establish comparative model superiority or a production SLA.

The critical production gates are a fresh deployed-stack test, connected concurrent PostgreSQL tests, real object/Redis outage handling, actual model and OCR initialization, broker isolation, operator identity/network policy, live provider qualification where external inference is enabled, an independent crypto review before enabling encrypted cohorts, and representative quality/load evaluation. These gates are operational work, not user-facing claims to be satisfied by a signed JSON receipt.

## Primary references for the engineering scope

- [Microsoft SEAL security guidance](https://github.com/microsoft/SEAL/blob/main/SECURITY.md): CKKS decryption, authentication and circuit-privacy caveats motivate the experiment's restricted scope.
- [Z3 arithmetic](https://microsoft.github.io/z3guide/docs/theories/Arithmetic/): mathematical real/integer arithmetic differs from floating point; arbitrary nonlinear reasoning has different completeness limits.
- [DoWhy counterfactuals](https://www.pywhy.org/dowhy/v0.12/user_guide/causal_tasks/what_if/counterfactuals.html): recovering residual noise and holding it fixed needs explicit structural assumptions.
- [Maximum Entropy Inverse Reinforcement Learning](https://www.cs.cmu.edu/~bziebart/publications/maxentirl-bziebart.pdf): the IRL setting uses behavior under a sequential decision model; the shipped pairwise utility fit is a different, narrower mechanism.
- [On the Reliability of Watermarks for Large Language Models](https://arxiv.org/abs/2306.04634): watermark robustness is an evaluated property under specified transformations, not a guarantee that visible canaries survive arbitrary rewriting.
