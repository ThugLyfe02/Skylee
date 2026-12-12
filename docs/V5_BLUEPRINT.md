# Skylee V5: discovery and executable decision systems

V5 adds **61 typed operations across twenty capability families**, bringing the platform to **141 registered operations**. It adds `/discovery`, fifteen families of checked-result replay in Intelligence Studio, an offline interactive artifact compiler, and six PostgreSQL tables for private benchmark accounting, external-task intents and virtual-credit markets. Application version: **0.5.0**; sovereign capability version: **5.0**.

The existing ingestion, encrypted owner vault, provider enrollment boundary, hybrid retrieval, intelligence engines, telemetry and V4 workflows remain in the release. All new inference paths use the existing local-only workflow router. New numerical and discrete methods execute real algorithms over bounded, source-linked inputs; they are not simulated API responses.

## Architecture

```mermaid
flowchart TD
  subgraph Client["Owner workspace"]
    D["Discovery Studio"]
    I["Intelligence Studio"]
    A["Isolated artifact frame"]
  end
  subgraph Gateway["Authenticated private gateway"]
    P["Typed admission and permissions"]
    Q["Encrypted task queue"]
    R["Source and consent fence"]
  end
  subgraph Workers["Bounded workers"]
    M["Geometry and decision methods"]
    L["Local inference budget"]
    V["Replay and witness checks"]
  end
  subgraph Vault["Private storage boundary"]
    S["Encrypted sources and lineage"]
    C["Immutable result records"]
    G["Privacy and market ledgers"]
  end
  D --> P
  I --> P
  P --> Q
  Q --> M
  Q --> L
  S --> M
  S --> L
  M --> V
  L --> V
  V --> R
  R --> C
  R --> G
  C --> I
  C --> A
```

The artifact frame receives a compiled declarative model. A fixed hash-pinned JavaScript runtime evaluates bounded arithmetic, simulations and exports. It has no same-origin privilege, no network permission and no arbitrary generated-code evaluator. Exported Python uses the same restricted data representation.

External evidence dispatch is a separate path. It requires an operator-enrolled exact HTTPS endpoint, owner approval of the exact sanitized task and budget, and a durable intent committed **before** network transmission. An ambiguous transmission remains `unknown`; it is not automatically repeated. Provider receipts bind request identity and state but do not certify the quality of external work.

## Computation contract

Every replayable calculation has five distinguishable parts:

1. **Evidence:** current owner-authorized source IDs, full payload hashes, exact JSON pointers, code-point offsets and original quotations.
2. **Model:** explicit assumptions, variables, units, probability tables, graph structure, rule definitions or formulas. An owner approval binds the encoding; it does not establish its truth.
3. **Execution:** bounded search, arithmetic, transport, decomposition, inference or sampling. Exhausted search bounds are reported or rejected; partial searches are not labeled exhaustive.
4. **Result:** a counterexample, certificate, witness, numerical error, posterior, archive, report or draft with the applicable authority limits.
5. **Publication:** source/consent revisions, task generation, job lease and time windows are checked again in the transaction that activates staged records and publishes the encrypted result.

Replayable records are limited to **256 KiB canonical JSON**, leaving room under the source reader's 512 KiB encrypted-record admission. A reader admits at most 128 sources and 2 MiB aggregate decrypted data. The controller retains each adapter's required context in full; if it cannot fit the chosen synthesis context, the request fails with a bounded error. Decision, artifact, trajectory, tournament, market and goal adapters include their models, assumptions and requests. Geometry, tensor, archive and detector adapters verify the larger representation and supply a bounded summary; dense vectors, tensor cores and transport plans are not all sent to the language model.

## Twenty implemented families

The [capability matrix](V5_CAPABILITY_MATRIX.md) maps every requested family to the shipped implementation and its material limits. Detailed contracts are machine-readable in `operation_catalog.json`; the three slice guides and [workflow guide](V5_WORKFLOWS.md) explain the methods.

The numerical foundations include Poincare coordinates and geodesic distance, exact Ollivier graph curvature, bounded state exploration, rational finite decision models, information gain, finite relational isomorphism, TT-SVD, negative-selection detectors, MAP-Elites and LMSR. Method references appear beside their implementation descriptions. These are independent mathematical tools; putting them in one gateway does not turn every document statement into a causal law or every market price into a calibrated forecast.

The Poincare embedding path supports owner-declared tangent coordinates and local embedding/PCA projection. It does not train a semantic hierarchy with Geoopt. Curvature operates on the explicitly reviewed graph, separately from that projection, and snapshot alerts report observed numerical change. The original [Poincare representation work](https://arxiv.org/abs/1705.08039) and [Ollivier definition](https://arxiv.org/abs/math/0701886) motivate these components; neither establishes that geometric proximity predicts private-market arbitrage.

## Data model and encryption

Most V5 models and results use the existing `sovereign_records` encrypted envelope and lineage. This avoids introducing parallel unencrypted stores for raw quotes, graph facts, financial assumptions or generated drafts.

| New table | Purpose | State rules |
|---|---|---|
| `assurance_dp_budgets` | Immutable fixed-cohort policy identity and lifetime epsilon spend | Spend only increases and cannot exceed the configured budget; policy identity cannot be reset |
| `assurance_dp_members` | Durable member-to-dataset binding within the curator's owner scope | A member cannot obtain a fresh independent ledger by renaming the dataset |
| `assurance_dp_releases` | Query identity, charged epsilon and published result | Unique query identity; append-only; the same release can be reused without redrawing noise |
| `assurance_bounties` | Approval-bound encrypted request and external outcome state | One intent per approval; forward receipt sequence; terminal completion/rejection |
| `discovery_markets` | Encrypted LMSR accounts and positions | Compare-and-swap revision, trading deadline, single resolution, immutable policy binding |
| `discovery_market_events` | Immutable state-hash and result-record receipts | Append-only revision history |

All six tables use tenant RLS and role-limited grants. Owner checks and compound foreign keys bind content to the correct owner. Ordinary application credentials cannot write the accounting ledgers. The worker needs only the scoped update columns appropriate to each state machine.

Market state duplicates the approved model inside an encrypted mutable envelope. `discovery_maintenance()` removes that envelope when its original consent or source record is retired, preserving committed hashes and transition receipts. Privacy-accounting and dispatch tombstones intentionally survive withdrawal so a deletion cannot reset spent privacy or make an uncertain external action eligible for another automatic send. Exported data and completed external work cannot be recalled by deleting a local record.

## Connection to the LLM

`intelligence.analyze` accepts up to four `computation_records`, each with a completed `record_id` and one of fifteen declared `family` values. The console passes the actual result identifier through **Use in Intelligence Studio**; `scripts/smoke_discovery.py` demonstrates obtaining real source and result identifiers from the running API. The executable API schema is the authoritative contract. The family is a compiled allowlist selector, not an import path or permission grant. The server checks the stored record kind before decryption, captures current processing scopes, replays the calculation and supplies the adapter's checked context to the local model.

The answer must cite each selected computation receipt. Existing citation identifier checks and one bounded repair apply. A valid citation identifier still does not prove that a prose claim follows from the source. Reviewed narrative interpretations, forensic reports, randomized DP releases and provider-attested bounty receipts remain ordinary evidence with their correct authority; the controller does not redraw a private benchmark or upgrade a subjective interpretation into a formal proof.

The standard chat endpoint can continue from completed Intelligence Studio analyses using the existing source-bound intelligence context bridge. Such context stays local under the gateway's current external-routing rule.

## Durable effects

```mermaid
flowchart TD
  T["Typed task"] --> E["Check current evidence"]
  E --> C["Compute candidate result"]
  C --> F["Lock consent, source and state"]
  F --> X{"Still authorized?"}
  X -->|Yes| W["Commit result and ledger together"]
  X -->|No| Z["Reject publication"]
  W --> O["Owner result and audit receipt"]
```

Privacy spending and release publication share one transaction. Market mutations recompute their transition under the locked revision and check time again after obtaining the lock. External dispatch cannot share a database transaction with a remote vendor: its separate durable intent makes the uncertainty explicit and prevents blind retries.

## Implemented boundaries

This release does not ship hardware enclave attestation, FF1/FHE inference, ORAM, covert cross-user learning, Catlab/Catala/Lean services, DMRG over language archives, unbounded autonomous swarms, automatic code promotion, or cryptographic proof that an upstream company retained no bytes. It also does not claim that formalizing a contract automatically captures every legal interpretation.

The new split-knowledge workflow runs reviewed shards locally. The new benchmark provides a precisely scoped **central differential privacy** mechanism, with public fixed membership and durable sequential composition. It is not a zero-knowledge or homomorphic percentile service. The inherited V4 CKKS experiment remains separately gated and retains its documented limitations.

No production rollout was performed. Use the [deployment guide](V5_DEPLOYMENT.md), the [executed validation record](../VALIDATION.md), and the included live-stack smoke before admitting actual data.
