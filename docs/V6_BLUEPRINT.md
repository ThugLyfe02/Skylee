# Skylee V6 — Horizon systems

V6 adds **50 typed operations in 20 capability families** to the preserved Skylee platform. The combined registry contains **191 operations**. The `/horizon` workbench exposes their schemas, exact source bindings, durable task states and results; **17 new computational families** integrate with Intelligence Studio through explicit replay adapters. Together with V5, the Studio supports 32 replay families, with at most four selected computations per analysis.

This is an executable engineering release with bounded, inspectable methods. It does not turn speculative performance, scientific, psychological, legal or cryptographic claims into guarantees. [The capability matrix](V6_CAPABILITY_MATRIX.md) maps every requested family to its delivered algorithm and its limits. [The executed validation record](../VALIDATION.md) distinguishes actual PostgreSQL and numerical checks from model, browser, Redis and hardware qualification that still needs the deployment environment.

## 1. Architecture and data flow

```mermaid
flowchart TD
  U["Owner workspace"] --> A["Authenticated admission"]
  A --> P["Consent, budget and source policy"]
  P --> J["Encrypted durable task"]
  J --> W["Leased worker"]
  W --> S["Owned source snapshots"]
  W --> C["Bounded computation"]
  C --> R["Calculation replay"]
  R --> F["Publication fence"]
  F --> V["Encrypted result vault"]
  F --> L["Atomic credit and replay ledger"]
  V --> H["Horizon inspection"]
  V --> I["Intelligence Studio"]
  I --> R
  I --> M["Pinned local synthesis"]
  M --> F
  H --> E["Signed owner exports"]
```

Source snapshots retain the owner, tenant, payload digest and exact Unicode code-point quotation. A worker cannot turn a string in a document into execution authority. The dispatcher selects typed code from a fixed registry; numeric programs use restricted expression languages, not `eval`, Python imports or arbitrary shell commands. Native parsers remain separately resource bounded.

Results are staged until the job lease, owner source ancestry, original consent revisions and time-sensitive approvals are rechecked. The final transaction publishes the result and its staged credit or replay effects together. A revoked contribution or source cannot be restored to eligibility by re-enabling a later consent revision.

The existing gateway still supports operator-enrolled external text providers behind its ZDR policy boundary. **The V6 replay-to-synthesis route and `compute.execute` use local inference.** Provider enrollment and an application egress policy remain administrative/contractual controls; a Skylee signature or local hardware quote cannot prove what an external provider retained.

## 2. Persistence and encryption

Most V6 inputs and outputs use the existing encrypted `sovereign_records`, durable task, lineage, consent and audit relations. This avoids a separate ad hoc store for every algorithm. Record kinds identify the interpretation and replay contract. Hashes commit to canonical payloads, not selected excerpts alone.

The additive `db/horizon_schema.sql` introduces only the state that requires independent transactional enforcement:

| Relation | Purpose and invariant |
|---|---|
| `horizon_credit_pools` | Operator-enrolled owner budget, immutable policy digest and expiry, strictly increasing spent credits |
| `horizon_credit_settlements` | Append-only attribution settlement; one reward per owner/outcome across every pool |
| `horizon_credit_entries` | Append-only positive beneficiary allocations for the settlement |

Deferred constraint triggers enforce both conservation equations at commit:

\[
\sum_{e\in journal} credits_e = journal.credits,
\qquad
pool.spent = \sum_{j\in pool} credits_j.
\]

The application role has no ledger write privileges. The worker can insert journals and entries and update only the pool's spending column. Composite foreign keys bind outcome, attribution, result, payer and beneficiary identities. Tenant RLS applies, while the service separately restricts owner-visible queries. Database superusers remain part of the privileged infrastructure trust boundary; SQL triggers do not make a database immutable against its superuser.

Original sensitive data stays under the existing envelope-encryption scheme. The three credit tables contain accounting metadata; encrypted attribution records hold the source-bound game and evaluation protocol. Accounting is retained independently from withdrawal of an answer or contribution because deleting it must not replenish an already spent budget.

## 3. The computation-to-LLM bridge

A completed operation is not automatically trusted because it has a result ID. The `discovery.py` allowlist requires the correct family and result kind. Its adapter reopens the sources, recomputes or verifies the algorithm, checks any review lifetime and emits a bounded evidence block. The controller includes its assumptions and citation in local synthesis. Context overflow fails explicitly rather than discarding mandatory computation premises.

Examples of this path are:

- A Weibull fit contributes its event/censoring definition, fitted parameters and uncertainty, rather than an invented future regulatory fact.
- A chaos run contributes the declared state model and a concrete invariant-failure trace, rather than a claim that the production deployment was attacked.
- A structural influence calculation contributes graph measures, rather than a claim about a person's hidden motives.
- An owner-reviewed presentation profile contributes selected settings. The system does not silently diagnose stress or personality.
- A credit attribution contributes the reviewed coalition game and its exact finite Shapley allocation. It does not claim causal ownership of an LLM answer.

`portable.package` and `credential.private` are opaque privacy records. They are excluded from generic language-model evidence, proof-source loading, the standalone proof checker and the workbench's source helper. Their public and privately held components have different verification roles.

## 4. New owner interactions

### Visible voice capture

The browser uses a fixed same-origin AudioWorklet to capture at most twelve seconds after an explicit gesture and participant-authorization checkbox. Capture stops when the workspace closes, the page becomes hidden, the microphone ends, or the owner cancels. A local PCM16/16 kHz WAV preview is available before a separate upload action. The upload digest is compared with the locally computed digest.

Both general audio ingestion and the voice workflow require an operator-enrolled local ASR bundle digest. Ordered partial/final transcript events form immutable parent branches. Source reminders are matches against selected vault passages, not a guarantee of transcription or live-call correctness. This release has no stealth call listener, automatic system-audio capture or measured 180 ms latency.

### Portable context and verification receipts

The portable CLI creates X25519 recipient and Ed25519 device keys locally. The server encrypts selected context for the public recipient key and signs the envelope. Offline edits return as device-signed proposals; a conservative three-way merge retains conflicts and creates new notes without overwriting originals. The export contains selected text, not a bootable OS or model weights.

Verification credentials replay selected computations and test explicit scalar predicates. A signed audience-bound receipt commits to salted Merkle leaves; the owner may disclose selected assertions and membership paths. An independent verifier must obtain the signer key through a trusted channel. This is a gateway software attestation. It is **not a zkVM proof, a hardware quote, an upstream-deletion proof or proof that the original real-world encoding was correct**.

### Offline source constellation

The fixed Canvas runtime renders a bounded source graph with source inspection, filtering, zoom and optional click-activated sound. HTML/SVG/JSON exports preserve bindings. The preview verifies bytes and SHA-256, runs without same-origin permission and denies network access. The parent console pins the exact arithmetic and spatial runtime hashes; generated source text never becomes executable script.

## 5. Evolution and compute policy

The inherited independent regression firewall and release controller continue to govern deployment. Conjecture search, passive automata learning, preference fitting and memory consolidation produce inspectable candidates or reviewed results. They do not mutate production code or activate models by their own judgment.

Compute planning compares reviewed dated local offers under an explicit interruption model. Execution is pinned to the enrolled provider and model revision, respects the shared inference budget, and rechecks offer/source authorization afterward. Checkpoint planning and metadata compatibility are advisory; the release does not buy GPUs or migrate a live inference stream.

Rate admission uses a Redis server-time token bucket per tenant/owner. Over-limit calls receive 429 and `Retry-After`; a failed limiter returns 503 for new chat requests. Advisory distribution-shift scores do not automatically ban users or substitute deliberately false responses.

## Reading order

1. [Capability matrix](V6_CAPABILITY_MATRIX.md): exact operations, replay eligibility and unsupported mechanisms.
2. [Numerical methods](V6_NUMERICAL.md): dialect, survival, spectral methods, conjectures and automata.
3. [Engineering methods](V6_ENGINEERING.md): canary exercises, prior art, chaos, hardware and structuring.
4. [Experience methods](V6_EXPERIENCE.md): governor, preferences, voice, spatial views and consolidation.
5. [Control and cryptography](V6_CONTROL.md): royalties, portable context, credentials, extraction admission and compute.
6. [Deployment](V6_DEPLOYMENT.md), [review](V6_REVIEW.md) and [validation](../VALIDATION.md).
