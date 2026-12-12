# Skylee V2 — Adaptive Intelligence Control Plane

## Scope and trust boundary

This additive release extends the original application rather than replacing it. Local-only remains the default; private document evidence, graph pseudonyms, history and examples never qualify for external inference. Encrypted raw records, existing grant-based admin inspection, tenant RLS, scoped ownership and retention behavior are preserved. The new admin console is operational metadata only. Do not enable public-facing production usage before independent verification of both v1 and v2 controls.

## Runtime architecture

```mermaid
flowchart TD
    U[Authenticated request] --> A[Durable admission + PII masking]
    A --> R[Adaptive retrieval]
    D[Private document ingestion] --> G[Temporal assertions / provenance]
    D --> V[Parent-child local dense and lexical indexes]
    V --> R
    G --> R
    R --> C[Evidence density optimizer]
    C --> M[Policy-constrained model market]
    M --> L[Approved stateless/local inference]
    L --> J[Durable stream frames]
    J --> E[Epistemic citation report]
    E --> U
    A --> O[Failure observatory]
    R --> O
    C --> O
    M --> O
    E --> O
    D --> O
    E --> S[Sampled local judge and exact quote audit]
    S --> F[Reviewed few-shot candidates]
    F --> C
    T[Synthetic held-out fixtures] --> P[Paired counterfactual replay]
    P --> B[Regression firewall]
    B --> H[Independent operator approval]
    H --> M
    O --> MC[Mission Control metadata]
    B --> MC
```

| Engine / source module | Implemented behavior | Explicit limits |
|---|---|---|
| `epistemic.py` | Records supplied/cited/unknown references, possible conflicts, absence of evidence; structured outputs with unknown citations fail; sampled local claim audit verifies exact claim substring and supporting quote/citation; low-quality evidence cannot produce new golden candidates | Citation presence and judge labels are not entailment or calibrated probabilities. Normal SSE output cannot be retroactively withdrawn. Quote checks operate on the frozen redacted context and can conservatively reject claims affected by masking. Long judge inputs are explicitly skipped, audited and not promoted. |
| `temporal.py` | Owner/tenant-scoped subject-predicate-object assertions, explicit effective-date range and independent observation time, source parent FK, bounded second-hop entity lookup, possible conflict groups | Conservative grammar recognizes dated possessive attributes, not arbitrary natural-language facts. No inferred validity intervals or full entity resolution. Historical lookup is not a reconstruction of deleted or pre-indexed corpus state. |
| `counterfactual.py` | SHA-256-pinned synthetic fixture, one changed factor, paired AB/BA repetitions, real local pinned provider, equal context capacity, deterministic checks, case-clustered statistics, durable report | In-memory fixture dense/lexical ranking is not an end-to-end SQL/graph benchmark; no automatic replay of live private user records. Fixed fixture cannot demonstrate broad generalization. No automatic activation. |
| `retrieval.py` | Exact/date/multi-evidence/hybrid policies; bounded lexical fallback, dense cosine scoped to ready authorized documents, local cross-encoder, graph and adjacency expansion, weighted reciprocal rank fusion, conflict candidate slots | Exact scoped scan is deliberately chosen to avoid global ANN postfilter under-recall. Large corpus performance needs benchmarking and adaptive ANN implementation. Date filtering applies to temporal assertions, not every ordinary prose passage. |
| `context.py` | Greedy information-density packing using rank, overlap, query term coverage, novelty, conflict priority and cost; drops older turns/examples before current prompt; accounts for serialized message budget | UTF-8 byte proxy plus reserve is conservative for common tokenizers but not a verified provider-specific token count. Parents may be omitted entirely; both sides of a conflict are not guaranteed to fit. |
| `firewall.py` | Paired case-level bootstrap, security, per-case nonregression, slice coverage, observed latency, completeness and minimum sample gates | Conservative defaults, not a statistically calibrated evaluation for all domains. Deterministic substring checks can miss semantic errors. Bootstrap assumes representative independent cases; correlated fixtures require a stronger clustered design. |
| `observatory.py` | Live inference stages, journal/search projection timing, failure labels, evidence hypotheses, latest ingestion attempt stage diagnostics, metadata-only aggregate panel | Observations do not prove root cause. No full distributed tracing or causal discovery, not all process crashes leave completed diagnostics. |
| `scheduler.py` | Approved tier/endpoint/model, conservative context capacity, optional per-attempt external cost estimate, qualification score, known cost, TTFT EWMA tie-break, shared endpoint Redis leases, fail-closed admission | No hard billing quota, per-tenant fair queuing, GPU memory profiling, or speculative decoding. Redis loss/restart can lose lease state; use HA and fencing for hard distributed concurrency guarantees. Lease expires at 300s; inference read deadlines are 240s; stalled clients/network teardown need a production watchdog. Worker and online requests share compute; run offline benchmarks on maintenance or separate capacity. |

### Temporal identity

New ingestion splits raw pages into parent chunks, then masks each parent locally. Standard search stores generic redactions. A separate graph projection uses a keyed HMAC of the normalized recognized entity, type, tenant and owner. This prevents different recognized organizations from collapsing to the same `[ORG]` value and prevents linking across tenants or owners. Other sensitive entities remain generic redactions. A pseudonym is not anonymization and unrecognized sensitive data can remain in a redacted projection. Restrict search and graph access accordingly.

Local mode derives a separate graph key from the existing local master key if `GRAPH_LINK_KEY` is absent. Production **requires** a separate base64url-encoded 32-byte `GRAPH_LINK_KEY` from the secret manager. Preserve the key across deployment; rotation requires a controlled reindex. Do not put it in code or print it to logs.

Accepted examples (source assertions, not independently verified facts):

```text
As of 2025-01-01, facility's status was open.
From 2025-01-02 to 2025-01-10, facility's status was closed.
```

A point assertion applies only to its stated date. Potential conflict = same normalized subject and predicate + differing literal values + overlapping asserted date intervals. This can flag valid multivalued attributes; it is not logical contradiction detection. The graph joins selected source parents and does not bypass attached-file authorization. Known entity pseudonyms in graph excerpts can be translated to the request's temporary redaction tokens; the upstream model never receives these excerpts externally.

### Model market and evaluation policy

Provider registration now accepts `context_tokens` (default 32768), `max_parallel` (default 1), and optional `revision` (`sha256:` followed by 64 lowercase hex characters). The revision is an operator attestation; a separate reviewer must check it against the model artifact actually deployed. Never invent a revision. The scheduler prefers matching tier, local execution, independently qualified quality, estimated external price, then observed TTFT and provider name. No request is silently downgraded. With `max_estimated_usd` in a chat request, external providers with unknown or excessive estimated per-attempt cost are rejected; local compute is not an API invoice. It is **not** a cumulative request spending cap, and provider usage may differ from estimates. Failed/repaired inference billing reconciliation remains separate.

The new Redis key is `compute:lease:<sha256(endpoint) prefix>`: sorted set member = random ticket, score = expiration in Redis-server milliseconds. Atomic Lua prune/check/acquire uses the smallest configured shared endpoint cap; release removes the ticket. Redis failure denies new calls. Compose now uses `noeviction` to reduce accidental lease loss. Redis restarts and memory exhaustion remain availability concerns; use a separate HA admission instance and actual watchdog in production.

### Independent regression gates

A qualification requires at least 30 unique cases, 10 cases per included slice and 10 marked security cases, explicit forbidden output in every security case, no candidate score below baseline for any case, every security case passing every repeat, complete observations, mean improvement >= 0.02, positive lower bound of the 95% paired case-bootstrap interval and candidate p95 case-max latency <= 1.5× baseline. These are policy defaults, not empirical Skylee scores.

The replay CLI accepts only a reviewed fixture digest and explicit enrolled submitter. The runner's restricted worker DB credential writes the result; the API cannot write experiment rows. An authenticated, different administrator can qualify a model-only treatment if the independent gates still pass, the fixture digest matches, revisions are reviewed, model registry fingerprints are unchanged and the policy versions match. Qualification has an expiration and can be revoked. The CLI submitter identity is asserted by a trusted operator, not cryptographically attested by an external workload identity; enforce separate credentials and control over the runner. Public demonstration fixtures must not be used as confidential qualification holdouts. Active custom prompt addenda disable qualified preference; prompt/retrieval/context treatments only produce reports, not production promotions. No model weight training is performed.

### API surface

- `POST /v1/chat/completions`: optional `as_of` (ISO date), `max_estimated_usd` (estimate cap per external attempt); final SSE `skylee.evidence` event before completion.
- `GET /v1/intelligence/interactions/{iid}`: owner-only diagnostics, packing, evidence and sampled claim-audit summary; deleted interactions excluded.
- `GET /v1/admin/intelligence/overview?purpose=...&days=7`: strongly authenticated admin, tenant-scoped aggregates, provider configuration, experiment summaries and ingestion failure hypotheses. No raw user content.
- `GET /v1/admin/intelligence/experiments/{rid}?purpose=...`: audited synthetic experiment report.
- `POST /v1/admin/intelligence/qualifications`: distinct administrator, `run_id`, `suite_sha256`, `purpose`, `revision_verified: true`, `expires_hours` (1–720). Does not authorize any external provider or change model tiers.
- `DELETE /v1/admin/intelligence/qualifications/{provider}?purpose=...`: revoke benchmark preference, not provider trust enrollment.

### Installation and migration

Fresh install: follow README; initial schema includes `db/intelligence_schema.sql`. Existing v1 stack: stop application workers and take a verified backup of DB, object store and secrets. Keep the original `.env`, local master key, and database/object volumes. Use the new repository with the same Compose project name. Never run `down -v` or regenerate the local master key. Apply the additive migration as the schema owner before starting new services:

```bash
docker compose stop api worker frontend
docker compose exec -T postgres psql -U skylee_owner -d skylee -v ON_ERROR_STOP=1 < db/intelligence_schema.sql
docker compose up -d --build
```

The migration adds four RLS-protected tables and a metadata-only `jobs.diagnostic` column. Normal file purge cascades to temporal assertions; interaction purge removes its intelligence record. Existing ready files contain v1 generic redactions; optional backfill can recover explicit nonmasked attributes without decrypting originals:

```bash
docker compose exec -T worker python -m skylee.intelligence.backfill --tenant "$TENANT_ID"
```

New linked pseudonyms require new ingestion from original material (re-upload or controlled reindex). Backfill records its real indexing time, not an invented historical observation date. A schema rollback that drops v2 state is not supplied; restore a verified backup only after coordinating with the operator. Original v1 archive remains intact.

### Real counterfactual experiment

Enroll the submitter through `/v1/me`, then run the following on a local-only maintenance or isolated stack. `tests/counterfactual_demo.json` is a public 30-case demonstration, **not a release qualification corpus**. It changes a prompt instruction, never deploys anything, and may fail the regression gate. Review your independent holdout and pin its SHA-256.

```bash
SUITE_SHA=$(sha256sum tests/counterfactual_demo.json | cut -d ' ' -f1)
docker compose exec -T worker python -m skylee.intelligence.counterfactual \
  --tenant "$TENANT_ID" --operator "$SUBMITTER_USER_ID" \
  --suite-sha256 "$SUITE_SHA" < tests/counterfactual_demo.json
```

Use a new confidential fixture and two configured same-tier local providers to test a model-only treatment. Ensure exact model revisions are verified. A run may take many actual model calls; no run was executed in the authoring environment. The CLI reports failures honestly and writes a durable result. Use a distinct administrator for approval, or leave results unqualified. Unqualified operator-configured models remain baseline/fallback candidates; no unapproved external routing.

### Test and release checklist

```bash
PYTHONPATH=backend pytest -q tests/test_core.py tests/test_intelligence.py
# After actual container deployment and issuance of separate tokens:
python scripts/smoke.py
python scripts/smoke_intelligence.py
```

- Isolated suite: 36 tests passed in authoring environment (11 original, 25 new). Test HTTP/Redis substitutes are isolated to tests; real deployments call actual providers and Redis.
- Python source compilation and example fixture validation performed. Full model inference, SQL/pgvector migrations, Redis Lua under contention, KMS, frontend type check/build, worker lifecycle and real-stack smoke tests require deployment. No performance, retrieval accuracy, cost reduction or vendor superiority claims have been measured.
- Add independent DB RLS adversarial tests including arbitrary tenant/user and file IDs, graph queries after deletion, migration/rollback rehearsal, quote-validator redaction cases, cache policy revocation and deletion lineage.
- Measure retrieval recall/nDCG, end-to-end citation entailment, entity resolution and temporal conflict precision with human labels, not citation presence. Validate provider-specific exact tokenizer capacity and real model revisions.
- Benchmark load and multi-tenant fairness, compute admission lease recovery, Redis restart, process crash, streaming client stalls, worker contention and hard budget accounting before production. Existing v1 limitations in OPERATIONS continue to apply where not explicitly superseded.
