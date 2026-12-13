# Architecture / system boundaries

This describes the original gateway boundaries. [INTELLIGENCE_V2.md](INTELLIGENCE_V2.md), [V31_INTEGRATION.md](V31_INTEGRATION.md), [V31_PROVIDERS.md](V31_PROVIDERS.md), [V4_BLUEPRINT.md](V4_BLUEPRINT.md) and [V5_BLUEPRINT.md](V5_BLUEPRINT.md) describe the additive engines, native provider adapters and current workflow integration. V5 adds checked discovery computations, bounded executable artifacts and durable privacy/market/external-task state. Consult [../VALIDATION.md](../VALIDATION.md) for current executed evidence.

```mermaid
flowchart TD
  U[Authenticated web or API client] --> A[FastAPI admission and policy]
  A --> L[(Tenant RLS PostgreSQL ledger)]
  A --> K[Envelope key service / external KMS]
  A --> S[(Private encrypted object vault)]
  A --> J[(Durable leased job queue)]
  J --> W[Isolated ingestion and evaluation worker]
  W --> S
  W --> D[Docling / local OCR / optional vision / ASR]
  D --> L
  D --> R[Local NER, embedding and reranker]
  R --> H[(Redacted hybrid indexes / graph adjacency)]
  A --> H
  H --> C[Context compaction / reviewed examples]
  C --> I[Deterministic router and scoped cache]
  I --> P[Provider allowlist / approval expiry]
  P --> LOCAL[Private Ollama]
  P --> EXT[Approved stateless external text endpoint]
  LOCAL --> V[Schema repair / stream rehydration]
  EXT --> V
  V --> L
  V --> U
  L --> J
  W --> E[Local shadow evaluation]
  E --> G[Candidate few-shot examples]
  G --> Q[Independent operator review]
  Q --> C
  A --> T[Bounded telemetry publisher]
  T --> REDIS[(Redis ephemeral presence and PubSub)]
  REDIS --> M[Mission Control metadata]
  U --> GR[Explicit scoped support grant]
  GR --> M
  M --> L
```

## Boundary model

1. **Identity:** Signed JWT claims (`sub`, `tenant_id`, issuer, audience, expiry); production requires an enterprise IdP-issued admin assurance claim and network CIDR allowlist. Only infrastructure-approved claims may convey roles. The local CLI signs development credentials and provides no hardware MFA.
2. **Encryption:** AES-GCM data keys bound to tenant, owner, record and purpose. Object storage is additionally SSE-KMS in production. Local MinIO receives client-encrypted frames and is not configured with external SSE-KMS. Database plaintext is limited to identifiers, operational metadata, redacted projections and embeddings. A database superuser can read projections, not raw ciphertext without the key service. Compromised application/worker roles or KMS principals are in the trusted computing base; RLS alone does not protect against an attacker who can set arbitrary tenant session variables.
3. **Provider:** Direct OpenAI-compatible chat requests, no stateful endpoints, no tools or provider-side file uploads. OpenAI sets `store=false`; OpenRouter uses `zdr=true`, `data_collection=deny`, no fallback inside OpenRouter. Account-level policies must exclude retention exceptions/safety-retention routes. Local Ollama is on the internal network. Provider approval is required in the operator registry and automatically expires. This is not cryptographic proof of external non-retention.
4. **Data:** Authenticated artifact frames include terminal marker and SHA-256 verification. Accepted interactions are encrypted before inference. Exact compiled messages, selected passages, output frames and attempts are recorded. Durable output frames are prepared for delivery before SSE emission. The status can be reconciled after a process crash. Worker lease fencing prevents stale workers from committing an index after lease loss.
5. **Retrieval:** Redacted page projections split using original text offsets with 2,048-token parents and 256-token children using the embedding tokenizer. E5-small-v2 dense cosine search plus PostgreSQL `ts_rank_cd` lexical retrieval, reciprocal-rank fusion and local BGE cross-encoder reranking. A limited adjacency graph expands neighboring parent contexts. This is not entity-resolution GraphRAG or BM25. References identify document, page/logical section and parent ordinal. Document text is untrusted evidence, not executable policy.
6. **Context:** Up to 32 previous branch nodes, bounded recent history and a local summary of older turns with a separately retained citation list. Very long or unavailable compaction is degraded visibly in the compiled context; no infinite-history guarantee. Character caps approximate upstream tokens.
7. **Cache:** Explicitly opt-in, owner-scoped, exact canonical request plus version/route/example scope and cosine check. History, document and PII-bearing requests excluded. Semantic-neighbor reuse is deliberately not authorized on similarity alone. No latency or savings guarantee.
8. **Adaptive intelligence:** Deterministic 10% UUID-based evaluation sampling; negative feedback queues evaluation and revokes examples. Local judge produces bounded rubric scores; high-score candidates are not active until reviewed. Approved examples belong to their source owner and are injected as untrusted reference data. The offline prompt lab uses a separate synthetic corpus and a deterministic held-out acceptance check. It never changes production prompts automatically.
9. **Live observability:** Operational metadata global only within a tenant. Session share content travels on an ephemeral private session channel, visible to a designated operator with an unexpired grant. Live frames can be dropped; the inspector is authoritative where a grant permits it. No keyboard events or draft text are persisted by the telemetry SDK. A user may explicitly share a snapshot during an authorized support session.

## Redis key specification

| Key | Type / lifetime | Meaning |
|---|---|---|
| `presence:{tenant}:session:{session}` | Hash, 30s sliding TTL | user ID, session ID, route category, status, last seen |
| `presence:{tenant}:active_sessions` | Sorted set, scores Unix ms | online sessions; prune scores older than 30s on heartbeat |
| `presence:{tenant}:activity:{session}` | String, 120s TTL | server-observed generating/uploading phase |
| `telemetry:{tenant}:firehose` | Pub/Sub | content-free tenant-scoped operational events |
| `telemetry:{tenant}:share:{session}` | Pub/Sub | ephemeral explicitly shared content; grant checked on delivery |
| `circuit:fail:{provider}` | Counter, 60s TTL | distributed provider failure count |
| `circuit:open:{provider}` | String, 30s TTL | open circuit after repeated errors |
| `ttft:ewma:{provider}` | String, 1h TTL | observed first-token EWMA; budget bounded at 2.5× baseline |

Each process uses a 2,048-event bounded publisher queue; each admin socket uses a 64-frame bounded queue with oldest-frame dropping. Redis is non-durable and may evict keys. Durable platform events and session rollups are written separately to PostgreSQL. Client activity is an assertion, not proof of attendance or identity. The default tenant metadata list is bounded at 500 sessions; production needs pagination and sharding.

## Audit and retention

A tenant-level audit head serializes append operations. An event digest links the previous hash and canonical PostgreSQL JSON representation of metadata. Application roles cannot update/delete audit events, but a database superuser can change both ledger and head; independently signed external checkpoints and WORM exports are required for stronger immutability. `verify_audit.sql` verifies continuity/hash agreement. The audit table uses native range partitioning with a default partition; use an actual partition migration/rotation plan for scale. A security-invoker hourly view avoids a globally visible materialized view; API heatmaps aggregate high-value events in UTC. A file deletion blocks ordinary and admin access immediately; audit retention is not an unrestricted recovery backdoor.

## V2 extension
See [INTELLIGENCE_V2.md](INTELLIGENCE_V2.md) for the integrated eight-engine architecture, graph pseudonym scope, evidence and experiment data model, and compute-admission Redis key specification. This section supersedes v1-only descriptions of adaptive retrieval and model scheduling.
