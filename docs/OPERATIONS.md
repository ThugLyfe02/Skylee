# Deployment readiness / operating checklist

**Version note:** the authoring observations and initial provider inventory below describe the original baseline. For the current V5 release, use [V5_DEPLOYMENT.md](V5_DEPLOYMENT.md), [V5_CAPABILITY_MATRIX.md](V5_CAPABILITY_MATRIX.md) and [../VALIDATION.md](../VALIDATION.md). The V4 guide remains the reference for its optional CKKS/analyzer/connector overlay. Native Azure, Bedrock and Vertex adapters were added in V3.1; see [V31_PROVIDERS.md](V31_PROVIDERS.md). Current tests, frontend builds, database execution and source-lineage controls supersede the earlier observations where documented. Production runtime gates below remain applicable where the current guide has not replaced them.

## Validation performed

- Python source syntax compiled in the authoring environment.
- Isolated core tests exercise encryption, authenticated object framing, redaction/re-hydration across arbitrary frame boundaries, provider approval, deterministic complexity routing, pre-output failover, no silent post-output failover, JSON repair, and external admission. The mocked transport is confined to the tests; production calls real endpoints.
- Compose YAML parsed. TypeScript syntax can be checked independently of npm resolution.
- Docker, PostgreSQL/pgvector, Redis, MinIO, local model weights, browser and external credentials were not available for end-to-end execution in the authoring environment. npm offline installation could not resolve `@types/react`. Full frontend type checking, SQL application, container builds, parser runtime and live inference are unverified until the smoke tests are run.

## ZDR enrollment procedure

1. Confirm the exact API project/account, endpoint/model/features and region under the provider agreement. Document an approval reference and expiry. For OpenRouter require account/guardrail ZDR-only settings that exclude safety retention, disable logging and any server tools.
2. Add the provider to `PROVIDERS_JSON` with `name`, `kind` (`openai` or `openrouter`), exact compiled `base_url`, approved `model`, routing `tier`, `key_env` (`OPENAI_API_KEY` or `OPENROUTER_API_KEY` in Compose), `approval` and ISO-8601 timezone-aware `expires`. Optional USD-per-million prices are only used when tokens are reported. Keep the approval evidence outside the DB; do not fabricate an approval.
3. Set the corresponding secret in the deployment secret manager and set `ALLOW_EXTERNAL_INFERENCE=true` only after review. User requests must explicitly permit it. A current document, history, or reviewed few-shot example excludes external routing in this implementation. External provider schemas and models are independently qualified before rollout.
4. Use outbound network policy to restrict destinations and block bypasses. Do not route private inference to cloud model aliases. External KMS and IdP calls use approved private endpoints or constrained egress.

Provider references checked December 1, 2026:
- OpenAI API data controls: https://developers.openai.com/api/docs/guides/your-data
- OpenRouter provider routing: https://openrouter.ai/docs/features/provider-routing
- AWS Bedrock retention: https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html
- Docling offline and remote-service controls: https://docling-project.github.io/docling/usage/advanced_options/
- Ollama compatibility: https://github.com/ollama/ollama/blob/main/docs/api/openai-compatibility.mdx

## Production conversion (not shipped as a production cloud deployment)

- Provision real OIDC integration, WebAuthn/hardware MFA, correct admin assurance claim, session revocation, trusted proxy handling, token lifecycle, private KMS, SSE-KMS object policies and workload identity. Frontend currently accepts a short-lived bearer token in memory; implement an IdP login/BFF flow. Current nginx CSP and origins are local-only. Do not expose the development JWT or local master key to production.
- Separate API/worker KMS and S3 permissions, rotate keys with a versioned key ring and rewrap procedure; record KMS access in independently controlled logs. Root and workload secrets must be isolated. V3.1 supplies a hash-locked Python CPU dependency set, the npm lock and a resolved-component SBOM; see `docs/V31_DEPENDENCIES.md`. Base images, OS packages and model weights still require deployment-specific pinning and review. Verify exact dependency installation, image digests, model revisions, licenses, vulnerability scans and parser sandboxing. Untrusted input parsing should run in a separate restricted job sandbox without broad access to the entire vault.
- Introduce TLS ingress, request-size limits/rate limiting, per-tenant budgets, quotas, DDoS controls, network policy, multi-AZ Postgres/Redis/object deployment, rolling migrations, failover, backups/restore drills, and verified object orphan sweeps. The single-node Compose deployment is not HA.
- SQL schema includes native RLS and a leased Postgres queue, not pg_partman, Celery or Temporal. The default audit partition needs a partition-creation/rotation job before scale. Add Redis ACLs and channel isolation per service; independently anchor audit heads to WORM storage. Add server-enforced grant approval and review processes if regulatory policy requires them.
- File purge removes object and related indexes, but excerpts copied into other retained interactions, backups, replicas or versioned object stores may persist according to their own retention policies. Implement cross-record lineage erasure, hold policies, deletion receipts and backup expiry before making regulatory compliance promises.
- Operational telemetry measures submitted interactions and activity state. It does not collect device fingerprints, full screen contents or automatic draft keystrokes. Redis outages lose ephemeral events; durable DB records remain. Redis phase keys are best effort; overlapping generation/upload on a session is not a multi-resource state machine. Presence/analytics do not prove human attention. Implement real event-time active-duration heatmaps if needed, exact streaming usage normalization, cost reconciliation, per-user pagination and independent retention for operational metadata.
- Provider coverage is local Ollama, direct OpenAI-style, and OpenRouter. Bedrock, Vertex, Azure, Fireworks native auth/tool schemas are not implemented. Structured repair supports one fixed Pydantic answer schema and bounded retries. Tool-calling, arbitrary JSON schemas, speculative decoding, trained routing classifier, BM25, entity-level GraphRAG, semantic-equivalence verification and full DSPy optimization are not shipped. The offline prompt lab proposes but never activates a candidate. Independent evaluation gates and rollback/canary infrastructure remain production work.

## Required release gates

| Gate | Measurement / acceptance criterion |
|---|---|
| Tenant isolation | API and DB cross-tenant, cross-user, edited branch, grant ID, revoked grant, object substitution, cache key tests; no unauthorized content |
| ZDR | Account configuration verified, expired and noneligible providers blocked, stateful endpoints denied, no attachments/PII test canaries in external requests, egress evidence |
| Crypto | Context isolation, tamper/truncation failure, KMS deny, key rotation and recovery drill |
| RAG | Representative labeled corpus; retrieval recall@k, nDCG, citation correctness, OCR/table fidelity, injection/adversarial documents |
| Streaming | 429/503/timeout before first token, partial output interruption, cancellation, crash, reconnect; no spliced output; durable journal reconciled |
| Cache | False-hit corpus with negation, changed numbers, time sensitivity, permission changes, prompt version changes; no incorrect reuse |
| Workers | OOM, corrupt file, expired lease, duplicate claim, dead-letter and restart drills; no stale index commit |
| Mission Control | Revocation, expiry, cross-tenant connection tests, slow consumer and Redis outage; no content in global feed; bounded memory |
| Adaptation | Judge calibration against human labels, user-scoped examples, held-out regression and adversarial suite, independent promotion/rollback |
| Performance | Load-test warm/cold p50/p95/p99 TTFT, full completion, retrieval latency, telemetry lag, enqueue drops, CPU/GPU utilization, queue age; define SLOs from results |

Sub-100 ms presence, <15 ms cache and <10 ms routing are desired SLOs, not observed outcomes. Durable journaling, KMS, embedding and reranking all have measurable cost. A production load test is a prerequisite for claiming superiority over a consumer LLM system.

## V2 extension and validation
Read [INTELLIGENCE_V2.md](INTELLIGENCE_V2.md) for the additive migration, new graph-link secret, independent evaluation gates, model preference lifecycle and validation limits. V2 adds a conservative entity/attribute temporal graph, paired synthetic evaluation, evidence density packing and model scheduling; full GraphRAG/LLM extraction, production token calibration, HA/fencing, and autonomous prompt promotion remain unshipped. New isolated suite passed 36 tests total. Full runtime remains unverified.
