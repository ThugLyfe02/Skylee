# AXIOM V7.4 — operational assurance

This source release includes the previously unbundled V7.3 work plus V7.4. All 221 V7.2 typed operation contracts remain unchanged. New functions are operational controls or offline operator tools, not new typed workflow operations. No SQL migration or package dependency is added.

## Shared qualification fence

The optional `docker-compose.qualification.yml` overlay mounts a policy directory read-only into API and general worker, enables shared policy enforcement, and replaces ephemeral Redis persistence settings with AOF `appendfsync always` on a named volume. This is not a high-availability Redis deployment. Protect the Redis endpoint and persistence volume, separate operator write credentials from workload read credentials in production, and ensure all inference-serving workloads enforce the same policy. Do not mix unprotected replicas with protected replicas. The optional crypto worker overlay is not automatically covered by this qualification overlay; keep it disabled until its network/identity and policy controls are separately qualified.

Use the existing `scripts/axiom_custody.py policy` with an offline raw Ed25519 private key to sign a policy JSON. The statement has version 1, nonnegative integer revision (at most 2^53-1), issued_at and expires_at Unix seconds (at most one day apart), and eligible provider SHA-256 fingerprints from `intelligence.scheduler.fingerprint`. Pin the raw Ed25519 public key hex separately. Distribute the signed envelope as `policy.json` in `SKYLEE_QUALIFICATION_DIRECTORY` using atomic replacement, not in-place writes. Verify provider/model identities independently before enrolling. An empty eligible list suspends every provider.

On a trusted operator host with the existing Redis client dependency, set `REDIS_URL` through secret management to the controlled Redis instance. Activate the exact signed policy via:

```
python scripts/axiom_activate_policy.py /secure/policy.json --public-key "$SKYLEE_QUALIFICATION_KEY" --initialize
```

Use `--initialize` only for a newly provisioned anchor after independently confirming its minimum acceptable revision. For rotation use the same command WITHOUT `--initialize`. The Lua transition rejects older revisions, conflicting content at the same revision, and uninitialized state on ordinary rotation. Admission requires the local signed policy and exact shared revision/digest to match. During rotation, temporary denial is expected. The router also checks the policy before emitting upstream events; earlier sent data cannot be retracted, and revocation is not a guarantee of instantaneous provider cancellation during a stalled network read. Redis failure/missing anchor blocks new inference in shared mode. Existing cache reads/writes are bypassed when qualification enforcement is enabled. A Redis administrative compromise, rollback of its durable volume, replacement of the pinned signer, or incorrect reinitialization can defeat anti-rollback; use independently protected backups, operator quorum and an external monotonic checkpoint for stronger production assurance. AOF fsync and per-event policy checks can affect latency; benchmark before rollout.

Start with the existing deployment guide and `docker compose -f docker-compose.yml -f docker-compose.qualification.yml up -d --build`. Plan a maintenance window for enabling persistence and initializing the anchor. Do not remove original volumes. The overlay changes Redis durability and availability behavior intentionally. No auto-initialization or implicit model promotion is performed.

## Signed evidence panel and measured compute allocation

`backend/skylee/intelligence/assurance_panel.py` verifies signed judgments on an exact claim and complete evidence snapshot against externally enrolled distinct Ed25519 keys. It verifies exact quotations, expiry, author separation, and reviewer uniqueness. These are offline/library controls, not a live semantic NLI service or proof of human reviewer independence. `allocate_measured` computes a multiplicity-adjusted one-sided Hoeffding lower bound on bounded paired deltas, excludes insufficient and critical-error observations, and solves a bounded 0/1 allocation. It assumes declared independent observations and additive utility; no policy activation or autonomous resource purchase is authorized.

## Blinded evaluation custody

`axiom_blind_eval.py split --key KEY --input CASES --public QUESTIONS --sealed LABELS` emits questions/IDs without expected labels or group membership and an authenticated encrypted answer key committed to the exact question bundle. Cases have id, group, prompt, expected (supported/contradicted/unknown). `score --key KEY --input PREDICTIONS --public QUESTIONS --sealed LABELS` returns aggregate case and group counts; predictions contain id/label. Missing or malformed labels do not earn credit; duplicate or unknown IDs are rejected. Keep the key and scoring host separate, use independent source groups, limit repeated scoring queries, and prevent answer leakage within prompt content. The tool cannot enforce independent evaluation custody across hosts. No secret holdout is included in the release. Existing signed review receipt and content-addressed experiment tools remain included from V7.3.

## Opt-in upload-age retrieval preference

Set `SKYLEE_UPLOAD_FRESHNESS_DAYS` to a numeric half-life from 1 to 36500. Unset/empty keeps the inherited ranking. The adaptive chat retriever applies a bounded ordinal ranking prior (minimum weight 0.5) using upload timestamps on authorized ready files, preserving conflict evidence and unknown dates. Temporal/historical queries bypass this preference. Original reranker score is retained in the candidate trace. Upload age is NOT a fact's observation date or probability of truth. The separate Studio legacy retrieval path is unchanged. While the setting is active, historical model-quality preferences and new qualification approvals are disabled because the historical benchmark does not exercise this ranking variant. Validate SQL and benchmark this policy before use.

## CI and release gates

CI now checks the frozen contract manifest against the actual runtime registry as well as the checked-in catalog. V7.3's experiment and failure-case tooling is retained, with no production self-approval. Live runtime dependencies are required for that CI check. The complete full-stack and model-backed adversarial benchmark must pass independently before production release.

Outstanding: independent identity-bound reviewer service, real NLI calibration, live Redis/AOF and PostgreSQL tests, production signing/key rotation and ACL separation, causal stage experiments, live compute-policy application, automatic scientific qualification, failure ingestion into reviewed regressions, and deployment/load qualification. No measured model-superiority or zero-regression guarantee.
