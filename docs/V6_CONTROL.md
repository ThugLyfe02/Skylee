# V6 control, accounting and cryptography

This guide describes actual executable behavior in `royalties.py`, `royalty_state.py`, `portable.py`, `credentials.py`, `extraction_shield.py` and `compute_economics.py`. All operate through the existing encrypted task engine and its owner/source/consent publication fences.

## 1. Knowledge credits

### What is measured

`royalty.value` accepts at most six explicitly published contributions, a completed owner `intelligence.analysis` outcome, a reviewed evaluation protocol and **every coalition** of the finite value game. A coalition is a strict list of distinct integer indices, and every measured value carries an exact source quotation. Boolean, floating-point and string substitutes for coalition indices are rejected.

The implementation evaluates the exact finite Shapley sum using rational arithmetic:

\[
\phi_i = \sum_{S\subseteq N\setminus\{i\}}
\frac{|S|!(n-|S|-1)!}{n!}\,[v(S\cup\{i\})-v(S)].
\]

For six contributions there are 64 supplied coalition values. The calculation is exact **for that supplied game**. The evaluator's measurements and source protocol determine whether the game is meaningful; retrieval weight is not substituted for a measured contribution and no causal credit is inferred from an attention score. Approximate data valuation is a different method; see the primary [Data Shapley paper](https://proceedings.mlr.press/v97/ghorbani19c.html).

Negative attributions remain visible but do not create debt. The positive attribution mass receives integer credits through deterministic Hamilton largest-remainder allocation. Ties resolve deterministically. If there is no positive mass, settlement cannot allocate a positive award.

### Publication and identity

Attribution reads only selected fields from currently published `shared_patterns` contributions. Tenant restriction, contributor consent and source ancestry still apply. The payer receives pseudonymous contributor references; beneficiaries retain their real user IDs only in the internal settlement machinery. This does not create anonymous or cross-tenant permission. The feature does not pool every uploaded document.

The operator registry is `SKYLEE_ROYALTY_POOLS_JSON`, empty by default. Its strict `PoolPolicy` schema binds `id`, `tenant_id`, `owner_id`, `budget_credits`, `max_award_credits`, `expires_at` and `purpose`. Settlement requests refer to that enrolled `id` through their `pool_id` field. Budget is 1 to 1,000,000,000 integer credits; a single award is capped at 1,000,000 and at the pool's enrolled maximum. A changed pool policy fingerprint is rejected rather than silently increasing available funds.

`royalty.settle` requires the exact attribution record/hash, enrolled pool, positive award and explicit owner approval. The worker locks the pool and currently published contributor state, carries contribution deadlines into the final fence, and stages the journal with the new encrypted result. Database clock checks prevent an expired pool from spending after a lock wait. The unique `(tenant, owner, outcome)` constraint prevents rewarding the same outcome from another pool.

`royalty.balance` exposes only the caller's applicable accounting totals. Credits are **noncash accounting units**. There is no purchase, payout, yield, money transmission or automatic unlimited-GPU entitlement. A commercial quota conversion would require a separately specified entitlement service and economic policy. Deleting source material does not reverse already committed credit allocations or refund the pool.

### SQL safety

Three additive tables and deferred conservation triggers enforce the journal and pool sums. The fresh schema includes the migration; an existing V5 deployment applies only `db/horizon_schema.sql`. Append-only privileges and immutable policy guards protect against application mistakes. They are not cryptographic protection from a database superuser. The actual database qualification covers two concurrent 60-credit awards against a 100-credit pool and requires exactly one commit.

## 2. Recipient-encrypted portable context

`portable.seal` selects up to sixteen exact source passages with a total bounded plaintext package. It requires `desktop_sync` consent and owner export approval. The recipient's X25519 public key and a separate Ed25519 device verification key are part of the signed header. A fresh ephemeral X25519 key agreement, HKDF-SHA256 and AES-256-GCM protect the selected content; the gateway Ed25519 key authenticates the full package.

The underlying primitive and key-agreement usage are documented by [cryptography's X25519 reference](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/x25519/). Confidentiality depends on recipient key custody and authenticated encryption. A self-consistent signature is insufficient if its public key came from the untrusted package; the CLI requires an independently trusted gateway signer.

Generate device keys in private encrypted local storage:

```sh
python scripts/portable_context.py keys --directory ./private-device
```

The command creates an exclusive mode-0700 directory, an exclusive mode-0600 private-key file, and a separate public-key file. It never overwrites a file. Only the two public fields go into the `portable.seal` request. Keep the private file off the gateway.

Open the exported `package` object or the package result JSON:

```sh
python scripts/portable_context.py open \
  --package portable-package.json \
  --keys ./private-device/device.private.json \
  --trusted-signer "$TRUSTED_SKYLEE_ED25519_PUBLIC_KEY" \
  --out private-snapshot.json
```

The trusted key variable must contain an actually enrolled base64 raw Ed25519 public key. It is never populated from the input package. The output contains private plaintext and must remain in protected storage.

Prepare an `edits.json` object whose `changes` array contains actual exported `item_id` values and proposed `text`. Sign it locally:

```sh
python scripts/portable_context.py sign-edits \
  --snapshot private-snapshot.json --edits edits.json \
  --keys ./private-device/device.private.json --out signed-edits.json
```

For `portable.merge`, bind the signed delta to its package and select current exact source quotes after reviewing them. Each delta commits to the snapshot, original item hash and proposed text. Edits use a conservative line-based three-way merge: nonoverlapping changes combine, conflicting alternatives remain explicit, and new owner notes are written instead of editing source files. A durable replay claim consumes the signed delta. Missing, deleted, foreign-owner or hash-changed sources fail the merge.

The algorithm is not a CRDT, so it does not claim that every concurrent edit merges without conflict. The package does not export model weights, a secure boot image, hardware keys, a hardware quote or an air-gap certificate. Server retention and exported-copy custody are distinct: withdrawal can prevent later platform use, but cannot revoke plaintext already opened on a device.

## 3. Software verification credentials

`credential.issue` accepts up to four supported replayable computations and up to 32 declared predicates over bounded scalar JSON pointers. The backend runs the same checked adapters used by Intelligence Studio, evaluates the predicates, creates salted Merkle commitments, and signs a public audience- and expiry-bound certificate. Public titles and predicate labels are explicitly owner-provided; the signature does not certify their natural-language meaning.

The private assertions, salts and paths live in an encrypted `credential.private` record excluded from LLM context. `credential.disclose` requires owner approval and returns selected leaves with their membership paths. It does not reveal the other predicate values. `credential.verify` and the offline command check the trusted signer, canonical encoding, signature, expected audience, expiry and any supplied membership proofs:

```sh
python scripts/verify_competence.py disclosure-bundle.json \
  --trusted-signer "$TRUSTED_SKYLEE_ED25519_PUBLIC_KEY" \
  --audience "$EXPECTED_RECEIPT_AUDIENCE"
```

A leaf commitment is not an execution proof. The certificate explicitly states `zero_knowledge_execution_proof=false`, `hardware_attested=false`, `real_world_truth_proven=false`, `upstream_retention_proven=false`, and `predicate_semantics_verified=false`. The issuer is `gateway_software`. An offline verifier cannot establish current source revocation or reverse the original audience's disclosure; it verifies the signed statement at its stated scope and lifetime.

A genuine zkVM credential would additionally require a separately built verification guest, pinned image/program ID, trusted input commitment and checked execution receipt. The [RISC Zero zkVM documentation](https://dev.risczero.com/api/zkvm) describes that different execution-proof model. This release does not emit a fake zkVM receipt.

## 4. Honest extraction admission and advisory scoring

`shield.fit` requires explicit observable feature names, owner-reviewed source-bound observations, disjoint independent group IDs for training/calibration and no duplicated vectors across those partitions. The method standardizes features, uses a positive shrinkage covariance estimate, and calibrates squared Mahalanobis scores with a finite held-out order statistic. Constant features and calibration sets too small for the requested tail fraction are rejected.

`shield.assess` produces a distance, threshold, tail-rank value and `review_only` flag. It does not identify an attacker, infer intent, fingerprint a device or automatically ban an owner. Replaying the assessment recomputes the model and source bindings. Exchangeability and representative observations are assumptions, not established by a checkbox.

The separate live limiter is deterministic infrastructure policy. `CHAT_REFILL_PER_MINUTE` defaults to 60 and `CHAT_BURST` to 10. A Redis Lua transaction uses Redis server time, refills a per-tenant/owner bucket, consumes one token and returns the wait. It stores no prompt text. A limiter timeout denies the new request with 503; over-limit requests receive 429 with `Retry-After`. Already-started response streams are not replaced with deceptive output. The advisory statistical score does not change this policy.

Actual Redis-server execution remains a deployment check; the release validation includes command-boundary fixtures, schema checks and HTTP wiring rather than claiming a real Redis load test.

## 5. Compute economics and pinned execution

`compute.plan` accepts a source-bound prompt and up to twelve dated, owner-reviewed offers. Each offer references a currently enrolled local provider, exact `sha256:` model revision, measured TTFT/output rate, price in integer micros/hour, preemption rate and checkpoint overhead. A measurement window spans at most one day. Context capacity and expected cost/time limits filter the candidates before deterministic selection.

The explicitly assumed independent constant-rate interruption process yields the expected time to finish a restartable segment of duration \(t\):

\[
E[T] = \begin{cases}t,&\lambda=0,\\(e^{\lambda t}-1)/\lambda,&\lambda>0.\end{cases}
\]

For checkpointable batch planning, the implementation searches a finite interval grid, includes checkpoint overhead, caps segment count and rejects out-of-range expectations. This is a conditional estimate, not an invoice cap or a measured production SLO. Checkpoint intervals below 0.01 seconds are rejected to avoid pathological division and model misuse.

`compute.execute` requires the exact plan digest and owner approval. It executes only an uninterrupted bounded local inference plan through the existing shared-budget router, pinned to the chosen provider/revision. Checkpointable proposals remain advisory and cannot use this execution path. The plan's source, current provider and expiry are rechecked after inference and before result publication. A partial or interrupted answer cannot be published as a completed run.

`compute.compatibility` compares reviewed model, tokenizer, architecture, context, engine and KV-dtype metadata. Equality is a necessary metadata check, not verification of tensors or authorization to transfer them. No cloud resources are provisioned. The release has no automatic spot bidding, external GPU credential use, live token migration, measured 80–90% savings or zero marginal cost.

Managed spot recovery needs application-level checkpoint/resume integration; see [SkyPilot's managed jobs guide](https://docs.skypilot.ai/en/stable/examples/managed-jobs.html). That deployment layer remains outside the implemented planner and pinned inference executor.
