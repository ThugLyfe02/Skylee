# V5: bounded geometry, abstractions, structural witnesses, tensor memory and anomaly detectors

These five modules add thirteen executable operations to the sovereign workflow engine. They calculate finite results over explicitly selected owner evidence. Every result retains the approved encoding, source revisions and exact citations. Computational correctness does not establish that a source is true, that an encoding captures its meaning, or that a statistical model applies to a new population.

The implementation uses the Python standard library and the NumPy already present in the backend environment. It does not add SciPy, an external inference call, a graph service, a vector lake, a training daemon, or a privileged execution service. Only `geometry.embed` in `local_embedding` mode calls the configured local embedding runtime. The other paths require no model weights.

## Operation and consent contract

| Operation | Result kind | Required input | Processing consent |
|---|---|---|---|
| `geometry.embed` | `geometry.embedding` | Quoted points, declared tangent coordinates or local embedding mode, approved metric assumptions | `memory` |
| `geometry.distance` | `geometry.distance` | Embedding record and named point pairs | `memory` |
| `geometry.curvature` | `geometry.curvature` | Quoted vertices and edges, positive rational lengths, lazy-walk policy, observation time | `memory` |
| `geometry.compare` | `geometry.comparison` | Two compatible curvature snapshots, approved stable identities, change threshold | `memory` |
| `abstraction.compress` | `abstraction.archive` | Exact quoted passages and bounded dictionary-search policy | `memory` |
| `abstraction.reconstruct` | `abstraction.reconstruction` | Archive record | `memory` |
| `structural.define` | `structural.graph` | Typed nodes, relation signatures and quoted facts | Core owner-authorized processing |
| `structural.match` | `structural.match` | Two graph records, matching mode and search budget | Core owner-authorized processing |
| `tensor.decompose` | `tensor.mps` | Source-bound numeric array, shape, rank cap and error target | `memory` |
| `tensor.query` | `tensor.query` | Tensor record and entry, sum or contraction query | `memory` |
| `immune.fit` | `immune.fit` | Approved feature schema and separated training, calibration and heldout observations | **`memory` and `training`** |
| `immune.activate` | `immune.profile` | Exact fit digest, passing heldout gate, explicit owner review and lifetime | `memory` |
| `immune.detect` | `immune.detection` | Live approved profile and newly quoted observations | `memory` |

`immune.required_consents()` exposes the additional training requirement to task admission, before task payload persistence. A revoke/re-enable cycle cannot revive a task admitted under an earlier consent revision. Activated profiles retain the fit as ancestry, so withdrawing a training source or its consent invalidates dependent profiles and detections through the existing record lifecycle.

These functions expose the existing `OPERATIONS`, `CONSENTS` and asynchronous `perform(ctx, operation, payload)` interface. Requests reject unknown fields and nonfinite numeric values. Boolean approvals use strict booleans. The service performs owner and tenant checks, encrypts records and applies the publication fence; the modules do not issue cross-owner SQL queries.

### Source binding and execution

For each selected source, obtain the normalized owner record using `GET /v1/sovereign/records/{id}`. Bind the server-returned `payload_sha256`, an exact JSON pointer, a character offset and an exact nonempty text span. Character offsets are Python Unicode code-point offsets, not UTF-8 byte offsets or JavaScript UTF-16 offsets. File citations can bind `/text` or a page string; interaction citations can bind an appropriate exact string under `/request` or `/response`.

Every operation checks the full payload digest and exact span. Source metadata is admitted before decryption: 512 KiB per source, 2 MiB aggregate, and 128 source reads through `Sources`/`Reader`, with tighter module limits below. Cryptographic `exchange.*` and `threshold.*` artifacts and operational secret fields are excluded. Metadata and current ancestry are rechecked after computation. Derived records are capped at 256 KiB of serialized JSON through the shared replay-record writer so escaping or base64 expansion cannot create an artifact that its own replay reader cannot reopen.

The worker creates an encrypted result and links every explicitly selected source or derived input as a parent. The platform's final transaction fences source liveness, original consent revisions, task generation, lease and any profile deadline. An operation returning a number in process is not permission to publish after revocation.

Each module also provides `analysis_context(ctx, record_id)`. It reopens the record and source ancestry, recomputes the relevant operation, compares the stored result with replay and emits bounded evidence for the intelligence controller. Raw tensor cores and embedding vectors, archive base64 and transport plans remain in the owner record rather than being copied into ordinary language-model context; bounded distance matrices may be included as calculated evidence. Exact structural mappings and selected dictionary entries may be included as declared evidence. Expired anomaly profiles are rejected during replay.

## 1. Hyperbolic coordinates and certified graph curvature

`geometry.embed` accepts 2–24 points and 2–16 output dimensions. Declared tangent coordinates are bounded to absolute value 10. Alternatively, `local_embedding` obtains the existing model's 384-dimensional vectors, normalizes and centers them, applies local PCA and maps the projection into the Poincare ball with an origin exponential map. It fixes SVD sign ambiguity and reports retained Euclidean variance. This path does **not** train the hierarchical embedding objective from [Nickel and Kiela's Poincare embeddings paper](https://arxiv.org/abs/1705.08039).

Curvature parameter `c` is positive and the ball has sectional curvature `-c`. Its radius is `1/sqrt(c)`. `boundary_radius` is a dimensionless radial cap, with default `0.95`; clipped point counts are reported. The metric calculation uses the stable expression

\[
d_c(x,y)=\frac{2}{\sqrt c}\operatorname{asinh}
\left(\frac{\sqrt c\lVert x-y\rVert_2}
{\sqrt{(1-c\lVert x\rVert_2^2)(1-c\lVert y\rVert_2^2)}}\right).
\]

Changing the projection sample changes its PCA frame. Coordinates from separate embeddings therefore cannot be treated as aligned without a separately established alignment. Equal Euclidean embedding directions, duplicate evidence or strong geometric proximity do not prove conceptual identity. The stored model configuration hash identifies configuration text; it does not attest weights or verify the semantic origin of vectors.

`geometry.curvature` separately operates on an explicitly declared **connected, undirected** graph of at most 16 vertices and 32 edges. Edge lengths are positive rational strings between `1/10000` and `10000`. The shortest-path metric is calculated exactly with `Fraction`; a long direct edge can have a shorter metric distance through other vertices. The random walk retains a declared laziness probability at its current vertex and distributes the remainder uniformly across neighbors. Lengths affect transport costs, not neighbor probabilities.

For each declared edge, the engine calculates the [Ollivier curvature](https://arxiv.org/abs/math/0701886) of these measures:

\[
\kappa(x,y)=1-\frac{W_1(m_x,m_y)}{d(x,y)}.
\]

Transport is an actual exact min-cost flow calculation. It uses bounded successive shortest augmenting paths, then builds a dual certificate from residual potentials. A separate checker verifies nonnegative transported mass, both marginals, every dual inequality and equality of primal and dual objectives. The result stores the plan, supports, marginals and rational dual values. Capacity exhaustion raises an error; an unchecked optimizer value is never labeled verified. Per-transport limits are 512 augmentations and 250,000 relaxations; rational certificate parsing additionally enforces arithmetic size limits.

`geometry.compare` requires increasing timezone-aware observation times, identical vertex identifiers and compatible metric/walk conventions. The owner must approve stable vertex meaning. It compares common edges, identifies added/removed edges and reports whether assumption text changed. Alerts mean a declared numerical threshold was crossed. An alert does not establish a change in scientific truth, causal structure or a real-world regime.

## 2. Finite dictionary abstraction with exact reconstruction

`abstraction.compress` implements a concrete two-part coding objective: serialized dictionary bytes plus serialized data bytes, including format headers, counts, literal markers, references and lengths. This follows the distinction between a model's description and the data encoded under it discussed in [Grunwald's MDL tutorial](https://arxiv.org/abs/math/0406077). The implementation searches its own finite literal dictionary family; it does not estimate Kolmogorov complexity.

It accepts 1–16 exact passages, at most 64,000 UTF-8 bytes combined and 32,000 per passage. It generates literal word-span candidates up to eight tokens long, retains at most 64 candidates and greedily accepts at most 16 entries. Every acceptance must reduce the **complete binary codec size**. Candidate generation is limited to 8,192 tokens. Literal regular-expression alternatives are escaped; they cannot execute a supplied regex or program.

The `SKYMDL1` archive uses canonical bounded varints, a literal UTF-8 dictionary and streams of literal/reference tokens. The decoder rejects malformed integers, invalid references, trailing bytes and expansions beyond the original admission limits. Compression succeeds only after exact byte-preserving reconstruction. Results report raw UTF-8 size, dictionary/header/data sizes, base64 JSON-value size, every accepted improvement, hashes and the selected dictionary.

A small or irregular input may be larger after framing; that fact is reported. Greedy selection can miss better combinations. The byte objective excludes encrypted database envelopes, duplicated source lineage metadata and the source records retained for audit; this is a transparent codec comparison, not a claim about net platform disk savings. No inferred phrase is automatically promoted into a scientific law, executable parser or model weight update.

## 3. Typed structural correspondence

`structural.define` stores up to 20 typed nodes, eight relation signatures and 64 relation facts, with arity 1–4. Node attributes are bounded explicit string pairs. Every node and fact carries an exact source quote; the owner approves the encoding assumptions. Each operation admits at most 32 source records and 64,000 quote bytes.

`structural.match` finds a type-preserving injection under one of three exact semantics:

| Mode | Witness condition |
|---|---|
| `subgraph` | Every mapped pattern fact exists in the target; additional target facts are allowed |
| `induced_subgraph` | The mapped pattern facts equal all target facts whose arguments lie inside the image |
| `isomorphism` | An induced correspondence that also covers every target node |

Relation names and full typed signatures must match exactly. Node labels are descriptive and are not match constraints. Attributes are exact constraints by default; the caller may explicitly disable attribute matching. Argument order, loops and repeated variables are preserved. There is no learned entity merge or hidden correspondence across tenants.

The implementation is bounded deterministic backtracking with partial relation feasibility checks and a separate complete-witness checker. It is not a reproduction of VF2; [Cordella and colleagues' graph-matching work](https://doi.org/10.1109/TPAMI.2004.75) provides broader method background. The default state budget is 10,000, the maximum is 50,000 and relation checks are capped at two million. `matched`, `no_match` and `inconclusive` are distinct. Only an exhausted finite search can return `no_match`; a budget limit returns `inconclusive`.

This proves preservation of an approved finite relational encoding. It does not prove equivalent business behavior, utility, causation, semantics or a category-theoretic equivalence between domains.

## 4. Tensor-train memory and checked contractions

`tensor.decompose` reads a flat numeric list at an approved source pointer, or a string containing a flat JSON numeric list. The numeric pointer and interpretation quote must bind the same full source revision. It rejects booleans, nesting, nonfinite numbers and magnitudes above `1e6`. The caller explicitly supplies C-order shape: 2–8 axes, each 1–64, and at most 8,192 elements.

The engine implements sequential truncated SVD on unfolding matrices, following the tensor-train construction described by [Oseledets](https://epubs.siam.org/doi/10.1137/090752286). It uses [NumPy's reduced SVD](https://numpy.org/doc/stable/reference/generated/numpy.linalg.svd.html), splits a global squared error budget across truncations, applies the requested rank cap and stores one rank-three core per axis. The maximum rank is 32 and the total core limit is 16,384 numeric elements. Singular-vector signs are normalized for replay.

It reconstructs the complete admitted tensor independently and reports actual Frobenius/relative error, discarded-singular-value error bound, ranks, rank-limited axes, raw/core float64 byte counts and actual core JSON bytes. The error comparison uses a stated floating-point roundoff allowance. A rank cap may prevent the requested tolerance; the result reports that condition rather than declaring success. Even a zero tolerance does not assert symbolic exactness.

`tensor.query` supports an indexed element, sum of all elements, or contraction against one supplied vector per axis. It contracts the cores, independently evaluates the same operation against the original dense source array, and checks

\[
\left|\langle X-\widehat X, w_1\otimes\cdots\otimes w_d\rangle\right|
\leq \lVert X-\widehat X\rVert_F\prod_j\lVert w_j\rVert_2
\]

with the reported roundoff allowance. That independent dense reference is deliberate: this bounded path provides an inspectable numerical result, not an unqualified memory or latency benchmark. It does not tensorize arbitrary natural-language history or guarantee low rank for every input.

## 5. Negative-selection anomaly profiles with finite calibration

`immune.fit` accepts an explicitly approved schema of 1–16 named numeric features, units and bounded normalization ranges. Each observation is an exact quoted JSON object containing precisely those feature keys. Duplicate keys, coercible booleans and unknown features are rejected. Feature extraction is supplied and reviewed by the owner; the engine does not read keystrokes or invent labels from user behavior.

Training, calibration and heldout sets use distinct sample identifiers, disjoint source records and disjoint source-group identifiers. There are at most 192 observations and 32 source records in total. Training and calibration labels must be normal. There must be at least four normal training groups and ten normal heldout groups. Group labels cannot conflict within heldout data. Declared independence cannot be proved from identifiers; the output states that it remains an owner assertion.

The model selects up to 16 farthest-first prototypes from training data. A seeded generator proposes at most 2,000 bounded feature-space detector centers; a center is retained only if its radius excludes every admitted normal training point. Up to 32 detectors are retained. Insufficient accepted centers are reported as such. This is a real-valued, bounded use of the negative-selection idea introduced by [Forrest and colleagues](https://conferences.computer.org/sp/pdfs/sp/1994/00044264.pdf), not a claim to reproduce their binary-string detector or cover unknown attacks.

An observation's score combines its nearest prototype RMS distance with a bounded detector activation. A source group's score is the maximum of its observation scores. Calibration uses a finite split-conformal rank:

\[
k=\lceil(n+1)(1-\alpha)\rceil,\qquad q=s_{(k)}.
\]

The request fails if `k > n`; it never silently substitutes an infinite or arbitrary threshold. For example, a target of `0.05` needs at least 19 calibration groups. A score is flagged only when strictly greater than `q`; equal-score ties are conservative. The reported rank p-value is `(1 + count(calibration_score >= query_score))/(n+1)`. These calculations rely on the applicable exchangeability and grouping assumptions of [split conformal methods](https://arxiv.org/abs/2107.07511). They are not guarantees under drift, adversarial selection, repeated tuning on the calibration set or mismatched future group construction.

Heldout validation reports observed normal false positives, optional anomaly true positives and a two-sided 95% [Wilson interval](https://doi.org/10.1080/01621459.1927.10502953) for the normal-group error rate. The owner chooses the maximum allowed upper endpoint; activation is blocked unless the heldout upper endpoint passes. This interval requires the relevant binomial sampling assumptions and is not an independently certified production bound.

`immune.activate` additionally requires the exact fit payload digest, explicit owner approval and a review note. It creates an **advisory** profile lasting 1–30 days, default seven. `immune.detect` scores at most 64 new observations and labels any values outside the admitted feature range as outside the calibration domain. It never blocks a user, mutates code, creates a firewall rule or promotes a model. Fit, profile and detection replay reconstruct the model and calibration from the bound evidence; profile expiry is checked before and after work and fenced at publication.

## Running and reproducing the slice

Use the standard deployment and authentication setup in the repository runbook. No new database schema or service is required specifically for these five record-backed modules. The capability endpoint supplies their exact JSON schemas. Submit requests through the durable workflow API using fresh UUID idempotency keys:

```sh
curl --fail-with-body -H "Authorization: Bearer $SKYLEE_TOKEN" \
  "$SKYLEE_API_URL/v1/sovereign/capabilities"

curl --fail-with-body -X PUT -H "Authorization: Bearer $SKYLEE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"enabled":true,"acknowledged":true}' \
  "$SKYLEE_API_URL/v1/sovereign/consents/memory"

curl --fail-with-body -X POST -H "Authorization: Bearer $SKYLEE_TOKEN" \
  -H 'Content-Type: application/json' --data-binary @operation-request.json \
  "$SKYLEE_API_URL/v1/sovereign/tasks"

curl --fail-with-body -H "Authorization: Bearer $SKYLEE_TOKEN" \
  "$SKYLEE_API_URL/v1/sovereign/tasks/$SKYLEE_TASK_ID"
```

`operation-request.json` contains exactly `operation`, `payload` and `idempotency_key`. The payload is one of the table's typed requests. `immune.fit` also needs the equivalent acknowledged consent request for `/consents/training`; enabling memory alone is insufficient. Use authenticated record exports to obtain real source IDs, pointers and hashes. Synthetic IDs or a hash of a selected excerpt are not valid source bindings.

The verification environment does not require model-serving weights:

```sh
python -m pip install -r requirements-test.txt
PYTHONPATH=backend python -m pytest -q tests/test_v5_geometry_memory.py
```

The focused suite checks exact transport against an independent two-variable linear oracle, graph witnesses against exhaustive permutations, known curvature examples, exact Unicode reconstruction, malformed/expanding archive inputs, rank-one and rank-capped tensor examples, dense contraction references, negative-selection exclusion, finite calibration, heldout failures, source withdrawal, ownership, consent, expiry and altered stored results. Only storage/identity/consent I/O and an explicitly labeled local-model transport fixture are controlled. Mathematical routines execute the production implementations.

NumPy/BLAS upgrades can change floating-point SVD bases, especially in repeated singular subspaces. Numerical artifacts record version information where relevant and replay fails closed on a differing canonical result; regenerate affected records after qualification rather than silently trusting an old summary. Run these jobs in the existing bounded worker pool and keep BLAS thread counts controlled in deployment. `asyncio.to_thread` avoids ordinary event-loop computation but is not a native-code sandbox or guaranteed cancellation boundary.

No live cloud inference, GPU throughput, browser interaction, encrypted database deployment, Docker stack, SSO policy or production anomaly distribution was qualified by this focused suite. Source/consent invalidation prevents future platform use; it does not retract exported archives, copied numerical factors or external model artifacts. Existing retention and source deletion policies continue to apply.
