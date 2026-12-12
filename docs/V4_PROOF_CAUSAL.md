# V4: source-bound proofs and explicit causal computation

These two capabilities turn selected evidence and owner-approved assumptions into bounded, checkable computations. A verified formal implication is conditional on its encoding. A structural causal simulation is conditional on its graph, coefficients and noise assumptions. Neither establishes that a document is true or that its interpretation is correct.

Implementation:

- `backend/skylee/sovereign/proof_loop.py`: source binding, local formalization proposals, explicit review binding, exact entailment and proof bundles.
- `backend/skylee/sovereign/causal.py`: finite linear structural causal models, interventions, paired simulation and unit counterfactuals.
- `scripts/verify_proof_bundle.py`: portable standard-library certificate checker, independent of the application, LLM and solver.
- `tests/test_v4_proof_causal.py`: executed mathematical and policy regression tests.

These two workflows need no additional tables. The complete V4 upgrade still requires `db/frontier_schema.sql` for its cryptographic replay claims, threshold policies and worker lanes. Proof and causal records use the existing encrypted Store, owner/tenant authorization, provenance parents, consent revisions, staged workflow records and publication fences. The operation registry exposes the exact Pydantic schemas.

## Workflow and integration

```mermaid
flowchart TD
    S[Authorized source snapshots] --> P[Local formalization proposal]
    P --> R[Owner reviews exact digest]
    R --> C[Consistency and entailment checks]
    S --> C
    C --> B[Portable proof bundle]
    B --> V[Independent certificate checker]
    S --> M[Owner-approved structural model]
    M --> I[Intervention or unit counterfactual]
    B --> A[Revalidated analysis context]
    I --> A
    A --> F[Source and consent publication fence]
```

| Operation | Consent | Result record | Fixed version |
|---|---|---|---|
| `proof.propose` | `memory` | `proof.proposal` | `skylee-proof-proposal-v1` |
| `proof.check` | `memory` | `proof.checked` | `skylee-proof-bundle-v1` |
| `causal.define` | `simulation` | `causal.model` | `skylee-linear-scm-v1` |
| `causal.intervene` | `simulation` | `causal.intervention` | `skylee-causal-intervention-v1` |
| `causal.counterfactual` | `simulation` | `causal.counterfactual` | `skylee-unit-counterfactual-v1` |

Submit an operation through `POST /v1/sovereign/tasks` with the ordinary `operation`, `payload` and `idempotency_key` fields, then poll its task ID. A task's `record_id` identifies the durable output. Consent is explicit and scoped; submitting an operation does not enable consent automatically. A source UUID conveys no permission.

Both modules expose `analysis_context(ctx, record_id)`. The proof helper reauthorizes the artifact, reloads its source snapshots, checks exact quotations and hashes, verifies its certificate, and returns the complete formal problem, separate claim, interpretations, status and digests. The causal helper reloads the approved model and sources, parses the stored typed request, recomputes the result, and requires canonical equality with the stored payload. It returns the full model and numerical result; sample-preview rows are omitted from synthesis context. It does not omit equations, units, assumptions or uncertainty qualifications.

These helpers acquire the corresponding consent and record source reads in the shared workflow context. The caller must preserve the existing final publication fence. Mandatory checked computation context must either fit the selected model's capacity or fail visibly; it must not be silently summarized into a stronger claim.

## 1. Proof proposal, explicit review and checked claim

### Exact source binding

Each proposed source citation supplies a `binding_id`, owner-authorized `source_id`, JSON `pointer`, zero-based character `start`, and exact `quote`. An optional `expected_source_sha256` pins the caller's previously observed payload. The server records:

- Exact source kind and UUID.
- Full source-payload SHA-256 under sorted, compact UTF-8 JSON canonicalization.
- Referenced string-field SHA-256 and quotation SHA-256.
- The original pointer, offset and quotation.
- A stable `[Record:UUID:binding_id]` citation.

Offsets count Unicode characters in the original string, not UTF-8 bytes. Pointer paths follow RFC 6901 escaping, reject malformed escapes and noncanonical list indices, and are bounded to sixteen components. A quoted fragment must match exactly at its offset; a similar phrase elsewhere does not pass.

`Store.describe` authorizes and admits encrypted sizes before `Store.get` decrypts a payload. Parsed files use `parsed_encrypted_bytes`, accounting for the normalized page/text copies. Sources are rebound after generation and computation. The child record retains the source and proposal/model parents, so withdrawal flows through the existing lineage machinery.

Cryptographic `exchange.*` and `threshold.*` records are rejected by descriptor kind before decryption. The evidence `OMIT_KEYS` policy, plus normalized sensitive-key fragments, blocks pointers into compiled prompts, PII maps, credentials, private keys, secret shares and related operational fields. This is a field-selection policy, not a claim that arbitrary free text contains no sensitive information. All generation here remains local-only.

### The local proposal is unapproved

`proof.propose` accepts a question, explicit source quotations and an output-token budget. It makes at most two local model calls: initial generation and one repair of JSON/schema/reference errors. It never sends source material to an external provider. Unknown fields, duplicate JSON keys, nonfinite numbers, unknown citations, nonlinear expressions and invalid variable/premise mappings are rejected.

The proposed `Formalization` contains:

1. A `LinearProblem` with named variables and explicit premises.
2. A separate `Constraint` representing the claim to check.
3. A natural-language claim statement and cited source-binding IDs.
4. A meaning, unit label and source interpretation for every variable.
5. A cited interpretation for every premise.
6. Explicit interpretation limitations.

The model's output is a candidate interpretation. Source-quotation checking does not prove that a premise follows from its cited text. Unit labels are retained for review, without pretending that a string label establishes dimensional correctness.

The response includes the complete proposal, its `proposal_sha256`, and `status=requires_explicit_owner_review`. The gateway does not automatically accept a model's own formalization.

### Owner approval binds one exact proposal

`proof.check` requires `proposal_id`, the exact `proposal_sha256`, `owner_approved=true`, and a review note. Boolean coercions such as `"true"` or `1` are rejected. Source content and quotations are revalidated before computation. The approval is tied to the authenticated owner through the existing task and Store authorization.

Review should check what each symbol means, units and ranges, missing exceptions, whether the premises were actually asserted, and whether the desired claim has accidentally been included as an assumption. A certificate cannot correct an inappropriate encoding. Changing any part of a proposal requires a different digest and review.

### Non-vacuous entailment

The checker first solves the premises in exact rational linear real arithmetic. A satisfying witness must pass an independent substitution check before the system can report entailment. If the premises are inconsistent, the result is `inconsistent_premises`, with `entailed=false` and a checked inconsistency certificate. The system explicitly refuses to treat logical explosion as useful proof of a claim.

For consistent premises, each claim direction is checked against its strict negation using bounded exact Fourier–Motzkin elimination. Strict inequality flags are propagated through positive combinations. Reconstruction chooses a rational interior point for an open interval. There is no floating-point tolerance or arbitrary epsilon that could erase a small counterexample.

For premises \(Ax\leq b\) and a target \(a^T x\leq\beta\), an entailment certificate contains nonnegative rational multipliers satisfying:

\[
\lambda\geq0,\qquad A^T\lambda=a,\qquad b^T\lambda\leq\beta.
\]

The verifier checks these identities exactly. Equality claims require both directions. A consistent counterexample must satisfy every premise and strictly violate the named target direction.

| Status | Meaning |
|---|---|
| `entailed` | Premises have a checked witness and the claim has a checked implication certificate. |
| `not_entailed` | A checked rational counterexample satisfies the premises and violates the claim. |
| `inconsistent_premises` | A checked contradiction exists; useful entailment is refused. |
| Capacity failure | The bounded computation did not complete; no claim certificate is published. |

The scope is rational **real linear** arithmetic. Nonlinear claims, integer-only deductions, arbitrary theorem statements and natural-language truth lie outside this solver. Generated Lean, Python or shell programs are never executed by this module.

### Independent export verification

A `proof.checked` record contains a `bundle` with the proposal, bound owner-review assertion, checked result, scope, proposal hash and bundle hash. The portable verifier has its own expression compiler and coefficient checker and imports only Python's standard library. It does not import Skylee, load an LLM, invoke Z3, query a database or access the network.

Save the returned bundle, or the operation result containing its `bundle` field, as JSON and run:

```sh
python -I scripts/verify_proof_bundle.py proof_bundle.json
```

To verify exact source snapshots too, supply a JSON object mapping every source UUID to its complete source payload:

```sh
python -I scripts/verify_proof_bundle.py proof_bundle.json --sources source_payloads.json
```

Exit `0` means a valid, non-vacuous formal entailment. Exit `2` means a valid `not_entailed` or `inconsistent_premises` result. Exit `1` means invalid or malformed evidence. The source snapshot option checks payload/field/quote hashes and offsets; it does not authenticate the author of a document.

An unsigned exported hash proves neither owner identity nor current source liveness. Someone who controls an unsigned bundle can replace its proposal and hashes; they still must produce a valid mathematical certificate for that replacement, but its origin is not authenticated by this checker. The result explicitly reports those limits. Exported copies cannot be recalled through later database withdrawal.

## 2. Explicit structural causal model

### Owner-approved equations

Each node has a name, meaning, unit, integer time label, intercept, parent coefficients and additive exogenous noise:

\[
X_i=b_i+\sum_{j\in\operatorname{pa}(i)}a_{ij}X_j+U_i.
\]

The owner supplies a finite directed acyclic graph. Duplicate names/parents, undeclared nodes, self-edges, zero-coefficient edges, cycles and edges from a later time label to an earlier one are rejected. Same-time edges are allowed only when the resulting graph remains acyclic. Feedback must be explicitly expanded into separate time-indexed nodes.

Every intercept, edge coefficient and noise specification carries a `Basis`:

- `source_supported_assumption` requires exact source-binding IDs and a justification.
- `owner_assumption` requires a justification and has no source-binding IDs.

Both are assumptions. The output distinguishes quotation support from causal identification. A paper or contract mentioning a slope does not by itself identify a causal effect. The implementation does not discover a causal graph, fit a regression and call it causal, or claim that an observational association establishes an intervention effect.

Noise distributions are explicit bounded uniform, finite discrete or constant distributions. Discrete values are unique, probabilities are positive exact rational strings, and probabilities must sum exactly to one. The current model requires independent exogenous noises. A common cause must be represented explicitly as a node; unmodeled dependence is an assumption failure, not an automatically repaired model.

`causal.define` requires strict owner approval and a review note. It stores the full model, source bindings, owner review, model SHA-256, topological order and source-support table. Subsequent requests bind that exact model digest.

### Atomic interventions and paired effects

`causal.intervene` accepts a nonempty intervention map, optional reference intervention map, outcome names, seed and sample count. `do(X=x)` replaces X's structural equation with the supplied constant. It removes the incoming parent effects and exogenous noise for that node in the intervened world. It does not filter observations whose X value happens to equal x.

Both worlds use the same vector of exogenous noise draws for each sample. This common-random-number pairing preserves sample-level comparability and can cancel unrelated noise in the difference. The result retains the seed, noise-trace digest, removed edges, reference/intervention/paired-effect summaries, small paired preview and explicit assumptions.

Because the SCM is linear, the engine also computes exact rational model expectations by propagating each noise distribution's exact mean through the equations. Those expectations provide a deterministic reference alongside float Monte Carlo estimates. They remain conditional on the assumed SCM.

Reported intervals are approximate 95% Monte Carlo intervals for a **mean** using the sample standard error. Sample quantiles separately describe the simulated outcome distribution. Neither represents parameter uncertainty, causal-identification uncertainty or calibrated real-world forecasting error. Very small discrete probabilities and uniform sampling use the numerical precision of Python's floating-point random sampler; exact analytic means and exact unit calculations do not share that approximation.

For example, if an explicit common cause U determines X and also contributes to Y, `do(X=1)` preserves U's population distribution. Conditioning on `X=1` could select a different distribution of U. The regression suite contains this distinction and checks that the implementation actually replaces the equation.

### Unit counterfactual: abduction, action, prediction

`causal.counterfactual` requires one exact observation for **every** modeled node, a description of the observation, and an intervention map. The supplied numbers are owner assertions; the engine does not manufacture missing observations.

It performs three computations:

1. **Abduction:** recover each unit's noise exactly as \(U_i=X_i-b_i-\sum_j a_{ij}X_j\). Reject values outside the declared noise support.
2. **Action:** replace the intervened equations with the requested constants.
3. **Prediction:** propagate the same recovered noises through the modified graph using exact rational arithmetic.

The original equations must reconstruct all observations exactly. Partial observations are rejected because this implementation does not infer a distribution over unidentified noises. Complete observations identify residual noises **conditional on this supplied additive model**, not the validity of the model itself.

The test fixture uses:

| Equation | Noise assumption |
|---|---|
| \(X=U_X\) | Uniform on [0, 10] |
| \(Y=-2X+U_Y\) | Uniform on [−5, 5] |
| \(Z=80+3Y+U_Z\) | Uniform on [−20, 20] |

For observed \((X,Y,Z)=(0,5,110)\), abduction yields \((U_X,U_Y,U_Z)=(0,5,15)\). Under `do(X=5)`, the exact model counterfactual is \((5,-5,80)\). The difference in Z is −30 units. These are synthetic arithmetic facts about the specified equations, not predictions about an empirical population.

## Resource and trust boundaries

| Boundary | Enforced limit |
|---|---|
| Source bindings | 24 unique binding IDs; 48,000 combined quotation UTF-8 bytes |
| Source payload admission | 2 MiB per source; 4 MiB combined, before decryption where descriptors permit |
| Individual quote | 8,000 characters and 16,000 UTF-8 bytes |
| Local proof generation | Two calls total, up to 4,096 output tokens per call; 128,000-byte compiled message limit |
| Formal problem | 12 variables, 64 premises, 2,048 expression nodes and 24 expression depth |
| Exact arithmetic | 2,048-bit rational intermediate limit |
| Negated-claim elimination | 4,096 projected rows, 20,000 generated pairs, eight-second checked loop budget |
| SCM graph | 24 nodes, 96 edges, 16 parents per node |
| SCM inputs | Exact rational strings with absolute value at most \(10^{12}\) |
| Paired sampling | 100–10,000 samples; one million bounded arithmetic/sample steps; ten-second checked loop budget |
| Float simulation state | Finite values with magnitude no larger than \(10^{100}\) |
| Portable verifier input | Four MiB per JSON file; duplicate keys and nonfinite JSON numbers rejected |

Budget exhaustion fails the operation. It is never converted into an affirmative proof, a successful simulation, or a fabricated fallback answer. CPU computations use bounded trusted interpreters, not `eval`, `exec`, arbitrary SMT-LIB, generated code or external scripts.

The Store's encrypted record commits and the enclosing durable task perform current source/consent/lease fencing. Cancellation or revocation may occur while bounded computation finishes, but its result must not publish afterward. The existing platform's KMS, identity, database role and process-isolation trust boundaries still apply.

## Observed validation

The focused command completed with **48 passed**, including the installed Z3 corroboration test; no tests in this focused run were skipped:

```sh
PYTHONPATH=backend python -m pytest -q tests/test_v4_proof_causal.py
python -m ruff check backend/skylee/sovereign/proof_loop.py \
  backend/skylee/sovereign/causal.py tests/test_v4_proof_causal.py \
  scripts/verify_proof_bundle.py --select F,E9
```

The observed suite includes 40 seeded two-dimensional entailment cases compared with independent exact vertex enumeration and 64 generated rational cases compared with Z3 negation checks. It also executes the standalone verifier with Python isolated mode, checks tampered certificates after rehashing, validates both equality directions, rejects vacuous entailment, exercises strict-boundary counterexamples, prevents oversized cancelling witnesses from exceeding the portable checker budget, checks quote/offset/hash failures and source withdrawal, and confirms pre-decryption rejection of opaque artifacts and operational-secret pointers.

Causal checks include exact abduction/action/prediction, interventions on mediators, a confounded example distinguishing intervention from conditioning, common-random-number pairing, exact model means, graph/time validation, partial-observation denial, nonfinite/oversized arithmetic rejection and deterministic replay before synthesis.

Model, database and identity I/O in this focused suite use explicitly test-owned fixtures. The arithmetic, causal algorithms, independent checker and Z3 are real computations. No live LLM generation, connected PostgreSQL/Redis workflow, hardware enclave, gVisor or production latency test was executed by this focused suite. Its pass is not evidence of model translation quality or production certification. The environment emitted one AnyIO pytest-plugin deprecation warning.

## Primary technical references

- [Z3 arithmetic documentation](https://microsoft.github.io/z3guide/docs/theories/Arithmetic/) distinguishes mathematical reals from floating-point arithmetic and describes the linear-real fragment. This module's certificate generator is its own bounded rational elimination implementation; the tests use Z3 as a separate corroborating solver.
- [DoWhy: interventions](https://www.pywhy.org/dowhy/v0.12/user_guide/causal_tasks/what_if/interventions.html) documents intervention semantics in a supplied graphical causal model.
- [DoWhy: counterfactuals](https://www.pywhy.org/dowhy/v0.12/user_guide/causal_tasks/what_if/counterfactuals.html) explains recovering additive-noise residuals and retaining the same unit-specific noises in an alternative world. This implementation uses its own explicit rational linear mechanisms and does not invoke DoWhy fitting.
- [Lean: validating a proof](https://lean-lang.org/doc/reference/latest/ValidatingProofs/) separates checking a formal statement from establishing its intended meaning, and discusses the security risks of running untrusted proof-building code. This release executes no Lean code and makes no Lean-verification claim.
