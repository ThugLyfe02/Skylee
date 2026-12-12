# Skylee V7.1 — AXIOM epistemic hardening

## Scope
This additive release extends the supplied V7 source archive. It retains all 202 previous operation contracts, adds ten operations (212 total), and adds eight deterministic replay adapters (51 total). No database migration or additional dependency is introduced. Existing V7 deterministic calculation records retain their original version string. The HTTP contract's version and affected family enum were updated offline; regenerate the complete OpenAPI document in the fully provisioned runtime.

## Execution and trust boundaries
All new operations are owner-scoped, require `memory` consent and an explicitly reviewed exact evidence span. They use the existing durable job and encrypted record machinery. Source lineage and consent are rechecked by existing publication fences. Model-backed tasks use only local inference and retain their request, sources, output, review or measured label outcome. They are not presented as deterministic replays. The eight numerical operations are re-evaluated from their saved input and exact source bindings before Studio use.

| Operation | Input and output | Limitation |
|---|---|---|
| axiom.claims | Canonical source facts, explicit interval claims; exact rational comparison and conflicts | Numeric encoding only; does not entail arbitrary prose or authenticate fact truth |
| axiom.benchmark | Up to 128 reviewed labeled predictions; confusion matrix, slices, correctness Brier and failures | Supplied observations, not a live benchmark |
| axiom.qualify | Model configuration fingerprint, declared reviewer and author IDs, disjoint declared groups, heldout data | Statistical screen only; reviewer identity, labels and independence not authenticated by this operation |
| axiom.regression | Reviewed misclassified case and confirmation quote; candidate fixture excludes prior model answer | Source anchor is not independent label authentication; no auto-merge into protected holdout |
| axiom.budget | Explicit risk flags, calls/tokens cap; policy-selected topology and exact reservations | Not learned information-gain control, input-token cost or monetary budget |
| axiom.invalidate | Bounded declared dependency graph; transitive impact closure, cycle safe | Plan only. The authenticated existing record DELETE endpoint enforces actual database lineage revocation |
| axiom.specialist | Matched heldout comparisons for up to four configurations in one declared domain | Advisory only; no automatic provider qualification, routing or domain adapter training |
| axiom.attribution | Complete matched coalition scores for up to five stages; exact rational Shapley values and efficiency | Attribution to supplied value function, not causal identification absent controlled interventions |
| axiom.adaptive_review | Explicit risk flags, evidence, question and inference budget; actual bounded local review DAG | Non-deterministic model output; no independent truth certification |
| axiom.live_benchmark | Up to four reviewed classification prompts sharing bound evidence, one eligible pinned local provider | Expected labels withheld from request messages, exact label scoring; not a full benchmark or confidence calibration |

## Structured assertion contract
A source span may contain entire lines `FACT <fact_key> <unit> <lower> <upper>`. Numeric syntax is signed decimal, max 24 integer and 12 fractional digits, exact rational comparison. A separate claim uses the same key and unit. All matching evidence intervals must be consistent and contained within the claim interval to classify supported. Disjoint bounds can contradict; partial overlaps, missing facts, mismatched units, and inconsistent sources are unknown. A fact key must be time/scope-specific when facts change over time. Quotes and human interpretations must be reviewed. The free-text `statement` is a label, not parsed semantics.

The strict AXIOM audit now checks standalone `CLAIM <fact_key> <unit> <lower> <upper>` lines in the final answer. Any unknown, contradicted, or malformed canonical claim blocks publication even if the model audit finds no issue. Prose and omitted canonical statements are not covered; the audit exposes the exact count. Do not treat a zero-claim pass as factual certification. The existing model audit, exact quotation checks, citation checks and post-review non-modification rule remain intact.

## Risk and budget
Explicit high-stakes or conflicting-source flags require the five-stage AXIOM topology. Material uncertainty selects four-stage dialectic; ordinary reviewed analysis uses three calls. The planner matches existing orchestration's output-token reservation formula. Insufficient caps reject rather than silently reduce depth. The complete topology is also checked before the existing BudgetRouter executes any branches; actual per-call atomic reservations, deadlines, provider context limits and local-only policy still apply. Risk flags are caller-declared, not calibrated psychological estimates. The new adaptive operation is opt-in; ordinary chat's existing modes are unchanged.

## Evaluation and selection
`axiom.qualify` requires 30 distinct declared groups, five observations per category, Wilson lower bound >= 0.8 on all-correct group outcomes, binary correctness Brier <= 0.1, and zero errors on critical categories. These are policy thresholds, not evidence of population reliability. `axiom.specialist` requires identical domain, prompts, labels, categories and group assignments across candidates, and ranks eligible candidates by group lower bound and Brier. It never writes model_qualifications. Use the inherited independently approved counterfactual qualification workflow for actual production routing. A dedicated cryptographically authenticated domain-specific qualification registry and calibrated natural-language verifier remain next milestones.

The live benchmark uses a separately typed fixture (no prediction or confidence field). It sends only prompt and selected evidence, never the expected label field. Incorrect or malformed labels, wrong provider, truncation and filtering are failures. Owners must ensure labels are not accidentally embedded in supplied evidence or prompts. Small batches enable controlled testing within the shared six-call cap. The fixture in examples is a public smoke example, not a private holdout. The regression operation produces an inspectable candidate, not an automatically promoted benchmark case.

## Invalidation
`axiom.invalidate` computes closure over explicitly declared graph edges; it does not infer semantic dependencies or query the full database. The Horizon AXIOM workspace now also exposes the existing authenticated revocation endpoint for a loaded non-source derived record, requiring the exact UUID as confirmation. The inherited SQL function revokes descendants, cancels affected tasks, revokes related examples and contributions, and expires the owner's cache. Actual database enforcement is inherited and was not rerun here. No model finding can erase records by itself. Source files and interactions continue to use their dedicated deletion routes.

## Operational acceptance gates
1. Install locked dependencies, run `PYTHONPATH=backend:tests pytest -q` and the existing GitHub CI workflow; require all connected database and service regressions to pass.
2. Run the full Compose stack, smoke scripts, and dependency-aware frontend build. Regenerate contracts using `PYTHONPATH=backend python scripts/export_contracts.py`.
3. Establish a blinded, source-disjoint, independently labeled adversarial benchmark; run actual local model evaluations. Compare baseline and candidate per slice with measured cost and latency. Do not promote based on public examples.
4. Extend canonical claim checking to independently evaluated natural-language entailment, coverage/atomicity assessment and calibrated abstention. Test quote anchoring, conflicting evidence, numerical units and temporal scope.
5. Bind specialist qualifications to independently authenticated reviewer identity, exact model weights/config, domain and expiry. Implement approved, revocable domain-specific routing before enabling it.
6. Expand invalidation from owner-approved records to reviewed proposition identities with complete dependency metadata; verify concurrent withdrawal, cache reuse and in-flight publication in PostgreSQL/Redis.
7. Run randomized stage ablations against a frozen holdout, with paired outcomes and uncertainty intervals; only then interpret contribution estimates causally.
8. Preserve existing V7 research limitations: real federated training, hardware/ZK proofs, live escrow, GPU-scale simulations, autonomous provisioning and qualified deployment remain outstanding.
