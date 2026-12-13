# V7.2 — AXIOM qualification frontier

Additive source increment from V7.1. Nine new typed operations, eight deterministic replay adapters; 221 catalog entries, 59 replay families. No DDL or new dependency. All new workflows use existing owner-scoped source bindings, memory consent, encrypted staged results and publication fences. Open `/horizon` → AXIOM intelligence qualification or AXIOM epistemic hardening. Runtime integration is not deployment-qualified here.

| Operation | Algorithm | Limit / authority |
|---|---|---|
| axiom.circuit | Wilson group-success lower bound; critical failure suspension recommendation | 256 distinct declared groups; advisory only; not a persistent live circuit breaker |
| axiom.depreciate | Exponential half-life freshness with zero weight for withdrawn/conflicting input | 128 entries; declared freshness, not truth probability; not automatic retrieval mutation |
| axiom.capital | Exact bounded integer 0/1 knapsack with deterministic ties | 64 actions / 10,000 cost units; additive declared benefit, not measured EIG |
| axiom.ground_truth | Bind declared labels to exact source quotes and their digests | Not independent truth adjudication |
| axiom.counterfactual | Paired outcome comparison, exact two-sided discordant-pair binomial test, per-category regression | 256 distinct declared groups; no causal claim from observational input |
| axiom.mutation | Digest-bound candidate screening, group split, coverage, zero individual regressions, positive statistically significant improvement | Review candidate only; no code generation or production activation |
| axiom.contamination | Transitive graph closure, circular lineage, revoked ancestors, exact-digest and development ancestry checks | 256 declared nodes; no automatic vault scan or semantic near-duplicate detection |
| axiom.science | Hypothesis and declared falsification rule with paired results and counterexample reporting | Not general rule execution or verified preregistration; never certifies discovery |
| axiom.paired_benchmark | Two eligible pinned local providers, alternating order, same source evidence and prompts, labels withheld, strict output classification | 3 cases / 6 calls; no fallback credit; small test batches are not qualification |

All eight deterministic records can be selected for Studio replay. Recompute under source and consent checks, compare complete canonical record, reject mismatches. Existing strict review and numeric claim gate are unchanged. Existing V7/V7.1 operation schemas are preserved. Prior versions remain replayable. New results do not authorize routing, external egress, deletion, model updates or code deployment.

## Public adversarial corpus
`examples/axiom_v72_public_corpus.json` contains 60 generated cases in 12 source groups across the five benchmark categories. It is a synthetic smoke corpus, not a secret holdout. Citation category checks missing evidence, not arbitrary citation parsing. Import each source fact as owned source evidence and use exact source binding; choose cases sharing that source for a paired batch. Never send expected labels as part of a prompt or use this corpus as confidential qualification evidence. Multiple prompts sharing a source are not independent groups. Use independently curated real cases for deployment qualification.

Regenerate with `python scripts/axiom_challenge_corpus.py examples/axiom_v72_public_corpus.json`.

## Offline independent review receipt
`scripts/axiom_review_receipt.py` signs exact report bytes and a declared reviewer/author pair using Ed25519. Verification requires an independently pinned PEM public key and expected reviewer and author identities. The key itself must be enrolled and controlled separately; a signature does not prove reviewer independence or truth. The receipt confers no production authority. Example:

```
python scripts/axiom_review_receipt.py issue --report report.json --receipt receipt.json --key reviewer-private.pem --reviewer reviewer-01 --author candidate-01 --verdict accept_for_review
python scripts/axiom_review_receipt.py verify --report report.json --receipt receipt.json --key reviewer-public.pem --reviewer reviewer-01 --author candidate-01
```

Use an existing offline key provisioned by the operator, not a key supplied inside the report. No server enrollment or routing bridge is added.

## Completion boundaries and next gates
Claim-level free-text entailment remains open. Independent signed review is now available offline but authenticated server-side domain qualification is still open. Paired local evaluations are implemented but not run against real models here. Automatic specialist routing, persistent operational circuit state, automatic freshness-based retrieval, actual causal reasoning-stage interventions, protected evaluation custody, scientific rule compilation and mutation deployment require separate qualification. Do not weaken the inherited deterministic final review gate or silently downgrade review when budgets expire.

Before rollout: install locked dependencies, regenerate full contracts, run complete Python suite and full TypeScript build, then run connected PostgreSQL/Redis/model and browser tests, backup/restore and load tests. Preserve existing encryption keys, object and database volumes, and configuration. No database migration is needed from V7.1. Roll back application containers together to the prior source; new operation results remain stored but cannot be replayed by the older implementation. Export them before rollback if necessary. Do not delete data to downgrade.
