# AXIOM V9 — sovereign evidence compiler and verification planning

## Objective

The core differentiator is not an additional language model. It is a
reproducible, private evidence lifecycle that makes uncertainty visible and
directs review resources at unresolved dependencies. V9 is additive to V7.7/V8.
No model, retrieval index, deployed policy, credential issuance, existing
operation schema or historical replay version is modified by this subsystem.

## Integrated runtime

Authenticated endpoints:

- GET /v1/sovereign/intelligence/dossier/schema
- POST /v1/sovereign/intelligence/dossier

The schema endpoint advertises the exact live Pydantic input and byte limit.
The POST endpoint accepts an explicitly owner-approved request, checks live
memory consent, validates exact quote bindings using the existing Sources
reader, compiles a deterministic report, revalidates source descriptors and
executes the existing transactional consent and source publication fence.
It requires no new database table or provider. It is read-only, synchronous
and bounded; no model call is made. It does not save an autonomous memory or
change live chat routing. Existing operation and replay catalogs remain frozen.

Limits: 128 KiB request, 256 KiB response, 16 quote bindings, 32 KiB aggregate
quote bytes, 48 claims, 128 revisions, 14 verification actions, 25 seconds
processing deadline after bounded body intake. CPU planning is run off the
event loop. Existing evidence reader admission still controls decrypted bytes.
An upstream HTTP deadline and deployment concurrency limits remain necessary.

## Bitemporal model

A claim key identifies an owner-declared proposition. Branches represent
alternative assertion histories, not necessarily independent sources. A branch
has consecutive sequence numbers and explicit previous sequence references.
Recorded time must strictly increase; withdrawal is terminal. Effective
intervals are half-open. For a particular effective and knowledge cutoff,
the latest known revision in the relevant interval is selected. Current
withdrawal overrides historical selection. A new observation cannot revive
a withdrawn branch: it needs a new branch and separately authorized evidence.

Statuses are quotation, inference, disputed, unknown and withdrawn.
Quotation must exactly equal an authorized evidence span. The compiler does
not turn substrings into factual assertions, perform NLI, or equate textual
agreement with truth. Inferences are never counted as exact quotation
readiness. Different active literal values, declared disputes, explicit
unknowns, stale sources and unready dependencies block evidence readiness.
Freshness is based on declared recorded times, not a verified temporal oracle.
Source counts are distinct record IDs and payload hashes for exact matching
quotations only, never independence. Contextual quotations do not inflate them.

All branches and all revisions submitted are validated, including historical
and future revisions. Revoked source evidence cannot be loaded merely because
the request describes an earlier time. The report does not echo quotation
text or declared assertion values. It carries source and revision commitments,
selected sequence, exact citation metadata, dependency blockers and explicit
truth/authority disclaimers. Commitments do not establish independent
timestamping or prevent low-entropy dictionary guessing; do not publish
private report hashes or source identifiers as anonymous public evidence.

## Verification optimizer

The DAG is validated with deterministic topological traversal. The optimizer
enumerates at most 2**14 subsets, respecting mandatory action ancestry and
declared integer budget. It first seeks coverage of all required unresolved
claims and their transitive unresolved prerequisites, then maximizes the
union of covered declared risk priorities,
minimizes cost and count, and breaks ties lexicographically. Duplicate coverage
does not inflate benefit. If full coverage is impossible, the optimal partial
plan is explicitly infeasible. A plan is not evidence that a check ran.
No budget is spent and no production policy is activated.

## Replay

Provide the report_sha256 from an earlier request as expected_report_sha256
in the same request, with all other fields unchanged. The expectation is
excluded from the input commitment. The report must match exactly or fail.
All source checks run again; stale authorization never becomes reusable
through replay. This is source-bound deterministic verification, not
persistent independent custody or an externally signed attestation.

## Development benchmark laboratory

Run:

    PYTHONPATH=backend python scripts/dossier_challenges.py generate > development.json

The compiled fixture templates cover freshness boundaries, current withdrawal,
literal disagreement, missing evidence, dependency gating and uncertainty.
No private dossier text or record data are used. A prediction file is a list
of {id,label} objects. To score:

    PYTHONPATH=backend python scripts/dossier_challenges.py score development.json predictions.json

Scoring recomputes the exact fixture corpus and rejects modified or rehashed
labels, unknown IDs, duplicates and invalid labels. Missing predictions are
incorrect. All cases are public development fixtures, never protected holdouts.
They may reveal implementation faults but cannot qualify a production model.

## Engineering sequence and production acceptance

1. Validate V8 CI and the V9 additions, including the actual role-separated
   PostgreSQL source/consent integration suite and frontend build.
2. Integrate the dossier into Intelligence Studio behind explicit owner opt-in.
   Provide conflict and coverage visualizations, replay verification and a
   direct path to source inspection. Do not add automatic memory ingestion.
3. Add durable versioned evidence lifecycle using encrypted Store records,
   existing idempotent task admission, lineage dependencies and erasure.
4. Instrument isolated local inference with protected measurement identities.
   Connect the V8 independently signed research portfolio to matched campaigns
   with randomized arm ordering and independent hidden-label custody.
5. Add multi-tenant throughput, p95/p99 latency and admission fairness gates.
   Test revocation during inference, worker loss, job exhaustion, cache
   invalidation and database/Redis failover under realistic traffic.
6. Qualify production OIDC/KMS, signed release artifacts and operational
   recovery. Require independent human release approval. Publish measured
   customer-relevant reliability and cost/quality results, not line counts.

The explicit commercial direction is auditable intelligence for organizations
that require private deployment, provenance, repeatable decisions and controlled
adaptation. Consumer chat remains an interface; the evidence and qualification
runtime is the product moat. No market traction or benchmark superiority is
asserted by this source increment.
