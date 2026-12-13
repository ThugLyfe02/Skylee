# Research portfolio — PARALLAX, EUREKA, LOGOS

This offline qualification layer composes the existing independently pinned
Argus quality verifier with separately signed resource observations. It is not
a live inference benchmark or evidence that a metering signer was honest.

Each metering statement binds the full signed Argus audit, a separately pinned
meter identity and public key, the measurement environment digest, a fixed unit,
and exact baseline/candidate group observations (compute, latency, tokens).
Missing groups, duplicates, modified evidence and shared reviewer/meter keys
fail closed. No prompt or hidden label is needed for the metering receipt.

The policy screens total compute, p95 latency and total tokens using integer
basis-point limits; zero baseline resource use permits zero candidate use only.
Quality improvements cannot override resource regressions outside policy.
Candidates are only comparable under the same baseline, corpus, group IDs,
environment, baseline prediction commitment, per-group correctness/category
profile and exact per-group baseline resource commitment (not just aggregates). A deterministic marginal
quality gain / declared review-cost ordering generates a bounded review queue.
It is greedy, not an optimization proof; no additive cross-candidate impact
claim or automatic release is made.

Run from a trusted operator host, with separate independent scoring and metering
keys, after generating an Argus audit and metering statement using that host's
actual instrumentation:

    PYTHONPATH=backend python scripts/research_portfolio.py \
      --entries /secure/entries.json --policy /secure/policy.json \
      --reviewer-key /secure/reviewer.pub --meter-key /secure/meter.pub \
      --reviewer independent-reviewer --author developer \
      --meter-identity isolated-meter --budget 20

Entries: list of {audit, metering: {statement, signature}, review_cost}.
Metering statement: format skylee-metering-v1, meter_identity, audit_sha256
(SHA256 of canonical audit JSON), unit operator-calibrated-compute-unit,
environment_sha256, rows [{group,baseline:{compute_units,latency_ms,tokens},
candidate:{compute_units,latency_ms,tokens}}]. Sign canonical statement bytes
with Ed25519. Policy: max_compute_bps, max_latency_bps, max_tokens_bps.
Public keys must be raw 32-byte independently enrolled keys.

No new operation contract, model or provider is enabled. Synthetic test fixtures
are development tests, not protected holdouts or actual performance evidence.
Next gate: isolated live measurement instrumentation, separately controlled
custody, repeated randomized matched campaigns and independent release review.
