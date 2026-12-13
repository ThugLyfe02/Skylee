# V8 / AXIOM runtime assurance increment 1

Additive execution-hardening slice, not a new autonomous control plane.
The V7.7 operation and replay catalogs remain frozen. No migration, model
deployment, new dependency, provider authorization or external egress.

## Implemented

- NEXUS: existing transactional audit chain receives attempt-start events,
  in addition to queued and completed/failed events. No payload or lease token.
- TITAN: failure transitions lock the live job, verify tenant, owner, resource,
  generation and lease expiration, then compare-and-set the running task.
  Retry decisions use locked database attempt counters, not the job copy.
- SOVEREIGN: credential.issue gets its own frozen 43-family computation
  schema. Growing Studio families do not implicitly widen signed disclosure.
  The original historical checker stays strict. A future credential v2 must
  explicitly qualify newly supported families and consent requirements.
- PHOENIX / SENTINEL: authenticated GET /v1/sovereign/runtime/assurance
  classifies the latest 200 owner tasks, detects missing jobs, expired and
  exhausted leases, premature job acknowledgement, dead jobs and claim handoffs.
  Sampling is explicit; this is not tenant-wide uptime or availability proof.
  It never restarts jobs, changes policy, or claims recovery without evidence.
- Regression tests cover schema stability, classification, scope, stale leases,
  cancellation/supersession and retries. Mock tests are not concurrency proof.

## Remaining

PARALLAX, EUREKA and LOGOS now have an offline signed research portfolio
screen (see V8_RESEARCH_PORTFOLIO.md); live independently custodied measurements
remain outstanding. Full NEXUS replay/checkpointing, full PHOENIX crash matrix
and live SENTINEL suspension still require qualification.
Existing AXIOM research and policy implementations remain unchanged. Future
work must use the same source and consent fences and never auto-promote.

Run existing Verify Skylee CI without bypassing contract verification.
Then run Compose smoke, real PostgreSQL two-owner concurrency races, Redis
persistence/failover, frontend production build, and controlled model experiments.
No production authorization follows from a passing unit test or snapshot.
