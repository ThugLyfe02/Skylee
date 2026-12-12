# V6 integration and security review

This is a scoped code review and executed regression record, not an independent security audit or production certification. The release retains the prior encrypted durable task/lineage engine and extends its fixed operation registry.

## Issues found and closed

| Finding | Change | Verification |
|---|---|---|
| Pathological tiny checkpoint intervals could make modeled segment arithmetic unusable | Minimum interval is 0.01 seconds; finite interval and segment bounds remain enforced | Boundary and independent expectation tests |
| Coalition indices could be coerced from booleans/strings/floats | Strict integer coalition elements and explicit index/set checks | Invalid-type cases plus permutation Shapley oracle |
| A contribution could expire during a transaction lock wait | Carry the contributor's deadline into the final publication fence and check current locked state | Locked-deadline regression and actual withdrawal-before-commit test |
| Invalid credential/device signatures were classified as transient errors | Catch only `InvalidSignature` and convert it to a permanent input `ValueError` | Real signature verification through encrypted task dispatch and worker classification; no retry/effect |
| Generic audio ingestion could bypass the new speech-bundle digest check | Both parser and voice transcription use `approved_model()` under `MODEL_LOCK` | WAV/MP3 missing-digest, wrong-digest and approved-model I/O boundary tests |
| A `null`/array request editor could throw after successful voice upload | Accept only a non-null object; carry only a safe bounded integer start time | TypeScript production build and integration source review |
| New settings were not initially forwarded by the base Compose model environment | Added all four V6 settings to the shared API/worker environment | Parsed configuration/source inspection; live Compose remains unexecuted |
| New frontend runtime tests need TypeScript before pytest | CI and verification instructions install locked npm dependencies first; SciPy oracle dependency declared | Actual local frontend/runtime tests and build |
| Existing Discovery smoke expected only V5 capability version | Accept known V5/V6 versions while requiring its operation catalog | Source review; live HTTP smoke remains a deployment check |
| Spatial preview needs an additional fixed script hash and local audio needs a media source | Dual-runtime hash synchronization and same-origin/blob media policy | Hash check, real fixed-runtime Node execution and frontend build |

## Source and computation boundaries

All twenty families enter through typed Pydantic models in the fixed service registry. They reuse the owner/tenant record loader, exact quotation helper, staged encrypted result storage and final consent/source/lease fences. No generated source code is imported into the gateway process. Restricted arithmetic, state-transition and trace grammars have explicit size/work bounds.

Seventeen V6 families produce eligible checked computation records. The central adapter enforces accepted kinds, reopens and validates sources and asks the family to reproduce or verify its result. A computation block is mandatory context for that analysis; the controller does not silently drop it to fit the context window. Opaque portable packages and credential-private data are excluded from generic evidence and proof loaders.

Presentation and memory reviews remain owner decisions. Historical follow-up analysis may describe a prior reviewed setting; it is explicitly historical untrusted evidence and does not reauthorize an expired profile. A new computation-backed analysis uses fresh replay and current review/consent checks.

## Accounting and cryptography

The credit ledger constrains pool spending and journal allocation in the same transaction that publishes the result. Exact finite Shapley computation is distinct from whether the supplied value function measures a useful causal contribution. Credits are noncash and have no autonomous external redemption.

The actual database suite executes RLS, role grants, immutable identities, budget/expiry rules, owner composite foreign keys, duplicate-outcome protection and deferred conservation. Concurrent award tests use real role-separated connections rather than a mocked SQL result. Withdrawal after preparation leaves the prior committed budget unchanged.

Portable packages use authenticated recipient encryption and pinned signer verification. Signed offline edits preserve conflicts, create new notes and acquire a durable replay claim. Verification credentials use signed salted Merkle commitments over replayed scalar checks. They explicitly identify the gateway-software issuer and owner-supplied labels; they make no zkVM, hardware, real-world truth or provider-retention claim.

## Remaining deployment qualification

The source tests do not establish model quality, privacy of embeddings against every threat, sustained availability, real-time latency or all possible concurrency schedules. Redis Lua is checked through I/O boundaries, not a live Redis server in this environment. Speech tests use real PCM encoding plus marked ASR/decoder fixtures, not loaded model weights. Browser audio permission and rendering need device testing. Confidential hardware, a bootable offline appliance, checkpoint migration, cloud spot procurement and zkVM proofs are not implemented by these methods.

See [V6_EXPERIENCE_SECURITY_REVIEW.md](V6_EXPERIENCE_SECURITY_REVIEW.md) for the detailed experience-path review and [VALIDATION.md](../VALIDATION.md) for exact executed counts and report locations. Preserve all accounting and replay ledgers during backup/rollback; a source deletion is not authorization to refund a disclosure or forget a consumed signature.
