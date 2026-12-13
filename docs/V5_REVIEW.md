# V5 integration and adversarial review record

This is an engineering review of the delivered source and the regression cases executed during the build. It is not an independent penetration test, external security audit, live production qualification or certification of a model's domain expertise. See [VALIDATION.md](../VALIDATION.md) for the final observed counts and infrastructure limits.

## Corrections incorporated before release

| Finding | Correction and verification |
|---|---|
| A saved computation could exceed the source reader's later replay admission | The shared replay writer limits canonical records to 256 KiB. Tests exercise escaping expansion and rejection before publication. |
| Decision synthesis could omit the model or request that made a computed answer conditional | Relevant decision/workflow adapters carry complete models, assumptions, requests and exact bindings; insufficient model context rejects the synthesis. Numerical summary adapters retain their bounded interpretive parameters. |
| Valid source citations returned by numerical summary adapters were treated as unknown | The controller includes each checked adapter's top-level citation list. It still requires every computation receipt and does not scan arbitrary source text to invent citation authority. Four real adapter integrations and a forged embedded citation regression exercise this distinction. |
| Geometric, tensor and detector summaries omitted parameters necessary to interpret their numbers | Geometry now includes curvature, clipping and comparison snapshot conventions; tensor queries include exact query definitions and source shape; detectors include feature ranges and checked profile expiry. Fifteen focused tests cover summary contents and source/expiry behavior. |
| Artifact model access could bypass the artifact processing scope during replay | Replay requires current `artifact_execution` consent before source processing; admission and revocation cases are tested. |
| Huge JSON/AST integer values could overflow conversion before bounded validation | Literal and cohort admission checks magnitude before floating-point conversion. Inputs are rejected through bounded error paths. |
| Certain characters could make an otherwise valid UI model produce invalid XML exports | XML 1.0 invalid controls and surrogate code points are rejected. Actual XLSX/DOCX ZIPs, CRCs and XML parsing are exercised. |
| Browser sampling did not always populate the complete default input vector | The fixed JS runtime starts from the declared input defaults before sampling. Actual runtime math/export paths execute through Node in tests. |
| Integer versus floating default serialization could change an otherwise equivalent model commitment | Numeric defaults are normalized consistently before record hashing and replay. Model round-trip tests cover these paths. |
| A webhook deadline could expire during TLS establishment | The transport checks expiry after verified TLS and before sending HTTP request data. A late handshake produces no disclosure. |
| Receipt state constraints could admit insufficiently committed transitions | Unknown is initial-only; later bounty states require complete receipt commitments and increasing sequences; terminal states cannot reopen. Actual SQL assertions cover these guards. |
| Renaming a private benchmark dataset could reset a member's accounting | The durable owner-scoped member ledger binds each enrolled member to its dataset, while budget and policy identities are immutable. Actual SQL assertions reject reenrollment/reset and overbudget writes. |
| A duplicated market state envelope could outlive its source authorization | Maintenance retires the encrypted mutable state when its definition/latest result or original consent becomes unavailable. Hash receipts remain. SQL assertions verify open and resolved retirement. |

The full-source F/E9 review also removed unused imports, one unused exception binding and a redundant formatted-string marker. It introduced no new provider, permission or data-sharing behavior.

## Independent computational checks used

- **Geometry:** known hyperbolic identities and graph-curvature values, exact rational transport, primal/dual verification and an independent finite linear oracle across fifty transport cases.
- **Relations:** finite typed graph results compared with exhaustive permutation witnesses across thirty-five cases.
- **Tensor memory:** real NumPy TT-SVD, dense reconstruction and contraction comparison, zero tensors and rank-cap errors.
- **Markets:** one hundred independent 80-digit Decimal cost comparisons, an actual five-hundred-trade account-conservation/loss-bound sequence, conservative rounding, slippage, deadlines and terminal-state checks.
- **Decision methods:** finite exploration, rational posterior and utility calculations, information-design grid search, VCG allocation/incentive checks and explicit unknown/conflict results.
- **Artifacts:** actual fixed JavaScript execution, deterministic numerical scenarios, CSV protections and byte-valid office document packages. Node execution is not a browser-isolation test.
- **Controller:** actual source/math/replay implementations with test-only external I/O boundaries, source withdrawal, tampering, scope revisions, required/unknown citations and capacity rejection.
- **State:** actual PostgreSQL preparation and policy assertions are recorded separately from transport fixtures; the latter are not a substitute for database execution or concurrency qualification.

## Limits intentionally retained

An exact computation verifies its supplied encoding. It does not prove that a contract interpretation is complete, a graph edge is causal, a source statement is true, a market is calibrated or a person's intent has been discovered. Numerical representations are bounded and can lose information, with explicit approximation/error reporting. Search exhaustion remains visible. Native parsers, deployments, model weights, cloud credentials, GPU workloads, gVisor hosts and confidential hardware retain their actual qualification requirements.

No result in this review authorizes a real external dispatch, silently shares owner data, promotes a new model or rewrites running production code. Approval checks and durable intent are executable product paths; no paid task was transmitted during this build.
