# V6 capability and assurance matrix

V6 adds **50 typed operations in 20 families** to the V5 baseline of 141 operations, for **191 registered operations**. The release implements the bounded methods below. Their names do not imply the stronger speculative guarantees in the original concept descriptions.

The executable contract is the registry in [`service.py`](../backend/skylee/sovereign/service.py), the input models in each implementation module, and the generated [`operation_catalog.json`](operation_catalog.json). Checked Intelligence Studio eligibility is defined independently in [`discovery.py`](../backend/skylee/sovereign/discovery.py): **26 new operations produce eligible records across 17 families**. Preparing a definition, exporting an artifact, settling credits or signing a receipt does not automatically make that output computational evidence.

## Exact operation inventory

Each operation appears once in this inventory. A scope is an explicit optional processing consent, not permission to read another owner's records. “Checked records” means the adapter can reconstruct the specified computation from its current authorized sources; it does not establish that the source assertions describe reality accurately.

| Family | Exact operations | Consent | Checked records for Intelligence Studio |
|---|---|---|---|
| Private dialect | `dialect.fit`, `dialect.encode`, `dialect.decode`, `dialect.ast_pack` | `memory` | `dialect.dictionary`, `dialect.packet`, `dialect.ast`; decoded text is not a separate replay family |
| Knowledge credits | `royalty.value`, `royalty.settle`, `royalty.balance` | `shared_patterns` | `royalty.attribution` only |
| Presentation governor | `governor.plan`, `governor.review` | `memory` | `governor.review` only |
| Controlled canary exercise | `probe.prepare`, `probe.inspect` | `simulation` | None |
| Obsolescence survival | `survival.fit`, `survival.forecast` | `memory` | `survival.fit`, `survival.forecast` |
| Visible voice copilot | `voice.open`, `voice.append`, `voice.finalize`, `voice.assist` | `memory` | `voice.final`, `voice.assistance` |
| Invention evidence | `prior_art.define`, `prior_art.matrix`, `prior_art.draft` | `memory` | `prior_art.matrix`, `prior_art.draft` |
| Deterministic chaos lab | `chaos.define`, `chaos.run` | `simulation` | `chaos.run` only |
| Hardware dependency lens | `hardware.parse`, `hardware.analyze` | `memory` | `hardware.analysis` only |
| Portable private context | `portable.seal`, `portable.merge` | `desktop_sync` | None; encrypted packages are excluded from model evidence; returned notes remain unverified owner context |
| Structural influence | `spectral.analyze` | `memory` | `spectral.analysis` |
| Conjecture laboratory | `conjecture.search`, `conjecture.check` | `simulation` | `conjecture.search`, `conjecture.check` |
| Extraction defense | `shield.fit`, `shield.assess`, `shield.policy` | `memory` for fit/assessment; no optional consent for policy inspection | `shield.assessment` only |
| Source constellation | `spatial.compile`, `spatial.export` | `artifact_execution` | `spatial.graph` only; exports remain downloadable artifacts |
| Jurisdiction scenario planner | `structuring.define`, `structuring.optimize` | `simulation` | `structuring.optimization` only |
| Reviewed consolidation | `consolidation.propose`, `consolidation.review`, `consolidation.recall` | `memory` | `consolidation.memory`, `consolidation.recall` |
| Passive behavioral models | `automata.learn`, `automata.check`, `automata.predict` | `simulation` | `automata.model`, `automata.comparison`; predictions are not a separate replay family |
| Verification credentials | `credential.issue`, `credential.disclose`, `credential.verify` | Issue captures every selected computation's consent scope; no new independent credential scope | None; signatures and disclosure material are not LLM evidence |
| Explicit presentation preferences | `adaptive.fit`, `adaptive.review` | `memory` | `adaptive.review` only |
| Compute economics | `compute.plan`, `compute.execute`, `compute.compatibility` | `precompute` | `compute.plan`, `compute.compatibility`; generated execution text is not a checked calculation |

## Source, consent and publication boundaries

Most operations consume exact owner-authorized quotations: a source UUID, the server's canonical payload SHA-256, JSON pointer, Unicode character offset and exact text. A quote is not a request to search other owners or an assertion of factual correctness. The shared reader limits the number and size of decrypted records; complete computational replay records must fit within 256 KiB. A required record that exceeds capacity fails instead of being silently shortened.

The following exceptions are explicit:

| Input class | Actual scope |
|---|---|
| Owner quotations and computation records | Authenticated tenant and owner, current source state, recorded lineage and relevant consent. Derived evidence is rechecked before publication. |
| Hardware files and voice WAV chunks | The same owner's uploaded file plus its committed byte digest. Raw bytes are verified and parsed locally within each format's bounds. |
| Royalty contributions | Explicitly published, reviewed `shared_patterns` contributions within the tenant. Current contribution state, consent revision and expiry are rechecked. Coalition measurements and the analysis outcome remain the requesting owner's records. No private vault scan occurs. |
| Prior-art references | Owner-supplied passages and reviewed public HTTPS provenance metadata. No patent database is queried or crawled by these operations. |
| Portable package recipient | An owner-approved public encryption key and device signing key. Selected owner context is exported for that recipient; subsequent edits require a valid device signature and reviewed current source bindings. |
| Credential verification | An explicitly supplied certificate, separately pinned trust key, expected audience and optional disclosures. Offline verification does not query current revocation or certify source truth. |
| Shield policy | Operator-configured admission parameters only. Inspection does not read a traffic feature dataset or modify the policy. |
| Compute offers | Source-bound owner-reviewed measurements for enrolled local provider/model revisions. Planning is not an API to purchase external capacity. |

The controller checks the replay family, record kind and consent before private content is opened, invokes that family's computation checks, and retains the result's material assumptions. It requires exact result/source citations from the authorized adapter. Oversized mandatory summaries fail admission. Revoked or changed dependencies cannot be replaced by a previously cached explanation. The optional use of a reviewed preference as context does not silently install a new chat policy.

## What each family actually computes

### 1. Private dialect

[`dialect.py`](../backend/skylee/sovereign/dialect.py) fits a finite greedy literal dictionary using complete serialized byte cost, freezes it, encodes new quoted passages and verifies exact UTF-8 reconstruction. Reports include dictionary, framing, binary, base64 and complete JSON wire costs, including negative savings. Optional token accounting invokes the actual local embedding tokenizer and pins its serialized definition. A separate arithmetic operation hash-conses repeated nodes in the restricted numeric DSL, with backward-only references and bounded expansion.

Training is bounded to sixteen passages and sixteen dictionary entries; encoding admits 32,000 UTF-8 bytes. This is reversible coding and syntax reuse. It is not a VQ-VAE, encrypted language, globally optimal compressor, lossless semantic bottleneck or an assurance that an unrelated upstream model understands the compact representation. No fixed compression percentage is promised.

### 2. Knowledge credits

[`royalties.py`](../backend/skylee/sovereign/royalties.py) computes exact rational Shapley values for a declared game with one to six consented contributors and every coalition measurement. Attribution satisfies the finite game's efficiency identity. Settlement allocates integer noncash credits with deterministic remainder handling from an operator-enrolled finite pool. The transaction locks the pool, rechecks the participants, prevents replay of the same analysis outcome and commits a conserved append-only journal.

Source bindings prove which supplied measurements were used. They do not prove that a contribution caused the observed answer quality. Positive attribution shares determine awards; negative values remain visible in the report. These credits do not mint money, guarantee GPU redemption, infer ownership of other users' ideas or create unlimited compute.

### 3. Presentation governor

[`governor.py`](../backend/skylee/sovereign/governor.py) solves the finite diagonal discrete LQR recursion for explicitly declared detail/challenge levels, then projects actions into allowed adjustment and presentation bounds. It reports the quadratic objective, unconstrained lower bound and whether projection occurred. The owner chooses the actual settings in an expiring review. The plan covers at most twenty steps; the review lasts at most thirty days.

The unprojected solution is optimal for its declared linear-quadratic model. Projected actions do not claim a general constrained MPC optimum. The state describes presentation settings, not cognitive entropy, stress, neurological condition or a learned psychological control law.

### 4. Controlled canary exercises

[`probes.py`](../backend/skylee/sovereign/probes.py) compiles at most twelve source-bound review questions into readable text and a real macro-free DOCX with a conspicuous random copy identifier. Inspection checks the prepared commitment, exact marker occurrences and full-text equality in an authorized observed document. Creation and delivery are separate: this family has no sender.

The identifier is removable and forgeable. A match identifies an observed variant, not a guilty person or hidden intent. There are no network beacons, callback URLs, altered financial facts, invisible traps or covert tracking.

### 5. Obsolescence survival

[`survival.py`](../backend/skylee/sovereign/survival.py) computes Kaplan–Meier survival with tied event/censor handling and log-log Greenwood intervals. A right-censored Weibull profile likelihood estimates shape/scale when an interior, identifiable fit exists; observed-information uncertainty and conditional forecasts preserve the censoring/cohort assumptions. The request admits four to 128 dated observations and up to twelve forecast horizons. Unavailable fits and extrapolation are reported explicitly.

An event definition and population must be reviewed before fitting. Survival probabilities are conditional on that model. They do not establish exact regulatory retirement dates, future architectural shifts or an automatic migration plan.

### 6. Visible voice copilot

[`voice.py`](../backend/skylee/sovereign/voice.py) maintains immutable, ordered partial/final transcript branches with exact source bindings. Audio input is an owner-uploaded, digest-verified mono PCM16 WAV at 16 kHz, limited to twelve seconds per chunk. ASR requires an independently enrolled local model revision and refuses remote/download fallback. Finalization verifies the event count and completed utterances. Assistance uses deterministic lexical matching and numeric-string differences against selected vault quotes.

The client requires explicit recording authorization and a visible indicator. Speech text is fallible, and differing numbers are reminders to review rather than established contradictions. There is no stealth call joining, system-audio interception or 180 ms latency guarantee. The durable workflow and browser capture limits are documented in [V6_EXPERIENCE.md](V6_EXPERIENCE.md).

### 7. Invention evidence

[`prior_art.py`](../backend/skylee/sovereign/prior_art.py) maintains a dated, reviewed claim-element corpus, inherited dependencies, per-reference mapping statuses and source-bound claim drafts. Coverage stays separate for each reference. A draft compiles supplied language; it does not invent claims or register a filing. Bounds include 24 elements, twelve claims, twelve references and 144 element/reference mappings.

Missing evidence is a research gap. The matrix is not a complete patent search, novelty opinion, nonobviousness analysis, authenticated publication timestamp or determination of legal rights.

### 8. Deterministic chaos lab

[`chaos.py`](../backend/skylee/sovereign/chaos.py) executes a declared finite integer machine/message model with seeded event ordering, crash/recovery, drop, duplicate and delay faults. Atomic transitions, durable/volatile variable behavior, invariants, terminal conditions and trace commitments are explicit. Up to eight machines and eight seeds run within bounded tick/event/queue limits. Faulted executions are compared with no-fault baselines; budget exhaustion stays inconclusive.

This is a reproducible model experiment. It does not clone or execute uploaded production infrastructure, inject eBPF faults, attack a network, discover all schedules or deploy a patch.

### 9. Hardware dependency lens

[`hardware.py`](../backend/skylee/sovereign/hardware.py) parses strict BOM CSV, bounded KiCad intermediate XML and binary/ASCII STL. It measures mesh area, topology and conditional volume under declared units, preserves electrical net incidence, and analyzes explicit supplier alternatives and assembly dependencies. Dated supplier facts, scenario exclusions, exact rational costs, unresolved parts and critical paths remain inspectable.

The implementation does not parse STEP/Altium through OpenCascade, infer unprovided tolerances, validate manufacturing suitability, identify counterfeits or query live geopolitical/inventory data. KiCad connectivity is not automatically a causal supply edge. [V6_ENGINEERING.md](V6_ENGINEERING.md) specifies every admitted format.

### 10. Portable private context

[`portable.py`](../backend/skylee/sovereign/portable.py) seals up to sixteen approved source spans with X25519, HKDF-SHA256 and AES-256-GCM for a device-held recipient key; the gateway signs the envelope. An Ed25519-signed returning delta is bound to the original snapshot and exact base digests. Reviewed current bindings support a bounded three-way text merge; conflicts remain explicit and originals are never overwritten. Repeated signed deltas cannot republish.

The package carries selected context, not model weights or an operating system. It provides no TPM quote, boot attestation, LUKS image, remote destruction guarantee or conflict-free merge promise. Exported plaintext can outlive later server revocation.

### 11. Structural influence

[`spectral.py`](../backend/skylee/sovereign/spectral.py) computes the weighted graph Laplacian spectrum, effective resistance and edge leverage, connected components, and weighted gradient/curl/harmonic Hodge projections. It checks algebraic residuals and decomposed energy. Input is bounded to 48 vertices, 96 edges and 512 triangle faces, with owner-declared measurements and exact evidence.

These are structural properties of the supplied graph and pairwise flows. They do not identify hidden decision makers, malicious motives, economic control or empirical causation.

### 12. Conjecture laboratory

[`conjectures.py`](../backend/skylee/sovereign/conjectures.py) searches a bounded arithmetic DSL using a deterministic training loss/complexity objective, a finite beam and interval checks over declared variable ranges. Groups, sample IDs and input coordinates separate training from held-out observations. Selection uses training only; the frozen winner is evaluated against held-out data, and later checks provide concrete finite counterexamples.

The maximum search is four rounds, 2,048 candidate attempts, four variables and 31 AST nodes. It runs no arbitrary Python. Passing finite observations does not prove a theorem, physical law, dimensional correctness, novelty or generalization outside the supplied tests.

### 13. Extraction defense

[`extraction_shield.py`](../backend/skylee/sovereign/extraction_shield.py) fits a standardized shrinkage-Mahalanobis model from reviewed feature groups and a separate calibration set. Assessment reports a tail-rank score and distribution-shift flag for review. The live gateway admission mechanism is a separate bounded Redis-server-time token bucket under operator policy; over-limit requests return honest errors.

The profile admits one to eight features and separate sets of sixteen to 128 observations. Exchangeability and independent groups remain assumptions. An anomaly is not proof of an attacker, and the system does not return poisoned answers, infer intent from three requests or secretly ban a user based on this score.

### 14. Source constellation

[`spatial.py`](../backend/skylee/sovereign/spatial.py) lays out at most 256 source-bound nodes and 512 declared links using a deterministic bounded force calculation. It exports a real standalone Canvas viewer, SVG and JSON with source inspection, filtering, zoom and opt-in local sonification. A fixed hash-bound runtime and `connect-src 'none'` keep source strings as data rather than executable code.

Coordinates, degree and owner-declared risk are visualization inputs. They do not certify influence, semantic distance or causation. There is no eye tracking, 100,000-node GPU benchmark, automatic audio, 3D inference or 120 FPS guarantee.

### 15. Jurisdiction scenario planner

[`structuring.py`](../backend/skylee/sovereign/structuring.py) exhaustively evaluates up to 65,536 declared role/option assignments under dated capabilities, exclusions and commodity-flow rules. Exact rational costs and declared risk/substance units produce a bounded Pareto frontier. Missing active flow rules reject a configuration instead of implying free or permitted transfers.

The optimum applies to the finite encoding. The code does not ingest all global statutes, establish treaty eligibility, determine tax residence, validate legal sufficiency or certify an arrangement as lawful. Human-reviewed rule sources and current applicability remain necessary.

### 16. Reviewed consolidation

[`consolidation.py`](../backend/skylee/sovereign/consolidation.py) scores up to 64 exact spans using owner-declared importance/helpfulness and dated exponential decay, then solves a finite 0–1 knapsack with conservative 32-byte cost units. It reports duplicates, preserves verbatim selected text, requires review, and supports lexical recall over the approved expiring memory.

The utility function is declared policy, not a discovered human forgetting law. Originals are retained. There is no unconscious learning, cross-owner dream synthesis, neural weight update or promotion of speculative associations as facts.

### 17. Passive behavioral models

[`automata.py`](../backend/skylee/sovereign/automata.py) builds a prefix tree from accepted/rejected authorized traces, applies bounded consistency-preserving red/blue state merging, completes a reject sink and minimizes the resulting DFA. Exact product-graph comparison returns a shortest distinguishing trace, equality within the learned languages or an explicit capacity limit. Prediction shows the path for a supplied trace.

Bounds include 64 training traces, eight symbols and 128 prefix-tree states. Consistency with observations does not identify a unique real system. No active network probe, competitor interaction, hidden API reconstruction or unit-economics inference occurs.

### 18. Verification credentials

[`credentials.py`](../backend/skylee/sovereign/credentials.py) replays up to four eligible computations and evaluates up to 32 declared scalar predicates. It signs audience/expiry-bound public check results using the gateway's Ed25519 key and commits salted private assertions in a domain-separated Merkle tree. Selected predicates and observations can be disclosed with membership paths. Verification requires a separately pinned signer.

This proves signature validity and membership in the software issuer's signed statement. It is not a zkVM/SNARK, hardware attestation, semantic verification of an owner-written label, proof that source facts are true or proof of upstream deletion. Offline verification reports that current revocation was not checked.

### 19. Explicit presentation preferences

[`adaptive.py`](../backend/skylee/sovereign/adaptive.py) updates independent Beta-Bernoulli preference models from up to 256 voluntarily supplied, source-bound choices about detail, challenge, visuals and pace. It computes posterior means and equal-tail intervals under explicit stationary/independent assumptions. The owner can override every dimension in a time-limited review, which is the replayable output.

The system does not infer a psychometric diagnosis, hidden personality, loss-aversion trait or neuro-signature. No clipboard, dwell-time or keystroke stream becomes an unacknowledged training observation.

### 20. Compute economics

[`compute_economics.py`](../backend/skylee/sovereign/compute_economics.py) ranks up to twelve reviewed local offers by modeled cost and completion time. An exponential interruption/restart model evaluates bounded checkpoint intervals when requested. Compatibility compares declared model/tokenizer/architecture/context/dtype/engine metadata. Explicit execution pins an enrolled local provider/revision, rechecks expiry and completes bounded uninterrupted inference.

Prices and throughput are supplied measurements, not a live spot exchange. Modeled expectations are not hard billing caps or SLOs. Checkpoint execution, GPU bidding, live KV transfer and stream migration are not implemented; checkpointable planning cannot be passed off as supported checkpointed execution. No zero-marginal-cost or savings percentage is claimed.

## Validation and deployment status

The method suites exercise numerical oracles, deterministic replay, exact-source binding, bounded parsing and hostile inputs. Tests with substituted storage/model I/O are not evidence that a cloud deployment ran. Database qualification, browser/device qualification and full-stack execution are tracked separately by the release's validation record.

[`smoke_horizon.py`](../scripts/smoke_horizon.py) is a real-stack script for seven source-bound dialect/governor/spatial operations. It requires running API, ingestion and workflow workers, real storage/database services, and two disposable member identities in one tenant. It checks exact reconstruction, durable idempotency, same-tenant owner isolation, current source commitments, artifact hashes, source-deletion invalidation and consent cleanup. It performs no generative model inference or external dispatch; normal local source ingestion is still required. Creating the script is not an executed smoke result.

After setting `MEMBER_TOKEN` and `OTHER_MEMBER_TOKEN` for those two identities, run:

```sh
python scripts/smoke_horizon.py --api http://localhost:8000 --deadline-seconds 180
```

The script emits `PASS` only after all checks and cleanup complete. An unavailable worker, parsing failure, authorization leak, changed source, failed assertion or incomplete cleanup returns a nonzero exit status. Source deletion follows the platform's existing retention policy; it is not a claim of immediate physical object erasure.

This matrix records implementation scope. It is not a production security certification, regulatory opinion, calibrated outcome benchmark or a measured comparison with a consumer LLM service.
