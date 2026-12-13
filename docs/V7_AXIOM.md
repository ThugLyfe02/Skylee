# Skylee V7 — AXIOM implementation increment

V7 extends the exact V6 source archive. It adds 11 operations, for 202 operation contracts, and 11 replay adapters, for 43 replay families. The existing database schema is unchanged. All new operation results use the existing encrypted task, record, source dependency and consent mechanism. No cloud service is enrolled automatically.

## Reasoning path

Choose AXIOM in chat or Intelligence Studio (the new Studio UI defaults to AXIOM; existing API defaults remain compatible). The plan comprises draft, alternative, critique, synthesis, and final_audit. The alternative and final auditor use a second enrolled local provider where available. The same bounded local-only router, shared call/token budget and capacity checks apply. Standard streaming and earlier review modes remain available.

The final audit must be a typed JSON object. Every finding refers to an exact answer excerpt; the server resolves unique excerpts or checks supplied offsets. A claimed contradiction requires an exact citation and source substring in the compiled evidence. Material findings, fabricated anchors, malformed audit output, truncation, or deterministic citation/rule failure prevent publication. The system does not perform an unaudited repair after final approval. The audit is a model-generated assessment, not a proof or an independently verified fact. An empty findings list may miss problems. Two distinct model names do not prove independent errors. The chat response stores the successful audit within its encrypted response record.

## Operations and limits

| Operation | Computation | Consent |
|---|---|---|
| axiom.world | Finite normalized prior and up to 128 conditionally independent likelihood observations, log-domain posterior, KL and free-energy/evidence identity | simulation |
| axiom.glue | Graph sheaf restriction matrices, observed residuals, precision-weighted projection to kernel, numerical rank and H0/H1 graph dimensions | memory |
| axiom.fork | 64–4096 seeded paths per split, 1–36 discrete time steps, common random shocks across up to 16 candidate policies; selected-policy evaluation on separate seed and Wilson interval | simulation |
| axiom.protocol | Ed25519 policy-bound signed event sequence, hash chain, signer and state-transition checks; offline verification only | simulation |
| axiom.audio | Owned PCM16 mono 16 kHz WAV, maximum 12 seconds, visible participant authorization; frame RMS, clipping and spectral centroid; no identity or mental-state inference | memory |
| axiom.defense | Existing finite transition checker reused for baseline/candidate safety, unchanged invariants, protected behavior traces, reachable-completeness gate; no exploit synthesis | simulation |
| axiom.meta | Bounded owner-scoped Reptile linear regression, separate task and within-task holdout samples, gradient clipping, baseline adaptation comparison; no cross-tenant gradients | training |
| axiom.negotiate | Declared two-party utilities, scenario probabilities and reservation values, robust participation, expected Nash product and Pareto frontier; no psychological profiling | simulation |
| axiom.match | Eligibility-constrained Hungarian assignment with unmatched dummies; declared scores only | memory |
| axiom.factory | Deterministic dependency waves and comparison of reported source/environment/artifact digests and checks; no actual build or deployment | artifact_execution |
| axiom.premises | Exact rational range inclusion, disjointness, gap and unknown evidence classification | memory |

Every operation requires owner approval and exact source quotes (audio additionally requires participant authorization and the original file digest). Model assumptions are declared; exact quotes do not establish that the numerical encoding is correct. Replay reopens the authorized sources, recomputes the result and checks canonical equality. Numeric replay can reject results produced with differing numerical-library versions or hardware; this is deliberate fail-closed behavior. Keep deployments pinned. Audio synthesis receives a verified summary of up to eight frame rows, not the entire waveform report. Context capacity may reject large results rather than truncate mandatory data.

The new cards appear in the existing `/horizon` workbench and can be handed to Intelligence Studio. The task API and operation catalog require actual owned source IDs, hashes, pointers, and quotes; there is no automatic enrollment or invented evidence.

## Not implemented by this increment

No trained hierarchical active-inference world model, non-equilibrium physical analogy, general higher-dimensional sheaf theorem prover, continuous-time GPU multi-agent game, live funds/equity settlement, zkVM/TLSNotary oracle, voice biometric lie detector, autonomous exploit generation, secure federated LoRA aggregation, psychologically accurate counterparty clone, continuous public opportunity crawler, or autonomous cloud provisioning. Those are separate research and infrastructure projects. The new methods deliberately provide narrower testable components. Nothing guarantees hallucination eradication, 94% future survival, or superiority over another LLM.

## Upgrade and qualification

No SQL migration is needed from V6. Preserve the V6 database, object store, credentials and model weights, back up, rebuild API/worker/frontend together, and run full `pytest` and the inherited smoke scripts. For a fresh install use the existing bootstrap and Compose instructions. Use `PYTHONPATH=backend pytest -q tests/test_v7_axiom.py` for the focused dependency-light suite. Regenerate the entire operation and OpenAPI contracts with `PYTHONPATH=backend python scripts/export_contracts.py` after installing the full runtime; this increment generated the new model schemas directly and updated affected inherited enums/metadata without booting the full API. Full production release qualification is not complete.
