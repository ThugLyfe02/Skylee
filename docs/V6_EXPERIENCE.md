# V6 private interaction and memory engines

These five families operate through the encrypted durable task system. They preserve owner and tenant isolation, exact source bindings, publication fencing, revocation and lineage. Their finite calculations execute locally. They do not send private interaction data upstream or silently aggregate unrelated owners.

## Operation inventory

| Family | Operations | Required consent | Replayable records |
|---|---|---|---|
| Presentation control | `governor.plan`, `governor.review` | `memory` | `governor.review` |
| Explicit presentation preferences | `adaptive.fit`, `adaptive.review` | `memory` | `adaptive.review` |
| Reviewed consolidation | `consolidation.propose`, `consolidation.review`, `consolidation.recall` | `memory` | `consolidation.memory`, `consolidation.recall` |
| Source graph explorer | `spatial.compile`, `spatial.export` | `artifact_execution` | `spatial.graph` |
| Consented local voice | `voice.open`, `voice.append`, `voice.finalize`, `voice.assist` | `memory` | `voice.final`, `voice.assistance` |

The generated operation catalog is authoritative for all field bounds and request schemas. The voice family has four operations, so this group contains thirteen operations in total.

## Presentation control

The owner supplies current and desired **detail** and **challenge** levels, each normalized to `[0,1]`, with an exact source quote recording their choice. Two independent linear dynamics use explicitly declared persistence and action-effect parameters. The implementation solves the finite discrete Riccati recursion, then projects each action into both an adjustment bound and the feasible presentation range.

For the declared scalar dynamics `x_next = a*x + b*u`, each backward step computes:

`K = b*P*a / (R + b²*P)`

`P_previous = Q + a²*P - a*P*b*K`

The result includes the full finite path, achieved quadratic model cost, unconstrained lower bound and whether projection occurred. An unprojected solution is optimal for this finite declared linear-quadratic model. Projection is explicitly labeled; the code does not claim to solve the general constrained MPC optimum.

`governor.review` requires the owner to select the actual settings and a review expiry no more than thirty days away. These choices can differ from the recommendation. Replay recalculates the original plan and checks the selected values, expiry and exact source. The result contains a suggested word budget and requested alternative count. It explicitly preserves material risks, uncertainty and citations and does not automatically modify live chat policy.

This is a presentation-control model, not a model of human cognition. No mental state, stress, personality, diagnosis or confirmation bias is inferred. Real effects on decisions require independent evaluation.

Method reference: [MIT Underactuated Robotics — Linear Quadratic Regulators](https://underactuated.mit.edu/lqr.html), including the discrete-time finite-horizon derivation.

## Explicit preference estimates

`adaptive.fit` accepts up to 256 owner-confirmed binary choices over four declared dimensions: detail, challenge, visuals and pace. Each observation carries a unique event identifier, timestamp and exact source quote. Duplicate event identifiers and duplicate evidence for the same dimension are rejected.

Each dimension has an integer Beta prior. Explicit high/low choices update its alpha/beta parameters. Posterior means and equal-tail credible intervals are calculated with a bounded implementation of the integer-shape Beta/binomial identity. Tests compare it to SciPy's independent Beta implementation. Unobserved dimensions retain the stated prior and are marked unsupported by choices.

The interval is conditional on the declared independent, stationary Bernoulli model. Repeated interactions can violate these assumptions; the result is neither a calibrated psychometric assessment nor a clinical inference. No clickstream, dwell time, keyboard history or cursor movement becomes a preference observation.

`adaptive.review` requires an explicit owner selection for every dimension and an expiry of at most ninety days. This review, rather than the posterior alone, is replayable context. The owner can override the estimate. Installation of a reviewed output in live UI/chat policy remains an explicit application action.

Method reference: [SciPy Beta distribution documentation](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.beta.html). The implementation uses the standard integer-shape binomial identity; SciPy is an independent test oracle, not the production posterior dependency.

## Reviewed memory consolidation

`consolidation.propose` receives at most 64 exact source spans plus owner-confirmed importance, helpful/unhelpful counts, observation time and an explicit reference time. A dated exponential half-life applies unless the owner labels a span foundational. These are policy inputs; the system does not invent an empirical forgetting law.

The utility combines declared importance and a smoothed helpfulness ratio. Exact duplicate text retains the candidate with the highest computed utility; all duplicates and their retained representative are reported. The proposal solves a finite 0–1 knapsack using integer micro-utilities and costs rounded upward to 32-byte units. Cost includes exact UTF-8 span bytes plus a citation allowance. The algorithm therefore cannot exceed the declared byte budget; rounding and the chosen utility model remain explicit.

The owner reviews a subset of the proposed spans. The reviewed memory contains verbatim text and its original citation. Original records are retained; an omitted item is not deleted or demoted globally. Review lasts at most ninety days. Every source remains a lineage dependency, so withdrawal or deletion invalidates dependent memory according to the shared store policy.

`consolidation.recall` performs deterministic lexical retrieval over the reviewed exact spans. It reports matched terms and scores and can return no results. This is not RAPTOR, neural sleep replay, learned synaptic consolidation or semantic entailment. It introduces no cross-owner synthesis and does not promote LLM-generated associations as facts.

## Offline source constellation

`spatial.compile` validates a declared graph of at most 256 nodes and 512 directed labeled edges. Nodes and edges carry exact source quotations; risk levels are owner declarations. Unknown endpoints, duplicate directed relations, self-loops and nonfinite weights fail admission.

A deterministic seeded force layout uses bounded iterations and produces finite two-dimensional coordinates. Connected components and declared degree counts are computed. The layout is useful for exploration, but position is not semantic distance and the graph does not prove leverage, intent, causation or influence.

The HTML export contains a fixed Canvas runtime, source inspector, label filter, zoom, keyboard-accessible node selector, reset control and an explicit button for local node sonification. No sound starts until the user requests it. Pitch maps the owner-declared risk value; it is not an evidence-strength signal. SVG and JSON exports are also available.

All source content is packed as data; labels and quotations are inserted with `textContent`. The document has a hash-bound fixed script and stylesheet policy, `connect-src 'none'`, no remote resources, no evaluation of source text as code and no tracking. Embed it only in a restricted iframe that permits scripts while withholding same-origin privileges. The outer application CSP must explicitly admit the exact exported runtime hash; a broader script permission is unnecessary.

Tests execute the actual JavaScript runtime in Node with an explicit DOM/Canvas fixture, including rendering and source selection. They also validate exported SVG structure and HTML injection resistance. This does not establish browser rendering performance, frame rates, GPU capacity or real microphone behavior.

## Visible local audio workflow

The backend does not join calls or capture a microphone. A client first obtains explicit participant authorization and shows a recording indicator. `voice.open` commits that owner-confirmed notice, purpose and a session expiry at most two hours away.

The supplied `VoiceCapture.tsx` control implements explicit browser microphone capture. It requires the participant-authorization checkbox and a Start gesture, uses a fixed same-origin AudioWorklet, displays recording state and elapsed time, and enforces a twelve-second sample cap inside the audio processor. It stops and discards unfinished capture when the workspace closes, the page becomes hidden, the component unmounts or microphone permission ends. Stop flushes the current bounded frame; duplicate or missing frame sequences fail closed.

The browser mixes microphone channels into mono, resamples locally to 16 kHz through `OfflineAudioContext` when needed and emits a real PCM16 WAV. It previews the recording in browser memory. Upload is a separate explicit action through the existing authenticated file endpoint. The response digest must match the locally computed SHA-256 before the file metadata is offered to `voice.append`. There is no automatic system-audio capture, call joining, upload retry or background recording. The surrounding application needs `media-src 'self' blob:` for local preview; the worklet stays on the existing same-origin script policy.

The actual worklet executes in the Node test fixture, including stereo downmix, the exact sample cap and one terminal event. The TypeScript encoder executes and its result is independently parsed as WAV by Python. Browser microphone permissions, device behavior, native resampling and full speech recognition still require real deployment/device tests.

`voice.append` receives either an exact owner-confirmed source transcript or an uploaded WAV chunk. Every append specifies the exact parent record/hash, event sequence, utterance index, speaker alias, relative time interval and partial/final status. A partial utterance can only be revised with its original speaker/start and a nondecreasing end. A finalized utterance cannot be rewritten; the next utterance must be consecutive and nonoverlapping. Every record is immutable. Concurrent clients that use the same parent create separate explicit branches, not a silently overwritten latest state.

The chain is bounded at 48 events, 32 utterances and thirty minutes of relative timeline; a transcript event spans at most two minutes. Audio chunks are limited to twelve seconds. Complete records and source reads also obey the platform's smaller aggregate byte/read caps. The caller must serialize capture events and display durable queue status; this is not an advertised low-latency WebSocket speech service.

Audio must be mono PCM16 WAV at 16 kHz, at most 512,000 bytes. RIFF/WAVE framing, sample count, duration and the uploaded file digest are checked before ASR. The declared time interval must agree with the sample duration. There is no MP3, arbitrary codec or URL fallback in this path.

### ASR enrollment

The local path is the existing operator-controlled `ASR_MODEL`. Both the bounded voice path and generic WAV/MP3 ingestion require `SKYLEE_VOICE_ASR_SHA256`, a hash committing to the names, sizes and SHA-256 values of its top-level `.bin`, `.json` and `.txt` artifacts. Both call the shared `approved_model()` loader and consume transcription segments under `MODEL_LOCK`. `model.bin`, `config.json` and `tokenizer.json` must exist; symlinks and incomplete bundles are rejected. After independently verifying the provisioned model, calculate the exact value in the same backend environment:

```sh
PYTHONPATH=backend python -c 'import os; from skylee.sovereign.voice import model_revision; print(model_revision(os.environ["ASR_MODEL"]))'
```

Put that value in the protected operator configuration. Do not fabricate a digest or enroll an unreviewed model. Provision immutable, read-only model files; artifact timestamps are a cache invalidation mechanism, not a defense against an attacker controlling the model filesystem.

Faster Whisper loads only the local path, on CPU with int8 compute, `local_files_only=True`, Silero VAD, deterministic decoding options and a bounded token output. A missing/incorrect approval refuses ASR; it never downloads a model or sends audio upstream. Existing configured model weights and speech accuracy still need actual environment-specific validation. [Faster Whisper's official implementation](https://github.com/SYSTRAN/faster-whisper) documents its local transcription and VAD interfaces.

### Finalization, assistance and replay

`voice.finalize` requires capture to have stopped, the exact event count and no unfinished utterance. A completed transcript remains owner memory after the live session expires, subject to current memory consent and source retention. Live appends/assistance on unfinished branches stop at expiry. A finalized branch cannot accept new capture events.

`voice.assist` matches the latest utterance against up to 24 explicitly selected exact vault quotations. Its deterministic lexical scores and differing numeric mentions produce **source reminders requiring review**. Two different numeric strings do not establish a factual contradiction. The feature performs no hidden counterparty inference or automatic outbound action.

Replay walks the committed event/hash chain, reopens current sources, reconstructs partial/final transitions and checks exact provided transcripts. Local ASR text remains explicitly unverified; replay verifies its source binding and event integrity, not the semantic correctness of speech recognition. Every downstream consumer receives this limitation.

No latency, call accuracy, psychological benefit, memory recall improvement, production readiness or comparative model superiority is asserted by these modules.
