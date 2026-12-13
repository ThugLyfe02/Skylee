# V6 experience engines: security and measurement review

## Scope and disposition

This review covers `governor.py`, `voice.py`, `spatial.py`, `consolidation.py`, `adaptive.py`, their thirteen durable operations, `HorizonCapabilities.ts`, `VoiceCapture.tsx`, `voicePcm.ts`, and the fixed audio worklet. It also checks the corresponding registry, Intelligence Studio, Horizon Workbench, source helper, upload endpoint, parser and artifact preview integration.

The implementations provide bounded local calculations, explicit owner inputs, current source authorization, exact evidence binding and replay checks. This is a source review and targeted executable verification, not a penetration test, clinical study, speech benchmark, browser/device qualification or production certification. Existing gateway authentication, encryption, durable publication and deployment isolation remain dependencies.

## Verified integration contracts

| Family | Processing consent | Record kinds accepted for computation replay | Reviewed authority |
|---|---|---|---|
| `governor` | `memory` | `governor.review` | Owner-selected presentation levels; review expiry checked |
| `adaptive` | `memory` | `adaptive.review` | Owner-selected preferences; review expiry checked |
| `consolidation` | `memory` | `consolidation.memory`, `consolidation.recall` | Exact reviewed spans; memory expiry checked |
| `spatial` | `artifact_execution` | `spatial.graph` | Declared source graph and deterministic layout |
| `voice` | `memory` | `voice.final`, `voice.assistance` | Committed transcript chain; ASR correctness explicitly unverified |

The backend's `discovery.ADAPTERS` and the frontend's Horizon replay/scope maps agree on these kinds and scopes. Draft plans and unreviewed preference fits are not installed as preference computations. Spatial exports are downloadable artifacts; the graph record is the computation replay input. Archived finalized voice transcripts remain readable after live capture expiry, subject to current consent and source authorization.

The service registry contains each of the thirteen operations. The Horizon route renders the correct family inventory and operation schema. Selecting a completed replayable result seeds the corresponding family in Intelligence Studio. The source helper supplies actual record identifiers, committed payload digests, JSON pointers and exact spans. Starter forms retain false approvals and do not invent source identifiers or claim user authorization.

Opaque records, including portable encrypted packages and private credential material, are excluded by the backend evidence boundary and the source-helper UI. Permission enforcement remains server-side; disabling a frontend button is not an authorization control.

## Evidence and isolation boundary

Every module uses the shared `Sources` reader and `save_replay_record`. A quote binds the entire source payload digest, source identifier, pointer, character offset and exact nonempty text. A valid quote establishes exact attribution, not that the quoted claim is true. Opaque artifacts and operational-secret fields cannot be traversed as evidence.

Each complete replay record is capped at 256 KiB. The shared evidence reader separately caps each source read, aggregate decrypted bytes and source count. A request can satisfy a module's item-count limit and still be refused by these aggregate limits. The API must not promise that every maximum-size combination is admissible.

The shared store rechecks tenant, owner, live source ancestry and current processing consent. Durable publication uses the existing source/consent/job-generation fences. These modules do not introduce direct database reads that skip that boundary. Input deletion or withdrawal invalidates dependent records. Consolidation conservatively retains all proposal sources in ancestry, including omitted candidates; a deleted omitted candidate can therefore invalidate a reviewed memory.

None of the five local calculations invokes an upstream inference provider. A user can explicitly select the resulting record for a later Intelligence Studio or chat analysis, where existing inference and privacy controls apply. Local calculation alone is not a promise that subsequently selected evidence never leaves the gateway.

The graph HTML, downloaded WAV and exported JSON contain private data. Their local copies no longer depend on gateway access control and cannot be remotely revoked by deleting a source record. The export action must be treated as copying private data to the user's device.

## Visible audio capture and transcription

### Browser boundary

The microphone control requires a visible, unchecked participant-authorization declaration and a user Start gesture. It uses `getUserMedia` for audio only, a fixed same-origin AudioWorklet, a visible recording indicator, a twelve-second sample bound, and an independent stop timer. Output is muted. An explicit Stop flushes the last bounded frame. Cancel, unmount, token change, workspace deactivation, page hiding and microphone termination release the audio resources and discard unfinished capture.

The worklet and receiver check frame order and total sample count. Missing frames fail closed. Audio becomes a mono PCM16 16 kHz WAV; native `OfflineAudioContext` resampling is used when the device sample rate differs. Preview uses a local Blob URL that is revoked on replacement or cleanup. The outer application CSP needs `media-src 'self' blob:`; this does not permit remote worklet code.

Capture does not initiate an upload. The separate Upload action calls the existing authenticated file endpoint. The returned SHA-256 must match the locally computed digest before the component offers a voice segment. An aborted HTTP upload may already have committed a file server-side; the UI states this and does not silently retry or delete the retained file. This distinction is particularly important when a user leaves the workspace during upload.

Browser permission indicates that the device user allowed microphone access. It cannot prove that every audible person consented. The visible owner declaration is retained separately by `voice.open`; no feature silently joins a call, captures system audio, reads a clipboard or infers participant authorization.

### Shared local model enrollment

An alternate-path issue was identified and fixed during integration: the generic WAV/MP3 ingestion parser originally constructed its own Whisper model, bypassing the voice-specific digest gate. Both paths now call `voice.approved_model()` under `MODEL_LOCK` and consume the lazy transcription iterator before releasing that lock.

The exact loader API is:

```python
from skylee.sovereign.voice import MODEL_LOCK, approved_model

with MODEL_LOCK:
    model, approved_revision = approved_model()
    segments, information = model.transcribe(audio_input, vad_filter=True)
    transcript = list(segments)
```

The operator must provision a local model path and its approved bundle digest. The digest binds the names, sizes and contents of the allowed model artifacts. Missing approval, changed contents, symlinks and incomplete bundles fail closed before construction. The constructor uses CPU/int8 and `local_files_only=True`. No remote download fallback is implemented.

An immutable operator-controlled model mount is required. Metadata-based cache invalidation is not a cryptographic defense against an administrator who can alter model files while preserving metadata. The lock is process-local; separate worker processes may each load a copy. Worker memory, process count and resource limits still require deployment configuration. Generic ingestion retains its existing thirty-minute audio policy, while `voice.append` accepts only the stricter twelve-second PCM chunks.

### Durable voice state

Each append binds its exact parent digest and contiguous event sequence. Partial updates must retain the original utterance, speaker alias and start time; finalized utterances cannot be overwritten. The next utterance must be consecutive and nonoverlapping. Concurrent submissions from the same parent create distinct immutable branches. There is no global mutable latest pointer or automatic reconciliation of parallel speakers.

The voice timeline is bounded by 48 events, 32 utterances and thirty minutes, with shorter limits on individual transcript/audio segments. Finalization requires a stopped capture declaration and no incomplete utterance. The resulting chain can be replayed without rerunning ASR.

Replay establishes committed audio identity, source authorization, sequence consistency, exact owner-supplied transcript spans and stored ASR result structure. It does not establish what a person actually said. The assistance operation ranks up to 24 selected quotations by lexical overlap and identifies differing numeric mentions as review leads. It does not prove contradictions or perform automatic semantic retrieval over the entire vault.

### Upload callback integration

`VoiceCapture` takes `token`, `active` and `onUploaded`. The callback receives:

```typescript
type VoiceChunk = {
  file_id: string;
  file_sha256: string;
  duration_ms: number;
  sample_count: number;
  sample_rate: 16000;
  channels: 1;
  state: string;
  segment: {
    mode: 'wav';
    file_id: string;
    file_sha256: string;
    language: string;
  };
};
```

The file endpoint returns `file_id`, `state` and `sha256`; the component deliberately maps `sha256` to `file_sha256`. A compatible Workbench callback keeps uploaded bytes and workflow admission separate:

```tsx
<VoiceCapture token={token} active={active} onUploaded={chunk => {
  const contract = catalog.find(item => item.operation === 'voice.append');
  let current: Record<string, unknown> = {};
  try {
    const parsed: unknown = operation === 'voice.append' ? JSON.parse(payload) : {};
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      current = parsed as Record<string, unknown>;
    }
  } catch {
    current = {};
  }
  const value = current.start_ms;
  const start = typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value : 0;
  setOperation('voice.append');
  setPayload(JSON.stringify({
    ...formFor('voice.append', contract),
    ...current,
    start_ms: start,
    segment: chunk.segment,
    end_ms: start + Math.ceil(chunk.duration_ms),
  }, null, 2));
}} />
```

The callback prepares an editor only. The owner still binds the current authorized voice session, its digest, sequence, utterance index, timing and final/partial choice before submitting. The fractional PCM duration is rounded upward to an integer endpoint, within the backend's one-millisecond consistency allowance.

A concrete UI edge case was reported during review: parsing a JSON `null` value into `current` and then reading `current.start_ms` throws after an otherwise successful upload. The root integration now applies this object-shape guard and a bounded safe-integer timestamp check, preventing an editor error from being mislabeled an upload failure. The callback should not throw after receipt acceptance.

## Fixed spatial artifact runtime

The source graph is limited to 256 nodes, 512 edges and 160 layout iterations. It uses a deterministic seeded local force layout. Positions, connected components and degree counts are checked on replay. Owner-declared risks remain declarations; graph position and node size do not establish causal influence or truth.

The HTML export embeds one fixed script and stylesheet, admitted by exact CSP hashes. Source data is encoded separately and rendered through `textContent`. There is no `eval`, user-authored script, remote resource, network call or interaction tracking. Labels are escaped in SVG. The actual runtime supports filtering, zoom, node selection, source inspection and an opt-in local sound mapping.

The shared preview first verifies decoded byte length and SHA-256, then renders the document in an iframe with scripts permitted and same-origin privileges withheld. The spatial script hash has been added to the outer CSP synchronizer. The exported document's own CSP blocks network access. This boundary relies on the fixed reviewed runtime and correct browser CSP enforcement; a matching checksum alone is not an independent software signature.

The Canvas/DOM test host exercises actual runtime code, including hit testing. It does not qualify browser accessibility, rendering speed, GPU behavior, frame rates or every browser's sandbox implementation. No claim of 100,000-node or 120-FPS rendering is supported by this implementation.

## Presentation and memory measurement limits

| Engine | What the calculation establishes | What remains an assumption |
|---|---|---|
| Governor | Finite scalar Riccati solution and bounded projected actions for the supplied linear model | Real relationships between presentation choices and user outcomes; projection is not a general constrained MPC optimum |
| Adaptive preferences | Beta posterior and equal-tail credible interval for explicit binary choices | Independent, stationary Bernoulli observations; no psychometric or medical interpretation |
| Consolidation | Exact budgeted selection for the declared discretized utility and costs, plus verbatim recall | Utility, half-life, foundational status and helpfulness are owner-declared, not learned human-memory laws |
| Spatial graph | Bounded layout and graph calculations on supplied vertices and edges | Source completeness, edge meaning, risk labels and real-world causality |
| Voice assistance | Ordered committed transcript events and source-matching scores | ASR accuracy, speaker identity, semantic contradiction, conversational latency and decision benefit |

No hidden stress, personality, neurological trait or cognitive diagnosis is computed. No eye tracking, dwell-time profiling, keylogging or cross-owner consolidation is added by these families. Owners explicitly review preferences and memory; raw estimates cannot silently become active settings.

Fresh computation replay checks review expiry. The existing follow-up bridge may still include an older analysis and its stored computations as explicitly labeled **historical, untrusted analysis**, subject to current source and consent ancestry. It does not re-install or renew the expired review. Consumers must preserve this historical label; activating current presentation settings requires fresh reviewed replay rather than reading a value out of an old answer.

## Executable checks and remaining qualification

The owned experience suite passed 57 checks before the final shared ASR-loader refactor. The added parser-boundary regressions plus related ASR checks passed a focused five-test run after that refactor. The three new cases exercise missing approval through both generic WAV and MP3 ingestion, wrong digest rejection, local-only construction, and lazy segment consumption while holding the lock. Model/decoder I/O in those cases is an explicitly marked fixture; no real speech model accuracy is implied.

Other meaningful checks use an independent SciPy posterior oracle, brute-force finite selection comparisons, explicit Riccati objective checks, real WAV decoding, actual AudioWorklet and Canvas runtime execution in Node, hash and lineage tamper cases, consent/source withdrawal and expiry. TypeScript compilation and the integrated frontend build pass separately; they do not substitute for browser microphone qualification.

Before making deployment claims, qualify actual device permission/revocation behavior, native resampling, the approved local model on representative speech, worker memory/resource ceilings, real browser CSP/iframe behavior and operational latency under the intended queue load. The root integration suite separately owns PostgreSQL authorization and durable-publication qualification. No absolute privacy, zero-latency, cognitive enhancement or model-superiority claim follows from the local tests.

## Primary implementation references

- [MIT: finite and discrete linear quadratic regulation](https://underactuated.mit.edu/lqr.html).
- [SciPy: Beta distribution reference](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.beta.html), used as an independent test oracle.
- [Faster Whisper: local transcription and lazy segment iteration](https://github.com/SYSTRAN/faster-whisper).
- [MDN: getUserMedia permission and secure-context behavior](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia).
- [MDN: AudioWorkletNode](https://developer.mozilla.org/en-US/docs/Web/API/AudioWorkletNode) and [AudioWorkletProcessor](https://developer.mozilla.org/en-US/docs/Web/API/AudioWorkletProcessor).
