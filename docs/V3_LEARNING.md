# V3 private learning, temporal memory and model research

Skylee V3 implements owner-scoped memory, explicit preference collection, source-backed correction rules, next-action prediction and local offline model research. Every API artifact is encrypted through `SovereignStore`, bound to its owner and tenant, and linked to source files, interactions or other V3 records. The workflow worker applies consent revision and source availability checks before publishing results.

The implementation lives in `backend/skylee/sovereign/learning.py` and `training.py`. The explicit offline entry point is `scripts/train_preferences.py`. There is no shared private training pool, clipboard collector, automatically deployed adapter or background rewriting of production model weights.

## Architecture

```mermaid
flowchart TD
    U[Explicit owner action] --> C[Scoped consent and source checks]
    C --> M[Encrypted episodic memories]
    C --> P[Submitted preference pairs]
    C --> R[Pending correction rules]
    C --> A[Owner workflow transitions]
    M --> H[Decayed recall and citation tree]
    R --> V[Owner review and exact quote check]
    V --> X[Literal draft constraint checks]
    A --> N[Bounded next-action estimate]
    N --> B[Pinned local precompute]
    B --> E[Exact context eligibility]
    P --> D[Source-disjoint private export]
    D --> L[Offline DPO or ORPO LoRA]
    D --> S[Contrastive hidden-state extraction]
    S --> T[Bounded paired steering evaluation]
    L --> G[Independent release gates]
    T --> G
```

## Operation contract

Operations enter through `POST /v1/sovereign/tasks` with `operation`, `payload` and a fresh UUID `idempotency_key`. Poll `GET /v1/sovereign/tasks/{task_id}`. An identical retry with the same idempotency key returns the existing task. Retrieve authorized records from `GET /v1/sovereign/records/{record_id}`. `GET /v1/sovereign/capabilities` publishes the complete Pydantic JSON schemas, including all bounds.

Enable an optional purpose with `PUT /v1/sovereign/consents/{scope}` and JSON `{"enabled":true,"acknowledged":true}`. A changed consent revision invalidates old work. Revocation does not untrain an exported model or reach an offline copy already downloaded by its owner.

| Operation | Consent | Required input | Result |
|---|---|---|---|
| `memory.remember` | `memory` | `text`; optional source IDs, citations, expiry and explicit pin | Encrypted memory ID, authority and expiry |
| `memory.recall` | `memory` | `query`; bounded limit and minimum similarity | Ranked owner memories with similarity, decay, provenance and citations |
| `memory.forget` | None | `memory_id` | Revokes memory and its derived records |
| `memory.compress` | `memory` | 2–128 `memory_ids` | Extractive summary tree, all exact citations and lineage |
| `learning.preference` | `training` | `source_id`, exact `prompt`, exact `rejected` source response, `chosen`, two explicit acknowledgements | Submitted owner preference, never a correctness certificate |
| `learning.behavior` | `training` | `source_id`, supported `event` | Unlabeled signal, never a preference pair |
| `learning.correction` | `memory` | Domain, conditions, literal constraints, exact source quotes | Pending owner rule |
| `learning.verify_correction` | `memory` | Correction ID, source-review acknowledgement, rule confirmation and note | Owner-verification record, not automated proof |
| `learning.check_corrections` | `memory` | Domain, prompt and buffered draft | Violations of verified owner literal rules |
| `learning.revoke_correction` | None | Correction ID | Revokes rule and verification descendants |
| `prediction.observe` | `precompute` | Source, previous/action category and session UUID | Owner transition observation |
| `prediction.predict` | `precompute` | Previous action | Counts, smoothed estimates and Wilson lower bounds |
| `prediction.precompute` | `precompute` | Frozen context, message snapshot, predicted prompt/action | A local result if the evidence gate is met |
| `prediction.eligible` | `precompute` | Precompute ID plus exact current context and prompt | Reusable response only on an exact unexpired match |
| `training.export` | `training` | 2–256 preference IDs, data authority reference and explicit acknowledgement | Encrypted private dataset and source-disjoint split manifest |
| `training.manifest` | `training` | Dataset ID, model identity, license/authorization references and research purpose | A research plan; no model is represented as trained |

All operations use `extra="forbid"` input models. A behavior event cannot carry clipboard contents, keystrokes or an arbitrary payload. Shared contribution and matchmaking, when separately authorized, use their own V3 operations and do not expand these owner-private training scopes.

### Memory behavior

An episode has at most 16,000 characters, up to 64 direct source parents, an observation timestamp, a half-life and an expiry. Recall runs the configured local embedding model over the query and scans at most 1,000 recent owner memory records. Stored embeddings remain in encrypted payloads. A change in the configured embedding model path excludes those records until re-created or migrated. The path check is not a weight digest: replacing weights in place requires a controlled reindex and model qualification.

The score is the nonnegative cosine similarity multiplied by an importance factor and temporal decay:

\[
 s = \max(0,\cos(q,m))\,(0.8+0.2\,\mathrm{importance})\,2^{-\mathrm{ageDays}/\mathrm{halfLifeDays}}.
\]

An explicitly pinned principle uses decay one until its expiry. Stable status requires `kind="principle"`, `pinned=true` and `pin_acknowledged=true`; the model cannot decide to make an inferred fact permanent. Pins remain subject to owner deletion, source revocation and retention rules. Expiry prevents new recall/compression use; it is not a cryptographic deletion receipt. The store’s retention process controls physical ciphertext removal.

The default half-life is 30 days and default expiry is 90 days. These are explicit ranking policies, not a scientific claim about a particular user's cognition. A memory is labeled an `owner_assertion`. A quoted source and a syntactically valid citation do not establish factual truth.

The chat endpoint exposes `use_memory=true` as an explicit request option. It requires current memory consent, retrieves at most five owner memories and inserts labeled untrusted excerpts into the compiled local context. Selected memory IDs are recorded as interaction provenance. This mode disables external routing and cache reuse; consent/source fencing is repeated at the output journal boundary. The option does not automatically remember new facts or pin principles.

Compression builds a bounded fanout tree. Leaves contain selected original spans, the source memory ID, a hash of the original text and the complete citation list. Parent nodes combine excerpts and child links. Root summary text fits the requested 512–16,000-character budget, while the structured citation/lineage fields retain every input reference. Long source statements can be explicitly excerpted; the original remains retrievable through its memory ID. This is lossy hierarchical extractive compression. It is not soft prompt training, a KV-cache representation, RAPTOR model summarization or an infinite recall guarantee.

### Preferences and correction rules

A preference must originate in a completed, available interaction owned by the caller. Both the raw submitted prompt and the delivered rejected response must exactly match that interaction. The owner explicitly submits a different chosen response and acknowledges private training use. Copying an answer, regenerating, following up or liking/disliking is an unlabeled observation in a separate record kind; none of those signals enters the training export.

Training export retrieves the original compiled conditioning messages. When the interaction's temporary PII map is available, those messages are rehydrated locally so the original conditioning and owner-edited output use consistent vocabulary. If compiled messages are missing, a context-dependent interaction with file/history references is rejected. The normalized source adapter includes complete compiled context for current interactions. Raw preference text stays private; the training process never relies on redaction as proof of anonymity.

Correction creation checks that every supplied evidence quote is present in the authorized source. Activation as an owner rule requires a second explicit owner review operation. The checker re-reads source payload digests; changed evidence makes the rule stale and requires renewed review. It evaluates bounded literal constraints when all trigger literals occur in the prompt and reports missing required text and present forbidden text. It does not infer unrestricted logical entailment or turn one owner's claim into a cross-user factual rule. A caller must buffer a draft before this check if it wants to avoid displaying a violation; already streamed text cannot be withdrawn. Root chat output is not silently rewritten by this module.

### Workflow prediction and precompute eligibility

Supported categories are `upload_document`, `ask_summary`, `ask_risks`, `request_revision`, `run_analysis`, `review_result` and `export_artifact`. Transition observations are client assertions. The model is a first-order owner Markov estimate with additive-one smoothing. Duplicate `(session, source, previous, action)` observations count once. Future observations and those outside the lookback window are excluded. Returned probability estimates are not calibrated predictions of a person's intentions.

Precomputation defaults to at least ten transitions and a 95% Wilson lower bound of 0.5 for the proposed action. It uses one approved, explicitly revision-pinned local provider. The owner supplies a proposed next prompt; a transition category alone is not treated as a reliable generated prompt. Incomplete model output is rejected. There are no external calls and no automatic spend-generating recursive branches.

The cache binding includes tenant, owner, conversation, branch, sorted source IDs and current payload hashes, system prompt version, permission revision, routing revision, exact local model revision/provider, complete message snapshot, exact predicted prompt/action and output-token budget. The current sources are re-read before compute, after compute and at eligibility. The result expires after 10–300 seconds. A caller integrating this into the main chat path must construct its current snapshot from authoritative server state. Client-supplied permission hashes confer no authority. The shipped operation returns an eligible response to its owner and deliberately does not silently inject speculative text into another chat or execute an action.

## Private dataset integrity

The export joins preferences into connected components when they share any transitive source ancestor, conversation or normalized raw prompt. Whole components enter train or holdout. A deterministic seed controls group ordering. Source grouping is recomputed from live records at export time. A dataset with fewer than two disjoint components fails. Conflicting chosen/rejected directions require adjudication, and duplicate pairs are removed.

The digest binds the exact conversational rows and owner/tenant/data-authority metadata. Validation checks digest, authority consistency, disjoint groups, duplicate rows, and source/prompt overlap. Maximum export size is 10 MiB; there are at most 256 preference records. Group splitting reduces obvious leakage, but cannot identify every conceptual duplicate. The internal holdout supports local exploratory evaluation and is not an independent production qualification corpus.

The exported JSON has `format`, `authorization`, `train`, `holdout` and `manifest` fields. Rows contain TRL conversational `prompt`, `chosen` and `rejected` lists plus provenance metadata. The trainer only passes the three conversational columns to the training library. Labels record human preference, not verified truth.

## Running the offline worker

The runtime API and ordinary document worker do not install training dependencies or train models. Provision an isolated CPU/GPU environment for these explicit commands. Use a denied-egress network policy, a read-only model directory, an encrypted input/output volume, and a job-level CPU/GPU/memory/time budget. Local-only SDK flags suppress supported Hub/data/telemetry paths; they do not replace the operating system network boundary.

The trainer targets the documented **TRL 0.21.0** API for both DPO and ORPO. It refuses another TRL version rather than guessing compatibility. Install and resolve the following in the isolated environment, then retain and review the full dependency lock and model licenses before running with private data:

```bash
python -m venv .training-venv
. .training-venv/bin/activate
python -m pip install 'trl==0.21.0' 'transformers>=4.55,<4.57' \
  'peft>=0.17,<0.18' 'datasets>=3,<5' 'accelerate>=1.4,<2' \
  'safetensors>=0.6,<0.7' 'torch>=2.6,<3' 'pydantic>=2.10,<3'
python -m pip freeze > training-environment.lock
```

These bounded dependency constraints describe the supported adapter environment; they are not a tested, hash-locked production environment. The base model must use a supported Transformers architecture, an approved chat template and safetensors weights. No repository-supplied Python code is trusted. Materialize model snapshot files into a real directory; model symlinks and pickle-based weights are rejected. Record the public repository's exact 40-hex commit revision separately from the actual materialized tree digest. The latter is verified locally; the former remains an operator attestation.

After `training.export` completes, its task result contains `dataset_id`. Download that owner-authorized record to the private offline volume. The CLI accepts the full record wrapper or its `payload`:

```bash
umask 077
curl --fail --silent --show-error \
  --header "Authorization: Bearer $MEMBER_TOKEN" \
  "$SKYLEE_URL/v1/sovereign/records/$DATASET_ID" \
  --output "$PRIVATE_DATASET_PATH"
python scripts/train_preferences.py digest "$LOCAL_MODEL_DIRECTORY"
```

`MEMBER_TOKEN`, `SKYLEE_URL`, `DATASET_ID`, `PRIVATE_DATASET_PATH` and `LOCAL_MODEL_DIRECTORY` are operator-supplied runtime values. No credentials or invented model revisions are embedded in the source. `OfflineConfig` requires these values in an explicit JSON configuration:

| Configuration field | Required value |
|---|---|
| `model_path` | Absolute materialized local model directory |
| `base_model_id` | Reviewed model identity |
| `base_revision` | Exact reviewed 40-hex repository commit |
| `base_tree_sha256` | Real result of the `digest` command |
| `model_license_reference` | Actual reviewed license/evidence reference |
| `operator_authorization_reference` | Actual operator authorization record |
| `authorized_dataset_sha256` | Exact dataset manifest digest authorized for this run |
| `algorithm` | `dpo` or `orpo` |
| `device` | `cuda` or `cpu` |

Optional controls have strict bounds: training steps 1–10,000, context 128–8,192 tokens, batch 1–8, LoRA rank 2–64 and target module names explicitly selected for the architecture. A missing GPU fails if `device="cuda"`. The worker tokenizes every example before training and refuses those that would be truncated. It does not silently crop preferred or rejected labels to fit memory.

```bash
python scripts/train_preferences.py train \
  --dataset "$PRIVATE_DATASET_PATH" \
  --config "$PRIVATE_TRAINING_CONFIG" \
  --output "$NEW_PRIVATE_ADAPTER_DIRECTORY"
```

The output directory must not exist and must lie outside the model tree. A successful run produces real adapter safetensors, the tokenizer and `manifest.json`. The manifest records the observed steps, resolved package versions, heldout preference-loss metrics, model/data/artifact digests and all remaining release gates. Its state is `trained_unqualified`. Preference loss is not an end-to-end safety, retrieval, privacy or domain-quality evaluation. There is no merge or deployment operation in this module.

## Activation extraction and bounded steering evaluation

The research worker can compute actual local hidden-state vectors from the training partition. It subtracts the rejected completion's last-token representation from the chosen completion's last-token representation and averages those differences for explicitly chosen layers. It never uses the holdout partition to derive a vector. The result is a model-specific experimental contrastive vector; it is not an SAE feature, an anonymized embedding, a causal proof of expertise or a transfer mechanism for an upstream closed model.

```bash
python scripts/train_preferences.py extract-steering \
  --dataset "$PRIVATE_DATASET_PATH" --config "$PRIVATE_TRAINING_CONFIG" \
  --output "$NEW_PRIVATE_VECTOR_DIRECTORY" --layers 18 20 --max-pairs 32
```

Choose layers that actually exist in the pinned architecture. Extraction writes `contrastive_vectors.safetensors` and a digest-bound `manifest.json` with state `extracted_unqualified`. Representations remain sensitive and owner-private.

The paired evaluation command validates the vector SHA-256, owner, dataset, model digest and selected layer before loading it. It runs greedy baseline and steered generation on source-disjoint holdout prompts, counterbalancing AB/BA call order. Only the last position of the selected intermediate decoder block receives an additive intervention. Each intervention is capped at a configured fraction of the current residual norm. The forward hook is removed in a `finally` block. Final normalized hidden states are excluded from this injection path because their coordinates need not match a raw decoder residual.

```bash
python scripts/train_preferences.py evaluate-steering \
  --dataset "$PRIVATE_DATASET_PATH" --config "$PRIVATE_TRAINING_CONFIG" \
  --manifest "$PRIVATE_VECTOR_MANIFEST" --artifact-sha256 "$VERIFIED_VECTOR_SHA256" \
  --output "$NEW_PRIVATE_EVALUATION_DIRECTORY" --layer 18 \
  --multiplier 1.0 --norm-cap 0.05 --max-cases 16 --max-new-tokens 256
```

Supported decoder layouts are the common `model.layers`, `transformer.h`, `gpt_neox.layers` and `model.decoder.layers` structures. Other architectures fail explicitly. The report records paired responses, latency, maximum observed norm ratio and changed-output counts. Different output is not evidence of improved reasoning. The evaluated holdout becomes exploratory evidence; qualify any chosen intervention on a fresh independent release corpus before deployment. No hook is installed in the online serving path.

## Release and erasure requirements

All LoRA and activation manifests require independent heldout quality evaluation, security nonregression, privacy/memorization review, license and data authority review, runtime identity verification, resource/latency budgets, independent release approval and canary/rollback evidence. User assertions and local model judges cannot satisfy these gates on their own. Every generated research manifest keeps `activation_allowed=false`.

Revoking a source, deleting a preference or withdrawing consent invalidates connected online records and future workflow publication. Offline dataset downloads, saved checkpoints and trained weights require explicit retirement in the deployment's artifact registry. Deleting a training row does not remove its influence from an existing model. No machine-unlearning guarantee is made.

## Validation and references

The isolated standard-library `unittest` suite exercises real pure logic and async operation dispatch with test-only in-memory storage/model doubles:

```bash
PYTHONPATH=backend python -m unittest discover -s tests -p test_sovereign_learning.py -v
python -m py_compile backend/skylee/sovereign/learning.py \
  backend/skylee/sovereign/training.py scripts/train_preferences.py
```

The learning suite passed 33 tests in the authoring environment. The separate `test_folder_agent.py` suite passed 15 filesystem, consent and artifact-integrity tests, including a reproduced and fixed absolute-path escape in the folder reader. Those tests are evidence for the specific tested invariants, not a general security certification.

The code-generation environment has not trained a local model, loaded the optional training dependency stack, run a GPU hook or demonstrated a quality/latency advantage. Before handling real data, run the actual PostgreSQL consent/lineage race tests, model/tokenizer qualification, GPU memory controls, denied-egress verification and independent benchmark suite. Tests of test-only storage doubles are not PostgreSQL RLS or lease-fencing evidence.

The DPO/ORPO adapters follow their versioned official trainer APIs, with `processing_class`, conversational preference datasets and PEFT adapters. See [TRL 0.21.0 DPO documentation](https://huggingface.co/docs/trl/v0.21.0/en/dpo_trainer), [TRL 0.21.0 ORPO documentation](https://huggingface.co/docs/trl/v0.21.0/en/orpo_trainer), and [PEFT LoRA documentation](https://huggingface.co/docs/peft/main/en/package_reference/lora). The implementation's source-bound consent, split, encryption and release restrictions are Skylee policy, not promises supplied by those libraries.
