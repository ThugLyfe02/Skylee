# Skylee V3.1 — integrated intelligence

V3.1 connects the V2 intelligence engines and V3 sovereign capabilities through one durable operation, `intelligence.analyze`, and a guided `/intelligence` Studio. It also adds native stateless cloud adapters. The complete capability map remains in [V3_ARCHITECTURE.md](V3_ARCHITECTURE.md); implementation and observed validation are distinct throughout this release.

## Architecture blueprint

```mermaid
flowchart TD
  U["Authenticated Studio or chat"] --> A["Owner, input and consent admission"]
  A --> Q["Encrypted task and leased job"]
  Q --> C["Bounded analysis controller"]
  C --> E["Authorized evidence assembly"]
  C --> F["Explicit formal model"]
  C --> S["Explicit scenario model"]
  F --> V["Checked computation records"]
  S --> V
  E --> L["Local synthesis and review"]
  V --> L
  L --> I["Citation and selected rule checks"]
  I --> P["Source, consent and lease fence"]
  P --> R["Encrypted analysis record"]
  R --> H["Authorized follow-up context"]
  H --> U
  R --> O["Measured stages and usage"]
```

The controller executes a policy-compiled DAG. It does not let source text invent tools, grant egress, run host code, alter consent, train a model or deploy a patch. Optional computations require explicit typed input. The local model explains their outputs; it does not silently invent a formalization and then describe it as a proof of the source document.

```mermaid
flowchart TD
  B["Gateway"] --> K["Envelope encryption"]
  K --> D["Private PostgreSQL and object vault"]
  D --> W["Authorized local workers"]
  W --> M["Local models and retrieval"]
  B --> G["External routing gate"]
  G --> Z["Enrolled stateless adapter"]
  Z --> X["Approved provider endpoint"]
  B --> T["Bounded telemetry queue"]
  T --> MC["Scoped Mission Control"]
  MC --> AG["Audited resource grant"]
  AG --> D
```

External routing has a separate trust boundary. The new intelligence workflow and analysis-aware follow-up remain local. Native provider adapters are available for eligible ordinary text requests after explicit server/request/account approval; adding an adapter does not authorize private document egress. Raw audit content is encrypted. Retrieval projections and embeddings remain sensitive derived data even after local PII reduction and require the same private infrastructure and access controls.

## Database and API contract

V3.1 uses the existing `sovereign_tasks`, `sovereign_records`, `sovereign_consents`, leased `jobs`, interaction ledger and derived-source lineage. It adds no DDL over V3. Fresh installations run `db/schema.sql`, which includes the audit, telemetry, intelligence and sovereign schemas. Existing V2 installations use the additive V3 migration described in the runbook. Do not recreate a populated database from the fresh-install schema.

Every integrated task has an encrypted input, owner and tenant, idempotency key, generation, consent revision snapshot, source dependency set, state and encrypted result. Intermediate computation records are staged under the task's current generation. The publication transaction activates them only while the current lease, task, consent revisions and source ancestry remain valid. Cancellation, a lost generation or a withdrawn dependency prevents publication.

The new operation is exposed through the existing durable API:

| Endpoint | Purpose |
|---|---|
| `GET /v1/sovereign/capabilities` | Actual operation catalog and input schemas, including conditional consent metadata |
| `POST /v1/sovereign/tasks` | Validate and enqueue a typed operation with an idempotency UUID |
| `GET /v1/sovereign/tasks/{id}` | Owner-authorized task status, result and bounded failure diagnostics |
| `DELETE /v1/sovereign/tasks/{id}` | Cancel and invalidate task-derived records |
| `GET /v1/sovereign/records/{id}` | Read an authorized record after ancestry/consent checks |
| `POST /v1/chat/completions` | Existing chat contract plus `intelligence_record_ids` |

### `intelligence.analyze` input

| Field | Contract |
|---|---|
| `question` | Nonblank text, at most 16,000 characters |
| `source_ids` | Up to 16 unique owner-authorized file, interaction or sovereign record UUIDs |
| `assurance` | `direct`, `review` or `dialectic`; default `review` |
| `include_memory` | Explicit Boolean; current memory consent required |
| `include_corrections` | Explicit Boolean; current memory consent required |
| `domain` | Lowercase slug for applicable owner correction rules |
| `formal_problem` | Optional exact linear-rational problem; see `formal.solve` schema |
| `simulation` | Optional seeded scenario; current simulation consent required |
| `max_tokens` | 128–3,072 output tokens reserved per synthesis call |
| `max_context_units` | 2,000–20,000 conservative UTF-8 byte units for assembled evidence |

Unknown fields are rejected. The controller rejects duplicate sources and a simulation whose declared parents are outside the selected source set. A source UUID is not an access capability: both tenant and owner authorization, current state and recursive dependency checks still apply.

Memory and simulation consent revisions are captured **when the task is admitted**, then rechecked by the worker and at publication. A revoke/re-enable cycle cannot move old queued work onto the new consent revision. No-source analysis is permitted, but its result explicitly records `no_supplied_evidence`; it does not obtain an evidence badge from model confidence.

## One runnable integrated request

After the local stack and model artifacts are ready, the supplied example checks an inconsistent worker-capacity specification, then asks the local review workflow to explain the verified result. It uses no invented document IDs or cloud credentials.

From the repository root, with the short-lived `MEMBER_TOKEN` produced by the bootstrap CLI:

```sh
python - <<'PY' > /tmp/skylee-analysis-request.json
import json
from pathlib import Path
from uuid import uuid4
payload = json.loads(Path('examples/integrated_analysis.json').read_text())
print(json.dumps({
    'operation': 'intelligence.analyze',
    'idempotency_key': str(uuid4()),
    'payload': payload,
}))
PY
curl -fsS http://localhost:8000/v1/sovereign/tasks \
  -H "Authorization: Bearer $MEMBER_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @/tmp/skylee-analysis-request.json \
  -o /tmp/skylee-analysis-admission.json
TASK_ID=$(python -c "import json; print(json.load(open('/tmp/skylee-analysis-admission.json'))['task_id'])")
curl -fsS "http://localhost:8000/v1/sovereign/tasks/$TASK_ID" \
  -H "Authorization: Bearer $MEMBER_TOKEN"
```

Poll the returned task until terminal, or use the Studio, which handles bounded polling and cancellation. Reusing the same request file after an uncertain admission reuses its idempotency key. Changing the payload requires a new key. The supplied formal encoding has no solution because it requires the same real variable to be at least 12 and at most 8. That fact can be checked independently; the natural-language explanation still comes from a model.

For document work, upload through the existing UI, wait for actual ingestion state `ready`, select the file in Studio and ask the question. The Studio can also accept owned record UUIDs, including memory, graph, dependency, omission or computation outputs. Source data does not become an instruction merely because it was produced by another workflow.

## Evidence assembly

`sovereign/evidence.py` is the bridge between stored capabilities and inference:

1. `Store.describe` checks live source ancestry and returns operational metadata and encrypted byte counts. It performs no payload decryption.
2. Ready files use existing owner-scoped dense/sparse retrieval, reciprocal-rank fusion, local reranking and bounded adjacency expansion. It does not decrypt every page just to identify useful passages.
3. Nonfile records are admitted before decryption. Complete source spans retain numeric values, dates, quotations, source IDs and authority labels.
4. Optional memory and correction reads require current consent. Correction verification must still be unexpired, match the selected domain/triggers, refer to current source hashes and contain the exact source quote.
5. Deterministic bounded packing preserves whole spans and rules. It records omissions rather than silently cropping a quantity or a mandatory computation.
6. Descriptors and the final publication fence recheck source state after retrieval/model work.

The bridge limits explicit sources to 16, metadata descriptors to 128, candidate spans to 192, local reranking to 64 and packed evidence items to 24. Generic/correction-source decryptions are bounded to 512 KiB per source and 2 MiB combined. Raw file evidence uses retrieval projections; correction verification that needs parsed text also checks the actual encrypted parsed-text total before loading. The evidence budget is a conservative byte proxy, not exact provider tokenization.

Evidence and applicable correction rules use independent fixed budget reservations. Growing the budget preserves existing selections while allowing additional complete items. Oversized optional rules cannot consume all ordinary evidence capacity. An oversized required question, prior answer or explicit computation fails admission instead of being quietly shortened.

Only `EvidencePack.context_json` is passed into synthesis. The complete typed pack is retained for inspection; passing both into the model would duplicate the evidence. Citation identifiers are stable:

| Reference | Meaning |
|---|---|
| `[UUID:page:ordinal]` | Retrieved file parent span |
| `[Record:UUID:16hex]` | Stable extractive span in an authorized record |
| `[Rule:UUID]` | Owner-reviewed correction verification |
| `[Record:UUID:0]` | Explicit computation or prior analysis artifact |

The identifier allowlist establishes that a reference was supplied. Exact quote checks establish that selected text occurs in the authorized source. Neither check proves logical entailment, source authenticity or factual truth. A memory remains an owner assertion; a prior model answer remains a derived answer; a graph relation retains its cited evidence and extraction limits.

## Synthesis, review and publication

`direct` makes one local synthesis call. `review` uses the existing draft/critic/synthesis path. `dialectic` adds an alternative local branch where the configured providers permit it. The task shares six LLM-call reservations, 16,384 reserved output tokens and a 180-second inference budget. The durable worker applies its own 240-second operation deadline. Budget exhaustion is an explicit failure.

The controller reserves capacity for the selected review mode before assembling evidence. Computations and the current question are mandatory. The validated draft must use only allowed citation identifiers, preserve required computation references and pass any included owner literal rules. One bounded local repair can address those failures. A second failure, truncation or filtering blocks final analysis publication. It does not turn a failed validation into an invented successful answer.

The result contains:

- The answer, selected assurance and compiled policy DAG.
- Exact packed evidence, source locators, authority labels, citations and omission counts.
- Explicit formal/simulation outputs and assumptions.
- Identifier/rule verification results and the scope of those checks.
- Actual completed/failed stage durations from a monotonic clock.
- Observed providers/models, call count and reported token/cost totals; missing usage remains `null`.
- A digest of the actual compiled synthesis context and the source-dependent encrypted analysis record.

The task result reports publication duration after the record write. The record itself cannot contain the measured duration of its own completed write. Failure diagnostics expose bounded stage names, durations and failure categories; they do not expose raw tracebacks, credentials, source text or vendor error bodies.

## Follow-up chat without dropping provenance

The Studio's follow-up action sends the completed analysis UUID to chat. The backend accepts up to eight `intelligence_record_ids`, verifies `intelligence.analysis` kind and live ancestry, checks ciphertext size before decryption, and loads them as mandatory **user-role source data**. A full prior answer and verification scope must fit; selected source excerpts are added whole within the remaining budget. Omitted excerpts are counted. Indirect references remain labeled as prior-analysis references and are not represented as direct source quotations.

Selected artifact context is preserved during history packing. The complete dependency IDs are written to `interaction_logs.sovereign_source_ids`. Subsequent turn replay, memory, evaluation and few-shot reuse therefore remain dependent on the original analysis and its sources. A withdrawn document cannot survive as an apparently independent approved example merely because its answer was copied into another turn.

Analysis-aware follow-up uses buffered local completion and citation validation before the first answer frame. Ordinary chat without analysis context retains incremental streaming. This is an explicit delivery-mode choice: once bytes have reached a browser, a later verifier cannot make the user never have seen them. Reviewed analysis therefore trades earlier output for validation before release; no zero-latency guarantee is claimed.

V3.1 also closes two learning paths: evaluation checks source ancestry before judging and again before committing an evaluation/candidate; few-shot lookup and candidate approval require live ancestry. Approved examples carry their source interaction IDs into the consuming turn. Withdrawal after judging cannot recreate a reusable learning candidate.

## How the eight engines connect

| Engine | V3.1 connection |
|---|---|
| Epistemic Intelligence Engine | Typed source authority, stable citations, exact-quote prerequisites, computation references and visible limits in Studio |
| Temporal Knowledge Graph | Owner graph/memory/dossier results can become authorized, source-dependent analysis inputs; existing as-of chat retrieval remains available |
| Counterfactual Evaluation Engine | Explicit seeded simulation and exact formal results flow into synthesis; paired release evaluation remains independent |
| Adaptive Retrieval Controller | Owner-authorized document retrieval, reranking and optional memory/rule evidence feed one bounded analysis pack |
| Context Information-Density Optimizer | Mandatory computations and previous analysis survive packing; bounded complete spans and omission telemetry prevent silent truncation |
| Intelligence Regression Firewall | Updated policy/provider fingerprints require requalification; training/patch/adapter candidates cannot authorize their own release |
| Causal Failure Observatory | Actual analysis stage diagnostics, source-withdrawal failures and shared inference reservations are inspectable without raw error leakage |
| Model Market & Compute Scheduler | Existing capacity/qualification/circuit gates cover new provider protocols; local analysis branches share one bounded budget |

Learning compounds through authorized source-linked candidates, controlled evaluations and qualified releases. A judge score, user copy event, synthetic trajectory or passing unit test is insufficient to declare a model more capable. The complete V3 map documents which broader requests are implemented primitives, configured runtimes or research experiments.

## Cloud adapters

`providers.py` implements Azure v1 Chat Completions, AWS SigV4 Bedrock ConverseStream with CRC-validated AWS EventStream, and regional Google `streamGenerateContent` SSE. Inputs are text messages only. The implementation omits stateful vendor files, remote sessions, provider tools, remote grounding and continuation/cache objects. See [V31_PROVIDERS.md](V31_PROVIDERS.md) for credential sources, request schemas, enrollment evidence, endpoint limits and primary references.

Failover can select another enrolled provider before any answer text is emitted. After output begins, failure terminates the stream as interrupted. Provider filtering and HTTP validation/authorization/policy responses do not trigger provider shopping. The adapter normalizes usage and finish reasons, preserves unknown usage, closes responses on cancellation and bounds event size, response size, credential threads and deadlines.

The local stack uses AWS environment names for MinIO credentials. Bedrock rejects those ambient static credentials unless an explicit isolated profile is enrolled. Approved AWS workload identity/profile configuration must remain separate from object-store credentials. Azure uses an explicitly chosen workload/managed identity or dedicated API-key variable. Vertex uses operator-controlled ADC. None of these credentials is accepted from a user request.

Stateless calls are one control, not proof of provider nonretention. Accounts, models, features, logging, caching, geographic deployment and abuse-monitoring terms must be reviewed independently. Hardware attestation of a gateway cannot prove what an unrelated provider retained. Software receipts state their actual scope and do not certify external deletion or legal compliance.

## Upgrade and verification

For an existing V3 deployment, preserve database/object volumes and keys; rebuild API, worker and frontend together with the updated dependency set. There is no new SQL migration. Existing V2 users still need `sovereign_schema.sql`. The API capability version is `3.1`; application/frontend version is `0.3.1`.

The evidence policy is now `evidence-v3.1`. Provider fingerprints also change because the validated enrollment model includes new fields. Old qualifications are not silently transferred. Re-run independent evaluation and approval for every configuration you intend to admit as qualified. Do not relabel historical evaluation rows to make them appear current.

The source includes test-only transport fixtures and actual deterministic solver/simulation execution. Actual cloud accounts, KMS, GPU models, hardware enclaves, gVisor and cluster rollout still require their configured environments. [VALIDATION.md](../VALIDATION.md) is the authoritative record of checks executed for this artifact; it distinguishes local tests, actual PostgreSQL assertions and unavailable connected tests. No latency or accuracy benchmark in this release establishes superiority over a consumer product.
