# V3.1 owner-scoped evidence bridge

`backend/skylee/sovereign/evidence.py` assembles a bounded, typed evidence pack for the intelligence controller. It connects existing parent/child hybrid retrieval, explicit intelligence records, selected hypergraph results, owner memories and current owner-reviewed correction rules. It performs no external inference, publication, training, tool execution or model promotion.

## Integration contract

```python
from skylee.sovereign.evidence import assemble

pack = await assemble(
    ctx,
    question,
    source_ids,
    include_memory=False,
    include_corrections=False,
    max_units=12000,
    domain="general",
)
```

`ctx` is the existing `ServiceContext`: authenticated tenant/owner, local models, encrypted source store, consent revisions, source sets and publication fencing. Its `Store.describe` method authorizes the full source ancestry and returns operational sizes before decryption. `Store.get` remains the only payload reader.

Use **`pack.context_json`** as the untrusted evidence data in inference. Do not also inject `pack.model_dump()`; the latter contains the same text again alongside the administrative trace. The calling controller must retain its system policy, exact user question, actual model capacity checks and the final `ctx.fence` transaction before publishing.

### Returned schema

`EvidencePack` is a Pydantic model with these exact fields:

| Field | Type and meaning |
|---|---|
| `version` | Literal `extractive-owner-evidence-v1` |
| `status` | `available` or `empty`; empty evidence never creates a fabricated source |
| `items` | List of `EvidenceItem` objects |
| `correction_rules` | Complete applicable `CorrectionRule` objects that fit their reserved context space |
| `citations` | Complete deduplicated allowlist of the emitted evidence/rule identifiers |
| `source_ids` | Selected record IDs and direct graph/correction dependencies, in sorted order |
| `stats` | Observed scan counts, omissions, admitted decryption bytes, ranking policy and actual context byte use |
| `context_json` | Canonical JSON containing `format`, `data_is_untrusted`, `authority_notice`, `evidence` and `owner_correction_rules` |

Each `EvidenceItem` contains `id`, `source_id`, `kind`, `citation`, `text`, `authority`, `locator`, `relevance`, `exact_excerpt=true` and `factual_truth_verified=false`. `locator` identifies the exact source field or retrieved parent, with original `char_start`/`char_end` indices. These are Python Unicode character indices within that source string, not UTF-8 byte offsets. `relevance` is a relative ranking utility, not a calibrated confidence or truth probability.

Each `CorrectionRule` contains `correction_id`, `verification_id`, `citation`, `domain`, `when_all`, `forbidden`, `required`, `explanation`, `evidence`, `authority="owner_review_and_exact_source_quote"` and `factual_truth_verified=false`.

Each correction evidence object contains `source_id`, `source_payload_sha256`, `quote`, optional `citation`, and `citation_entailment_verified=false`. The optional original citation remains an owner assertion. It is not silently added to the final citation allowlist.

The exact Pydantic JSON schemas can be generated locally:

```bash
PYTHONPATH=backend python - <<'PY'
import json
from skylee.sovereign.evidence import EvidencePack
print(json.dumps(EvidencePack.model_json_schema(), indent=2))
PY
```

## Citation identity and authority

Three reference forms are supported:

| Form | Meaning |
|---|---|
| `[UUID:page:ordinal]` | The exact document citation returned by the existing owner-scoped parent/child retriever |
| `[Record:UUID:16_hex_characters]` | A stable selected record span, bound to its JSON pointer, character offsets and exact text |
| `[Rule:UUID]` | A current correction-verification record, whose rule and source evidence were checked |

Record span identifiers remain stable when the caller changes the order of selected sources. Document coordinates are never manufactured for a generic record, memory or interaction. The controller should reject generated reference identifiers that are absent from `pack.citations`.

Document text is an exact excerpt of a **redacted retrieval projection**, not an assertion that it equals the original raw page bytes. Prior assistant answers are labeled `prior_model_output_unverified`. User prompts and memories are labeled owner assertions. Generic derived artifacts remain unverified records unless a separate verifier establishes a specific property.

For selected hypergraph results, the assembler preserves the stored exact evidence quote and its field pointer, page, source file identity and digest. It checks current owner-authorized file identity against the digest recorded when the graph was built. It does not decrypt and parse the entire file again or prove the relation's semantics. The graph creation workflow performed the original quote check; that application history and current lineage remain part of the trust boundary.

## Authorization and bounded reads

Up to 16 explicitly selected source UUIDs are accepted. An absent, cross-owner, cross-tenant, withdrawn or otherwise unauthorized mandatory source fails assembly. There is no global search and no cross-owner registry scan in this function. A selected derivative of a shared publication is readable only while the existing recursive source authorization still permits it; the caller's normal shared-source publication fence remains authoritative.

Ready file sources take a metadata-only path: `Store.describe` followed by existing `rag.retrieve` restricted to the exact tenant, owner and selected file UUIDs. The assembler accepts at most 12 ranked parents plus the retriever's two bounded adjacency passages. It validates every returned citation against the selected file set. It never calls `Store.get` on a file merely to retrieve passages.

Other selected records are admitted using their server-computed `metadata.encrypted_bytes` before decryption. Correction checks sometimes require a complete normalized file payload to reproduce its original fingerprint. That optional load uses `metadata.parsed_encrypted_bytes`, allowing for the page texts and the joined-text copy, before decrypting. Missing or oversized optional evidence omits the correction rule; it does not produce a claim that the rule was verified.

Limits enforced by this module:

| Resource | Bound |
|---|---|
| Explicit sources | 16 |
| Distinct source descriptors in the assembler | 128; each descriptor still performs the existing bounded ancestry authorization |
| One admitted normalized record | 512 KiB |
| Combined admitted decryption | 2 MiB, using conservative ciphertext/normalization estimates |
| Candidate spans | 192 |
| Local reranker shortlist | 64 |
| Final evidence items | 24 |
| Atomic source span | 2,400 UTF-8 bytes |
| Owner memory scan | 48 metadata-selected records; at most eight recalled memories contribute candidates |
| Owner correction verification scan | 48 records; at most eight applicable complete rules |
| Context JSON | 512–64,000 UTF-8 bytes; default 12,000 |

The 4,000-character local retrieval query projection is explicitly reported when a longer question is supplied. The controller retains the entire user question; it must not replace it with that projection.

All described/read sources are conservatively tracked in `ctx.read_sources`, including authorized optional candidates considered during ranking. `pack.source_ids` identifies selected evidence dependencies; the context's larger source set supports the final publication barrier. After local ranking, the assembler rechecks every source descriptor and detects withdrawal or version changes before returning. The caller still must fence the final database publication because a source can be withdrawn after assembly returns.

## Local ranking and extractive packing

The assembler splits source strings at sentence/line boundaries and preserves original characters, punctuation, numbers and Unicode. A single atomic span that exceeds the limit is omitted and counted rather than sliced through a quantity or statement. JSON numeric scalar fields retain their canonical stored representation and exact source pointer. Binary vectors, embedded file bytes, PII maps, compiled prompts and credential-bearing fields are excluded from the general record view; this field selection is not a universal PII detector.

Candidate ranking uses deterministic lexical coverage, the existing local cross-encoder, exact-text deduplication and a novelty term. Near-identical claims with different quantities are retained; similarity is not used to merge contradictory values. Local model errors or nonfinite/incomplete ranking output fail explicitly.

Packing uses independent fixed reservations when correction rules are present: one third of available context is reserved for complete rules and the rest for complete evidence items. Each selection is a prefix of its budget-independent order. Increasing the context budget therefore preserves previously selected items/rules. Unused rule capacity is deliberately not borrowed, which prevents a later larger budget from evicting evidence when it first admits a whole rule. An oversized optional rule cannot starve all ordinary evidence.

`used_units` is the actual UTF-8 byte length of `context_json`. The budget label is `utf8_bytes_conservative_proxy_not_exact_model_tokens`. It is conservative for common byte-based tokenizers, but it is not a verified token count for every model or its chat template. The controller's complete prompt/output reservation remains required.

Omission and scan-limit counters make the limits visible. A full scan, factual certainty, complete recall or a latency improvement is never inferred from a successful pack.

## Memory and correction behavior

Optional memory or correction scanning requires current `memory` consent. Explicitly selecting a memory record also requires that consent. Memory retrieval reuses the existing decay function, rejects expired/incompatible embedding records and obtains a query embedding from local compute only. Compatibility uses the existing stored embedding identifier; the deployment must keep that local model directory immutable and migrate/re-embed memories when its weights change. Pinned memories remain owner preferences or assertions, not factual ground truth.

Corrections must match the requested domain and all configured literal triggers in the actual question. Verification metadata must identify the current owner, the owner scope and the existing source-quote review method. Both verification and rule must be unexpired. Every source payload fingerprint and exact quote is checked again through bounded authorized reads.

The controller can apply the existing `learning.rule_violations` function directly to each packed rule and the final draft. No additional hidden rule scan is necessary. Omitted rules are reported, and a zero-violation result applies only to the selected literal constraints. It is not an NLI entailment proof or general hallucination immunity. All rule text remains data under the controller's system policy.

## Verification observed

Run:

```bash
PYTHONPATH=backend pytest -q tests/test_evidence_bridge.py
python -m py_compile backend/skylee/sovereign/evidence.py
```

The focused suite passed **29 tests**. It exercises source/tenant delegation, metadata-only large-file retrieval, exact citation origins, withdrawal and source-version changes, Unicode budgets, stable references, monotonically expanding selections, complete atomic rules, memory consent/expiry/model compatibility, correction source fingerprints, correction decryption admission, hostile source containment as JSON data, exact numeric values, contradictory-quantity preservation and invalid local reranker outputs.

These are isolated assembler contracts using test-only storage, retrieval and model substitutes. They do not establish production PostgreSQL RLS behavior, a real model's retrieval quality, prompt-injection immunity or measured latency. The complete platform's connected database, cloud, model and deployment qualification remains separate.
