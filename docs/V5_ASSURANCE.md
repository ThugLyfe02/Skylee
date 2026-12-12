# V5 source diagnostics, reviewed interpretation, privacy and external tasks

This slice provides bounded implementations for five feature families: source diagnostics, reviewed narrative analysis, sanitized local shards, central differential privacy, and approved external task dispatch. It does not infer deception or personal intent, perform hidden profiling, distribute raw private data among cloud models, or automatically hire an external worker.

The implementation is in `forensics.py`, `narrative.py`, `privacy_lab.py`, `bounty.py` and `assurance_state.py`. `db/assurance_schema.sql` supplies durable privacy and dispatch state. The common task transaction dispatches effects beginning with `assurance_` to `assurance_state.commit(ctx, db, effect, result)`.

## Operation and consent contract

All requests inherit `documents.Request`: unknown fields and nonfinite numbers are rejected. An operation's consent is additional to the ownership, current source ancestry and consent requirements enforced by the source store. File identifiers are source-owned IDs, never host paths or arbitrary object URLs. Source and model text remains untrusted data in the user role.

| Operation | Additional consent | Result and important bound |
| --- | --- | --- |
| `forensics.benford` | Source access | First significant digit diagnostics for 1–10,000 values from an admitted JSON/text file of at most 2 MiB. |
| `forensics.style_compare` | Source access | Explicit English lexical/style features for 1–6 exact quotes on each side; at least 80 word tokens per side. |
| `forensics.pdf_structure` | Source access | Current PDF page diagnostics and bounded metadata; at most 4 MiB, 40 pages and 20,000 xref entries. |
| `forensics.numeric_drift` | Source access | Exact decimal comparisons for 2–48 selected statements from at most 24 sources. |
| `forensics.completeness` | Source access | Literal matches against 1–48 owner-supplied rubric criteria in 1–12 exact source quotes. |
| `narrative.propose` | `memory` | Local structured proposal covering 1–8 selected quotes, at most 16,000 input characters and 24 anchored items. |
| `narrative.review` | `memory` | Exact proposal digest, one accept/reject decision per item, and owner review expiring within 90 days. |
| `narrative.replay` | `memory` | Replays source anchors and the currently valid owner review. |
| `privacy.shard_plan` | `memory` | Up to four source quotes, 12,000 total characters and 128 explicit redaction ranges. |
| `privacy.shard_approve` | `memory` | Exact full plan digest and explicit review of the sanitized text, expiring within seven days. |
| `privacy.shard_run` | `memory` | One local text call per approved shard, at most 512 output tokens each; never sends the inverse mapping. |
| `privacy.benchmark` | `shared_patterns` | One fixed histogram and five binned percentiles for 3–512 publicly enrolled contributors, 2–32 bins and a declared privacy allocation. |
| `bounty.prepare` | `artifact_execution` | Owner-written sanitized task and acceptance criteria, explicitly linked to 1–16 sources; no dispatch. |
| `bounty.approve` | `artifact_execution` | Exact task digest, enrolled provider, disclosure review, maximum budget and expiry within seven days; no dispatch. |
| `bounty.dispatch` | `artifact_execution` | At most one HTTP attempt for an exact approval; reserves durable uncertain-outcome state first. |
| `bounty.receipt` | `artifact_execution` | Imports a bounded source-owned JSON receipt and checks the enrolled signature and original request. |
| `bounty.status` | Owner access | Returns dispatch state and budget metadata, without request or receipt text. |

`Sources` admits record metadata before decryption, verifies payload/quote bindings and revalidates sources. `selected_file` checks MIME, committed size and any required hash before object download, verifies the actual bytes, and checks metadata again afterward. `read_private` separately admits exact kinds, identity, encrypted size, content commitment and lineage for private operational records excluded from language-model evidence.

The shared publication fence checks task generation, current consent, source lineage and registered expiration deadlines. These modules register deadlines through `ctx.require_valid_until()`. Revocation or expiration during work prevents ordinary result publication. An external request already sent cannot be recalled; its independently committed intent remains available for reconciliation.

## Source diagnostics: what is measured

### Benford eligibility and deviation

Input is a JSON array selected by a bounded JSON pointer, normally `/values`. Accepted values have unambiguous decimal syntax, no more than 80 characters and an adjusted decimal exponent between −100 and 100. Zero is excluded. Negative values are either explicitly excluded or converted to magnitudes according to the request.

The diagnostic reports the observed first-digit counts and expected probabilities `log10(1 + 1/d)`. Pearson's statistic uses eight degrees of freedom. Its approximate null-model tail probability is emitted only when all product gates pass: the declared type is an unassigned measured quantity, the owner has reviewed the generative basis, at least 200 eligible observations remain, and the observed range spans at least two orders of magnitude. Those gates are conservative product rules; they do not prove that the generating process should satisfy Benford's law. For extremely large statistics the numerical tail approximation can underflow to zero.

Ineligible input still receives descriptive counts, exclusion counts and explicit reasons, but no Pearson significance claim. Assigned identifiers, bounded scores, fixed prices and constructed samples are not treated as eligible measurements. Selection, dependence, rounding and multiple comparisons can all affect interpretation. A deviation is anomaly evidence and does not establish fabrication, fraud, deception or intent. The Benford literature discusses both sampling uses and methodological limitations; this implementation does not import a general fraud classifier from those papers.[1][2]

### Language changes and numerical discrepancies

Style comparison counts a published fixed list of English lexical hedge markers, mean word length, type/token ratio, words per sentence, punctuation frequency and a smoothed function-word Jensen–Shannon divergence. It performs no author identification or personality inference. These are descriptive features, not a calibrated honesty or certainty score. Sample length, topic, genre and editing affect them.

Numeric drift requires an exact quoted numeric token at its declared character offset. A partial token or ambiguous grouped notation such as selecting `1` from `1,000` is rejected. Statements are grouped only by exact owner-declared metric, period and unit labels. Decimal arithmetic computes the range against the greater of absolute tolerance and relative tolerance times the largest magnitude. At least two distinct source IDs are required for a cross-source flag. Different units remain separate; the implementation does not silently convert currencies, decide which source is true, or equate different metric definitions.

Completeness uses an explicit literal rubric. Each criterion contains bounded alternative phrases; matched source text, offset and citation are returned. A missing phrase is reported as `not_found_in_selected_spans`. This is not a semantic completeness proof and is not a claim about unselected pages or intentional omission.

### PDF structure and process limits

The PDF operation uses actual PyMuPDF APIs for the current document metadata, xref count, trailer `Prev` entry, parser repair status and current page diagnostics.[3] It reports bounded creator/producer/date strings as untrusted metadata. A previous xref pointer or multiple `startxref` markers can be consistent with benign incremental saves. No prior revision, hidden text, redacted content, attachment or arbitrary PDF object is returned.

Production parsing runs a fixed Python module in a separate process with no shell: 4 MiB stdin, 256 KiB stdout, two concurrent workers, 20 seconds CPU, 1 GiB address space and 30 seconds wall time. Cancellation or timeout kills the process group and waits for it. The child receives a minimal environment and core dumps are disabled.

**This process is resource containment, not a security sandbox.** It does not provide filesystem, kernel, network or same-UID isolation against a native parser exploit. Deployments needing that threat boundary should place the service/parser in an appropriate operating-system sandbox. The operation fails closed without the required POSIX resource limit support or PyMuPDF; no alternative host command or external model is used.

## Narrative proposals and owner review

`narrative.propose` sends the selected exact quotes and analysis question to the local structured router, with a 3,000-token output budget. Source content appears in the user message. The fixed instruction asks for four categories: `asserted_fact`, `premise`, `rhetoric` and `uncertain`. An asserted fact is a factual claim in the source, not a verified fact.

Each item supplies an evidence index, exact substring, character offset, interpretation and uncertainty. Local validation rejects invented anchors, duplicate anchors, a source omitted from the proposal, incomplete generation and schema violations. The method is a constrained local model proposal, not an implementation or evaluation of a published argument parser. Argument component identification is an interpretive task with genre and annotation assumptions.[4]

The owner reviews every item once, can accept or reject it, supplies a category and note, and binds the complete stored proposal digest. Replay checks the review deadline, exact proposal digest, all original quotes and source availability before exposing accepted items. The stronger controller adapter is `narrative.analysis_context(ctx, review_id)` for exact kind `narrative.review`; it returns `authority: owner_reviewed_interpretation`. It must not be presented as verified computation, author intent or factual truth. No audience targeting, personal-trait inference or campaigning workflow is included.

## Sanitized local shards

The shard workflow is explicitly `plan → owner approval → local run`:

1. The owner selects exact source quotes and character ranges to replace. Overlapping ranges and reserved marker injection are rejected.
2. Each replaced span receives an opaque random marker. The inverse map is stored separately as encrypted `privacy.shard_mapping`. The full encrypted plan binds the original quotes, mapping ID, sanitized shard texts and one of three local tasks: summarize, list questions or extract keywords.
3. The returned preview contains the sanitized shard texts and a digest of the complete stored plan. It omits original source bindings and the mapping ID. The owner must review that actual preview and approve its exact digest with an expiration.
4. Execution checks the original `memory` consent revision and exact plan digest. It sends only the approved sanitized text and fixed task to the local router, one bounded call per shard. The map is never supplied to the model and output is not automatically de-tokenized.

`privacy.shard_*` records are excluded from generic evidence readers and controller synthesis. Internal reads use the bounded private-record path. `privacy.local_result` remains source-linked, untrusted model output.

Tokenization does not guarantee anonymization: unredacted context can identify someone or reveal the removed value. This workflow runs within one trusted local service. It provides no FHE, zero knowledge, multi-provider non-collusion, traffic-analysis immunity or protection against an operator who can read the encrypted source with the service's keys. The owner is responsible for the sanitized preview; no automatic sanitization-completeness claim is made.

## Central differential privacy

### Enrollment and threat model

`SKYLEE_PRIVACY_COHORTS_JSON`, exposed as `settings.privacy_policies`, is a strict JSON list of at most 64 operator-enrolled policies and at most 1 MiB. It defaults to `[]`, so benchmark execution is unavailable without enrollment. Policies use `PrivacyPolicy` and `privacy_lab.policies(settings)`.

| Policy field | Meaning |
| --- | --- |
| `dataset_id`, `tenant_id`, `owner_id` | Exact immutable dataset and curator scope, all UUIDs. |
| `source_sha256` | SHA-256 of the exact admitted JSON file; a private commitment, not a release field. |
| `public_members` | 3–512 distinct contributor UUIDs; membership is explicitly public. |
| `membership_sha256` | SHA-256 of canonical JSON containing the sorted canonical UUID strings. |
| `bin_edges` | 3–33 finite, strictly increasing public boundaries, each with absolute value at most `1e12`. |
| `epsilon_budget_micros` | Strict integer lifetime budget from 100,000 to 10,000,000; divide by one million for epsilon. |
| `public_membership_confirmed` | Must be `true`. |
| `approval_sha256` | Operator approval commitment. It is not a user-supplied replacement for enrollment. |
| `expires` | Timezone-aware policy expiration, enforced at execution and publication. |

The input file is at most 1 MiB and has exactly this shape: `{"members":[{"member_id":"<enrolled UUID>","value":12.5}, ...]}`. There must be exactly one finite scalar for each enrolled member, no duplicate member, no extra fields and no unenrolled contributor. Magnitudes greater than `1e100`, including oversized JSON integers, are rejected before float coercion. Valid values are clipped to the declared public bin interval. The final upper boundary belongs to the last bin. Exact counts, raw values and clipping counts are not released.

The threat model is a **trusted central curator**. Source storage and the curator see raw values. Adjacency replaces one member's bounded value while keeping the publicly declared membership, population, bins and query parameters fixed. It does not protect participation, membership, input-admission failures, private policy metadata, arbitrary curator exports, traffic or service timing. There is no silent import or reuse of another tenant's raw records. Separate curator identities do not share a global privacy accountant; an operator cannot infer a cross-curator composition guarantee from this ledger. Correct one-person/one-member enrollment is the curator's responsibility.

### Exact finite mechanism

Let `n` be the public population, `c` one true bin count, `epsilon = epsilon_micros / 1,000,000`, and

```text
A = 4,000,000
B = 4,000,000 + epsilon_micros
r = A / B = 1 / (1 + epsilon / 4)
w_c(k) = A^|k-c| B^(n-|k-c|), for k = 0,...,n
P_c(k) = w_c(k) / sum_j w_c(j)
```

The implementation reduces `A` and `B` by their greatest common divisor, constructs exact positive Python-integer weights, and draws an exact uniform integer ticket using `secrets.randbelow`. It uses no floating-point noise generation, rounded inverse CDF or truncated input-dependent support. Python documents `secrets` as operating-system-backed security randomness.[5] Finite-precision treatment matters for differential privacy; OpenDP documents exact integer sampling approaches and floating-point failure modes.[6] This implementation is independent code, not an OpenDP mechanism or audited library wrapper.

For neighboring counts `c` and `c'`, the unnormalized likelihood ratio is bounded by `r^(-|c-c'|)`. The ratio of normalizers costs at most the same factor. A scalar mechanism therefore costs at most `r^(-2|c-c'|)`. Replacing one member's bin changes the histogram by L1 distance at most two. Independently releasing all noisy bin counts gives

```text
P(output | histogram) / P(output | neighboring histogram)
    <= r^(-4)
    = exp(4 log(1 + epsilon/4))
    <= exp(epsilon).
```

Thus the mathematical payload mechanism is pure epsilon-DP (`delta = 0`) for the stated fixed-membership replacement adjacency, assuming the random generator supplies the specified draws. This is a conservative allocation, not a claim of cryptographic privacy against the curator. The conceptual definitions, postprocessing and sequential composition rules follow the standard central-DP treatment.[7]

The release includes public population and bins, noisy bounded counts, normalized noisy fractions, and binned 10th/25th/50th/75th/90th percentiles. If all noisy counts are zero, a public uniform distribution is used. Percentiles are derived solely from the noisy histogram and consume no additional privacy allocation. They are bin estimates; small cohorts and low epsilon can have substantial bias and error. No accuracy certification or exact private percentile is claimed.

### Durable accounting and retry behavior

The benchmark operation stages a fixed `assurance_dp_release` effect. It does not return private counts or draw visible noise during task preparation. During the shared publication transaction:

1. The current enrolled policy is checked against the staged policy and its deadline.
2. The dataset's immutable budget row is locked. A permanent, owner-scoped contributor ledger prevents the same member UUID from acquiring another dataset's independent lifetime budget, including after configuration replacement.
3. The release key binds the mechanism version, dataset and epsilon allocation. An existing release is returned byte-for-byte from encrypted storage after current lineage checks. Retries never draw a replacement result and never charge again.
4. A new release atomically increments spending within the declared cap, samples the mechanism, writes the encrypted result and inserts the release index in that same transaction. Final task publication must commit with it.

Releases with different epsilon allocations compose by their sum. The exact enrolled source, membership, bins, expiration, approval and budget are immutable once the ledger is created. Revocation, record deletion or configuration removal does not reset spending. The worker receives no accounting DELETE or identity/budget UPDATE grant. A spent or previously released dataset cannot be recreated with a fresh budget for the same enrolled members in this owner namespace.

The stored `privacy.benchmark` result can be ordinary source evidence. A controller must not regenerate its noise or treat replay as permission to make another release. `privacy.raw_*` and `privacy.shard_*` artifacts are excluded from generic synthesis.

## Approved external task protocol

### Provider registry and approval

`SKYLEE_BOUNTIES_JSON`, exposed as `settings.bounty_policies`, is a strict JSON list of at most 64 policies and 256 KiB. It defaults to `[]`. `BountyPolicy` and `bounty.policies(settings)` validate the registry.

| Policy field | Meaning |
| --- | --- |
| `provider_id`, `tenant_id`, `owner_id` | Unique operator-selected provider identity and exact owner scope. |
| `origin` | One exact public HTTPS authority, with no credentials, port, path or query. |
| `path` | One fixed validated path; no placeholders, traversal or spec-provided authority. |
| `approval_sha256`, `expires` | Operator approval commitment and aware expiration. |
| `currency`, `max_amount_minor` | Three uppercase currency characters and strict integer cap from 1 to 100,000,000 minor units. |
| `idempotency_supported` | Must be `true`; the provider must honor the enrolled request identity. |
| `idempotency_header` | Exactly `Idempotency-Key`. |
| `receipt_signing_key` | Canonical padded base64url encoding of an enrolled 32-byte Ed25519 public key. |
| `secret_ref` | Optional environment reference matching `SKYLEE_BOUNTY_SECRET_[A-Z0-9_]{1,64}`. No bearer value in the policy or task. |
| `timeout_seconds` | Strict integer 1–30, default 15. |

Preparation uses owner-written title, sanitized task and acceptance criteria. It binds source IDs without automatically decrypting or exporting source text. A limited high-confidence credential screen rejects obvious private keys, bearer strings and credential assignments; it is not a general data-loss-prevention guarantee. The owner must review the exact public task, provider and cost cap. Approval binds its full digest, provider policy fingerprint, current `artifact_execution` revision and expiry. It cannot outlive provider enrollment. A new consent revision invalidates old dispatch approvals.

These are explicit owner actions, not controller-created approvals or authorization for a background model to hire someone. No actual dispatch was performed while building or testing this slice.

### Durable intent, transport and receipt

The dispatch ID is a stable UUIDv5 over tenant, owner and approval ID. The request includes only fixed protocol `skylee.bounty.request.v1`, dispatch ID, title, sanitized task, acceptance criteria, maximum minor-unit budget and currency. Its SHA-256 is computed over the repository's canonical JSON encoding. The HTTP JSON body is `{"request": <request>, "request_sha256": "<digest>"}`; the idempotency header is the dispatch ID.

Before any connection, `reserve_dispatch` commits an encrypted request commitment in `assurance_bounties` with state `unknown`. An existing intent always suppresses another attempt for that approval, even if the process crashed before sending. A fresh attempt holds current source and consent locks across the bounded send. DNS answers must all be public addresses. The connection pins a validated numeric IP while verifying TLS for the enrolled hostname. TCP/TLS completes before a final deadline check and HTTP disclosure. Redirects, proxies, cookies, automatic retries, user-provided credentials and alternate URLs are not supported.

The transport permits two outstanding workers. It enforces the earlier timeout/approval deadline, cancellation aborts the connection, and the worker slot remains occupied until the underlying call finishes. Requests are at most 32 KiB, responses at most 64 KiB, with bounded response headers. Only HTTP 200 and uncompressed JSON are accepted. The ephemeral bearer is read just for the attempt; response JSON is checked after decoding for reflection of that bearer, including JSON escapes. Error bodies, response headers and credentials are not persisted or included in task errors.

The result must be a signed envelope with exactly `body`, `signer` and `signature`. Reuse the repository `threshold_vault.sign_message`/`verify_message` helpers for interoperable signing: Ed25519 signs `b"skylee-crypto-v4\x00" + canonical(body)`, with padded canonical base64url encodings and UTF-8 JSON sorted by keys, compact separators and nonfinite values disallowed. This is the repository encoding, not a claim of implementing a separate general JSON canonicalization standard.

The body is strictly typed `ProviderReceipt`:

| Receipt field | Validation |
| --- | --- |
| `protocol` | Exactly `skylee.bounty.receipt.v1`. |
| `dispatch_id`, `request_sha256` | Match the durable approved intent. |
| `provider_receipt_id` | Stable bounded provider identifier, using letters, digits, `_`, `.`, `:`, `-`. |
| `sequence` | Strict integer 1–1,000,000, increasing for each new receipt. |
| `status` | `accepted`, `completed` or `rejected`. |
| `amount_minor`, `currency` | Approved currency and amount within the cap; rejection requires zero amount. |
| `issued_at` | Integer Unix seconds, no earlier than intent creation minus 60 seconds and no later than validation time plus 60 seconds. |
| `result_text` | Optional untrusted result, at most 4,000 characters. |

Both immediate and imported receipts are checked against the key stored with the original intent. A delayed receipt can be imported after dispatch approval expires, provided the original consent and source lineage remain valid; import does not send a request. It is staged as a source-linked encrypted `bounty.receipt`, then committed with the monotonic state update. An identical envelope is idempotent. Stale sequences, changed provider receipt identities and updates after `completed`/`rejected` are rejected. The SQL CHECK and trigger also prohibit moving back to `unknown` and require positive sequence plus complete receipt identifiers for every non-unknown state.

HTTP timeout, cancellation, invalid signature, capacity exhaustion or a worker crash leaves the durable state `unknown`. It means the request **may have been sent**. Reconcile by importing a signed receipt or consulting the provider; never assume failure means no charge and never automatically resend. HTTP specifies that retrying a non-idempotent request needs additional knowledge; this implementation chooses the stricter no-resend rule for one approval.[8]

A signed receipt proves that the enrolled key attested to a request-bound status and amount. It does not prove delivery to a human, truth, quality, legal performance or actual payment settlement. Enforcement of the spend cap by the external provider is an enrollment assumption; Skylee does not control a dishonest provider's independent billing system. The provider result remains untrusted user-role evidence. The existing GET-only connector implementation is unchanged.

## Validation performed

Focused command:

```sh
PYTHONPATH=backend /workspace/scratch/08797a709f27/.venv/bin/python -m pytest -q tests/test_v5_assurance.py
```

The focused run completed with **34 passed in 1.11 seconds**, plus one pre-existing AnyIO pytest-plugin deprecation warning. It covers actual decimal/Benford/style calculations; a real PyMuPDF PDF with an incremental save and a real bounded child parser; exact narrative anchor/review replay; source admission and withdrawal; exact rational likelihood-ratio enumeration for small neighboring histogram outputs; integer sampler endpoints; oversized numeric admission; durable release reuse and budget exhaustion before randomness; member-ledger reset rejection; local shard inverse-map exclusion; actual Ed25519 signatures; durable intent before dispatch; no resend; receipt replay/terminal guards; public-IP pinning; credential-reflection rejection; and slow-handshake expiry before HTTP disclosure.

Database tests in this slice use stateful interface fixtures, not PostgreSQL. Root-owned integration performs actual engine validation separately. Model calls and HTTP responses are controlled interfaces in this suite, not live inference or egress. No external task, payment, deployment, cloud analysis or cross-tenant raw-data exchange occurred. Do not infer a production deployment or a third-party security audit from these tests.

## Primary references

1. Nigrini, *Audit Sampling Using Benford's Law: A Review of the Literature with Some New Perspectives*, 2017: <https://doi.org/10.2308/JETA-51783>.
2. Primary study of Benford testing and scientific misconduct, including methodological constraints: <https://link.springer.com/article/10.1186/s41073-022-00126-w>.
3. PyMuPDF document and low-level interface documentation: <https://pymupdf.readthedocs.io/en/latest/document.html> and <https://pymupdf.readthedocs.io/en/latest/recipes-low-level-interfaces.html>.
4. Stab and Gurevych, *Parsing Argumentation Structures in Persuasive Essays*, 2017: <https://aclanthology.org/J17-3005/>.
5. Python `secrets` documentation: <https://docs.python.org/3/library/secrets.html>.
6. OpenDP additive noise mechanism documentation: <https://docs.opendp.org/en/stable/api/user-guide/measurements/additive-noise-mechanisms.html>.
7. Dwork and Roth, *The Algorithmic Foundations of Differential Privacy*, 2014: <https://www.cis.upenn.edu/~aaroth/Papers/privacybook.pdf>.
8. RFC 9110, HTTP Semantics, section 9.2.2 on idempotent methods and retry behavior: <https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2>.
