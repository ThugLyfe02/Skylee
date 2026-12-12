# V3 knowledge, document impact and public research

These modules add executable evidence workflows to the existing encrypted,
owner-scoped Skylee platform. They do not create an unrestricted global corpus
of private uploads. Every private source is authorized through `ServiceContext`
and every derived record is written through the encrypted `Store`.

## Architecture and scope

```mermaid
flowchart TD
    F[Owner-selected source files] --> Q[Digest and exact quote checks]
    F --> D[PDF structural diagnostic]
    Q --> H[Evidence hypergraph]
    Q --> G[Declared dependency DAG]
    H --> R[Local dense and lexical retrieval]
    R --> X[Evidence paths and local reranker]
    G --> I[Merkle diff and downstream impact]
    P[Explicit publication and consent] --> S[Approved shared registry]
    S --> T[Aggregate tag trends]
    S --> M[Double opt-in matching]
    S --> V[Reverse retrieval]
    A[Exact operator-approved public URLs] --> N[DNS-pinned HTTPS fetch]
    N --> V
    X --> E[Encrypted result and source lineage]
    I --> E
    T --> E
    V --> E
```

There are three distinct source classes:

1. **Private sources:** selected files, graphs, queries and dependency snapshots
   owned by the authenticated user in the current tenant. Another owner cannot
   load them by guessing a UUID.
2. **Contributions:** owner-approved, projected fields published into the
   tenant's separate shared registry. Their encrypted private source evidence
   is not published. Projection is imperfect redaction, not anonymization.
3. **Public sources:** documents retrieved from exact, operator-approved HTTPS
   URLs. The fetched text is untrusted evidence. No private prompt, standing
   query, source excerpt, cookie or authorization header is sent to those URLs.

Cross-tenant sharing is absent. The common service tracks shared-source reads
and consent revisions. Derived records retain those dependencies so withdrawal
can invalidate downstream outputs. Store parents also link private source files
and intermediate records for the platform's deletion and revocation machinery.
No backend module stores a raw document in plaintext metadata.

## Operation contracts

All operations are dispatched as `perform(ctx, operation, payload)`. `OPERATIONS`
exports the exact Pydantic request model for API validation; unknown fields,
oversized collections and non-finite numbers are rejected. The common task API
provides identity, encrypted input/result persistence, task fencing and budgets.

### Hypergraphs and counterparty evidence

| Operation | Required input | Output |
|---|---|---|
| `knowledge.hypergraph_build` | Explicit entities and n-ary relations, each with source evidence | Encrypted hypergraph with verified source quotes |
| `knowledge.hypergraph_extract` | Selected file IDs, SHA-256 digests and page numbers | Local structured extraction subjected to the same exact quote checks |
| `knowledge.hypergraph_query` | `graph_id`, `query`; optional `top_k`, `max_hops`, `as_of` | Locally ranked relations, scores, source evidence and graph paths |
| `knowledge.dossier` | Selected `graph_ids`, exact `entity_key` and `entity_label` | Dated owner-private assertion timeline |

Each evidence item contains `file_id`, `file_sha256`, `page`, and `quote`.
Verification compares the complete file digest and requires the quote to be an
exact substring of the selected source page. A relation can connect 2–12
participants with named roles. Entity keys are explicit; the system does not
silently merge two similarly named companies or people.

Graph build accepts up to 500 entities, 250 hyperedges and 20 selected files,
with a 500,000-character aggregate quote budget. Extraction accepts up to four
files and eight explicitly selected pages per file, within a total of 32,000
characters. It rejects an oversized selection instead of silently truncating
it. A separate preflight includes the complete JSON schema and serialized
messages against the configured local provider's conservative context capacity;
this can require a smaller selection than the absolute character cap. The local
structured call has a 4,096 output-token ceiling and can produce
at most 12 relations. A fabricated quote, wrong digest, unauthorized file or
unselected page prevents the extracted graph from being stored.

Retrieval computes dense embeddings locally, calculates actual BM25 scores over
the selected graph's bounded relation corpus, and fuses the dense and lexical
rankings using reciprocal-rank fusion. Bounded graph traversal adds relations
sharing an entity, with an explicit path of relation/entity transitions. A local
cross-encoder reranks at most 60 candidates. The response exposes all component
scores and source quotes. This is not an ANN latency claim, a global BM25 index
or a guarantee that every multi-hop fact has been found.

A date filter uses only explicit asserted validity dates. A `valid_from` without
`valid_to` represents the stated point date, not an invented open-ended interval.
Undated relations are excluded from historical queries. Source verification
means the text is present in a selected source; it does not establish that an
assertion is true, causal, current or legally effective.

### Document dependency and omission workflows

| Operation | Required input | Output |
|---|---|---|
| `documents.dependency_build` | Typed nodes, source evidence and directed edges | Cycle-checked Merkle dependency snapshot |
| `documents.dependency_diff` | `before_id`, `after_id` | Structural changes and downstream review paths |
| `documents.omissions` | File digest, explicit reference name and checklist | Literal phrase evidence and absent-match review candidates |
| `documents.forensics` | Selected PDF file ID and digest | Text-layer, overlap, annotation and history indicators |

Dependency edge direction is **upstream source → downstream target** for every
relation kind. A node can represent an assumption, value, clause, formula, claim
or section. Formulas are represented as text, never evaluated. Kahn's algorithm
rejects cycles and unknown references. Each node hash commits to its own content
and the hashes and annotations of its incoming dependencies; the snapshot root
commits to the sorted sink hashes. Reordering the submitted node/edge arrays
does not change the root.

A diff reports added, removed and changed nodes and edges. Traversal over both
the prior and new graph preserves impact paths when an upstream node or edge
was deleted. A downstream node flagged for review retains its existing value.
The graph does not calculate an Excel workbook or determine the legal effect
of a clause. Deterministic financial/formal calculations belong in the separate
execution and verification service.

Omission checks use an owner-supplied reference checklist with explicit phrases.
Matching is case-insensitive, whitespace-normalized and bounded by word edges.
`literal_evidence_found` means a matching phrase exists; it does not imply the
clause is adequate. `not_found_requires_review` means no phrase matched; it does
not imply deliberate concealment, a legal omission or the absence of a semantic
equivalent. The report never infers intent.

### PDF forensic boundaries

The diagnostic uses PyMuPDF text render traces, paint-order bounding boxes,
annotation types, optional-content groups and structural revision markers. It
returns counts and page numbers, not hidden strings, annotation bodies, old
revision payloads or recovered redaction content. It identifies unapplied
redaction annotations and recommends reviewing a rendering of the current page.

The source verifier rejects PDFs containing optional layers, invisible text,
potentially obscuring objects, unapplied redactions or an incomplete overlap
scan. This conservative policy can also reject legitimate scanned PDFs whose
searchable text is an invisible OCR layer. Such a document needs an explicitly
reviewed visible-render OCR export before this verifier accepts its text. The
diagnostic does not automatically reconstruct redactions or sanitize a file.

The evidence parser supports bounded UTF-8 text, ordinary visible-text PDFs and
DOCX body text. DOCX hidden runs and tracked deletions require a reviewed visible
export. It does not evaluate macros or external XML entities. XLSX formulas,
images and audio require the platform's normal ingestion or artifact-execution
workflow and a reviewed evidence export.

Source files are limited to 20 MiB, PDFs to 200 pages, and parsed text to two
million characters. OOXML expansion and per-page object scans are also bounded.
Native PDF parsing still requires a hardened worker sandbox and resource limits;
these checks do not replace process isolation.

The diagnostic follows the documented distinction between invisible text and
paint-order overlap in the [PyMuPDF function reference](https://pymupdf.readthedocs.io/en/latest/functions.html).

### Ambient trends, reverse retrieval and matching

| Operation | Required input | Consent scope |
|---|---|---|
| `knowledge.contribute` | `public_text`, tags, rights/publication confirmation; optional selected evidence | `shared_patterns` |
| `knowledge.ambient_trends` | Current/baseline window settings; minimum three contributors | `shared_patterns` |
| `knowledge.standing_query` | Private query, minimum cosine, expiry; optional tags/source evidence | None beyond ordinary owner authorization |
| `knowledge.reverse_scan` | Owned standing query; selected published/public source IDs | `shared_patterns` |
| `knowledge.match_offer` | Need, offer, tags, expiry and explicit publication/rights confirmations | `matching` |
| `knowledge.match_propose` | Two distinct-party published offer IDs and similarity threshold | `matching` |
| `knowledge.match_accept` | A proposal ID; identity comes from the authenticated context | `matching` |

Contributions publish only the selected projected text, tags and declared source
basis. The selected raw quote, file pointer, original user prompt and private
owner ID remain outside that registry. A checked quote does not mean the owner's
public statement is a verified factual summary of it.

Ambient trends calculate distinct-contributor tag prevalence in two time
windows over at most 100 current registry entries. Duplicate contributions by
the same contributor do not inflate a tag's contributor count. A half-count
smoothing rule makes the descriptive log-odds change finite for novel tags.
The output explicitly states the bounded scan and the absence of differential
privacy. This is neither a full-population market trend nor a BERTopic-trained
forecast. A three-contributor threshold does not make the data anonymous.

Reverse retrieval compares the owner's private standing query against approved
registry text and explicitly selected owned public-source records. Both query
and passages are embedded locally on each run, preventing stale query vectors
from being compared to a changed embedding space. Hits carry stable alert keys
and similarity scores for review. A report does not automatically send a
notification or assert that an old contract has become invalid. The standing
query is never sent to an external search engine.

Matching calculates both need-A/offer-B and need-B/offer-A similarities and
requires both to meet the chosen candidate threshold. Pseudonymous publication
identifiers allow candidate discovery. The common service allows only a party
to propose a match and records each party's acceptance separately under a
database lock. Identity disclosure requires both distinct parties. This is a
consent workflow over an access-controlled registry, **not PSI, homomorphic
computation, zero knowledge or proof of anonymity**. The service processes the
explicitly published text in ordinary application memory.

## Public research policy and operation

`PUBLIC_SOURCE_ALLOWLIST_JSON` is an operator-controlled JSON array of complete
HTTPS URLs. Its default is empty, so network research fails closed until an
operator approves exact sources. Host-only wildcards, arbitrary search URLs,
redirects and user-supplied credentials are not accepted. A supplied settings
attribute `public_source_allowlist` takes precedence over the environment.

For example, this is a real public documentation source that an operator may
choose to approve after reviewing its use:

```dotenv
PUBLIC_SOURCE_ALLOWLIST_JSON=["https://docs.python.org/3/library/ssl.html"]
```

The fetcher validates all resolved A/AAAA answers as global unicast addresses.
It rejects private, loopback, link-local, metadata, multicast, mapped IPv4 and
transition/NAT64 address forms. The connection then uses a validated numeric IP
while TLS verifies the original approved hostname. It performs no second DNS
resolution and does not honor environment proxies. Even a redirect to the same
host is rejected; an operator must approve the final URL explicitly.

Only HTTP 200 responses with allowed text, HTML, PDF, JSON or XML content types
are accepted. Bodies are capped at 2 MiB; encoded/compressed bodies are rejected.
There is a 20-second network deadline, a five-second DNS wait, header bounds and
a separate socket-abort timer for slow-drip response headers. Text is capped at
200,000 characters with an explicit `text_truncated` marker. A public record
retains source URL, actual fetch time, raw response digest, text digest, MIME
type and the pinned public address. It never treats fetched content as executable
instructions. Normal controlled-egress network policy is still required.

This pinning uses the standard library's
[TLS hostname verification](https://docs.python.org/3/library/ssl.html) and
[HTTP client](https://docs.python.org/3/library/http.client.html); test transport
substitutes are confined to the unit tests.

| Operation | Behavior |
|---|---|
| `research.fetch` | Fetch one exact approved public URL and persist encrypted source text |
| `research.gaps` | Rank explicit, user-approved public research topics using failure counts, impact and estimated fetch cost |
| `research.schedule` | Persist a selected due plan, up to 20 approved fetches, due now through 30 days out |
| `research.run_schedule` | Execute a due, unexpired plan through the same fetch policy |

All four require `public_research` consent. The approved public query is stored
as plan context; this implementation fetches the approved URLs directly and
does not send that query to a search service. The priority is an explicit
planning heuristic, not a calibrated entropy or Bayesian information-gain
estimate. A plan expires 24 hours after its due time.

`research.run_schedule` uses a PostgreSQL session advisory lock and an existing
result lookup by schedule lineage to suppress concurrent/repeated completed
runs. Failed source fetches are recorded by error type and do not manufacture
evidence. A process crash before the terminal run record can cause a fetch to be
retried; this does not imply exactly-once external HTTP delivery. Source records
and the terminal result remain subject to the task generation and source
revocation checks in the common service.

Schedules are persisted plans. Execution requires submitting the documented due
operation through the task worker; this module does not run a global autonomous
timer, crawl arbitrary links or invent new approved search queries.

## Verification performed and deployment gates

Run the isolated suite with Python 3.12+ and the repository's Pydantic dependency:

```sh
PYTHONPATH=backend python -m unittest discover -s tests -p test_sovereign_knowledge.py -v
```

The suite checks Merkle stability, cycle rejection, impact paths, exact-source
verification, owner isolation at the module/store contract, n-ary retrieval
paths, date boundaries, RRF, invalid embeddings, consent rejection, explicit
publication fields, matching candidate boundaries, contributor de-duplication,
SSRF URL/address policies, redirect/compression rejection and source parsing.
When PyMuPDF is installed, hidden-text and redaction tests create and inspect
actual PDFs; otherwise those tests are explicitly skipped. Model calls, store
operations and network transports in the contract tests use test-only doubles.

Release still requires actual database migrations/RLS and revocation races,
concurrent schedule retries, consent withdrawal during a fetch, CA/TLS failures,
hostile HTTP slow-drip/body encodings, isolated parser OOM tests, and measured
local embedding/reranking/graph performance on representative private corpora.
No sub-40 ms graph retrieval, sub-20 ms verifier, no-leakage proof or superiority
over another LLM interface is claimed from this unit suite.
