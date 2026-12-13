# V6 numerical intelligence: codecs, survival, graphs, conjectures and automata

These five families implement twelve durable operations. Every workflow uses the existing owner-scoped encrypted task store, exact source quotations, source and consent revalidation, and publication fencing. There is no external inference, shared private corpus, live competitor probing, or executable source code in these modules. Numerical computation runs in bounded worker threads; database publication remains on the existing transactional path.

## Contracts and integration

Submit `operation`, `payload` and a fresh `idempotency_key` to `POST /v1/sovereign/tasks`. The generated operation catalog contains the exact Pydantic schemas. Poll the task, then retrieve its resulting record through the ordinary owner-authorized record API. Quotations use the returned server-side `payload_sha256`, an exact JSON pointer to a string, a Unicode-code-point `start`, and a nonempty exact substring. A citation proves that a span was present in the authorized source; it does not prove that the owner's mathematical interpretation is correct.

| Operation | Purpose | Consent | Main result kind |
|---|---|---|---|
| `dialect.fit` | Fit a bounded reusable phrase dictionary on selected text | `memory` | `dialect.dictionary` |
| `dialect.encode` | Encode new text using that frozen dictionary; optionally measure the actual local tokenizer | `memory` | `dialect.packet` |
| `dialect.decode` | Verify the frozen source bindings and reconstruct exact UTF-8 text | `memory` | `dialect.decoded` |
| `dialect.ast_pack` | Hash-cons repeated total-arithmetic subexpressions into a DAG | `memory` | `dialect.ast` |
| `survival.fit` | Fit dated right-censored lifetimes with KM and Weibull methods | `memory` | `survival.fit` |
| `survival.forecast` | Compute conditional event probabilities at explicit horizons | `memory` | `survival.forecast` |
| `spectral.analyze` | Compute weighted graph spectra, resistance leverage and Hodge flows | `memory` | `spectral.analysis` |
| `conjecture.search` | Search a restricted arithmetic grammar using training examples only | `simulation` | `conjecture.search` |
| `conjecture.check` | Falsify a frozen candidate against newly supplied independent samples | `simulation` | `conjecture.check` |
| `automata.learn` | Learn a deterministic finite-state hypothesis from labeled observations | `simulation` | `automata.model` |
| `automata.check` | Compare two finite languages by product traversal | `simulation` | `automata.comparison` |
| `automata.predict` | Run explicitly supplied traces against a learned hypothesis | `simulation` | `automata.predictions` |

Checked Intelligence Studio adapters accept `dialect.dictionary`, `dialect.packet`, `dialect.ast`, both survival kinds, `spectral.analysis`, both conjecture kinds, `automata.model` and `automata.comparison`. Each adapter reopens the source records and recomputes the complete result before returning its compact summary. Packets, AST internals, covariance matrices and full automata are excluded from summaries where they do not aid interpretation. Event definitions, units, graph assumptions and numerical search bounds remain available. Decoded plaintext and batch prediction records are ordinary owner artifacts; they are not separate checked computation adapters.

The limits below apply together with the shared 128-source-read, 2 MiB decrypted-source and 256 KiB replay-record bounds. Reusing several spans from one authorized source is supported. Independently maximizing every schema dimension may exceed a shared budget; such requests fail explicitly.

## 1. Frozen private dialect

`dialect.fit` reuses V5's byte-accounted finite dictionary search. It generates bounded literal phrase candidates, then greedily accepts only additions that decrease the complete binary archive, including dictionary overhead. The dictionary is frozen before `dialect.encode` sees new passages. Encoding therefore measures reuse on new input, rather than quietly refitting on the evaluation data.

The binary encoding has explicit literal/reference opcodes, canonical integers and bounded UTF-8 expansion. Dictionary terms are escaped literals, not regular expressions or recursively expandable macros. Literal text containing marker-like strings cannot become a reference. The packet includes its dictionary and SHA-256 commitments to the archive and each original document. The decoder checks the complete source-bound reconstruction before creating a decoded record.

The report includes raw UTF-8 bytes, binary codec bytes, dictionary bytes, base64-JSON transport bytes, and the complete readable JSON wire size. Savings may be negative. The readable wire contains `dictionary` and typed `literal`/`reference` streams. The cost always includes the dictionary; an unspecified pre-shared dictionary is not assumed.

When `measure_local_tokenizer=true`, Skylee invokes the loaded local embedding tokenizer with no truncation or special tokens and counts both the original JSON and the full dictionary wire. The tokenizer's serialized vocabulary/normalizer/configuration is hashed, excluding inactive runtime padding/truncation state. Replay fails if that tokenizer revision changes. This measurement requires the real locally provisioned tokenizer and is labeled as that tokenizer's count. It is not the token count of a frontier generative model, nor evidence that any generative model understands the dictionary.

`dialect.ast_pack` handles a separate case: repeated arithmetic structure. The existing restricted expression parser admits declared variables, bounded constants, `+`, `-`, `*`, `/`, fixed integer powers, `min`, `max` and `abs`. Interval arithmetic rejects any expression potentially undefined anywhere in its declared input box. Hash-consing stores a repeated subtree once. DAG references must point backward, so cycles cannot be encoded; expansion is checked before materializing any large tree. Reconstruction is exact for the normalized arithmetic AST, not for its original whitespace or source spelling. The original source quotation remains in the record.

**Limits:** sixteen passages; a 64 KiB training text budget inherited from V5; 32 KiB new encoded text; sixteen dictionary entries; sixteen arithmetic expressions; eight variables; 256 distinct DAG nodes; at most 96 expanded nodes per expression. These encodings do not provide encryption, anti-scraping protection, a learned VQ-VAE language, a semantic-optimality proof, or a guaranteed compression ratio. VQ-VAE's learned discrete representations are a different research mechanism and do not establish lossless arbitrary-text compression.[1]

## 2. Obsolescence survival

Each source quotation is a complete JSON lifetime observation:

```json
{"item":"api_revision_2024_01","started_at":"2024-01-01T00:00:00Z","ended_at":"2025-02-01T00:00:00Z","obsolete":true}
```

`obsolete=false` means right-censored at `ended_at`, not known to remain valid forever. An item appears once. Both timestamps require time zones; end must follow start, and no end may exceed the request's `as_of`. The user supplies and approves the cohort definition, obsolescence event definition, and independent-censoring assumptions. JSON duplicate keys, non-finite numbers, duplicate item identities and future observations are rejected.

The Kaplan-Meier estimator is

\[
\widehat S(t)=\prod_{t_j\le t}\left(1-\frac{d_j}{n_j}\right).
\]

At tied event/censoring times, the event uses the full pre-censoring risk set. The report provides the complete step table, median when identified, and asymptotic log-log Greenwood intervals. Boundary intervals at survival zero or one are explicitly labeled degenerate, not finite-sample certainty. The unobserved tail is not identified nonparametrically.

For the Weibull model, Skylee uses the right-censored likelihood

\[
L(k,\lambda)=\prod_i f(t_i;k,\lambda)^{\delta_i}S(t_i;k,\lambda)^{1-\delta_i},
\qquad S(t)=e^{-(t/\lambda)^k}.
\]

Scale is profiled analytically, and a monotone shape-score root is solved by bounded bisection. The admitted shape interval is `[0.05, 20]`. Fewer than three observed events, no interior optimum, unbounded scale, singular information, or poor conditioning produce an explicit unavailable fit. The code does not silently return a boundary estimate as an identified model. Parameter intervals use observed information on log scale/log shape and state their asymptotic scope. Small samples and heavy censoring can still bias the estimates.

For current age `a` and future horizon `h`, the conditional event probability is

\[
1-\exp\left(-\left[(a+h)/\lambda\right]^k+\left[a/\lambda\right]^k\right).
\]

Its interval uses the delta method on the log cumulative-hazard increment. Forecasts extending beyond the observed follow-up are flagged individually. They retain cohort/event definitions, cutoff, fit parameters and censoring assumptions in checked synthesis context. They do not infer future statutory amendments, announce exact API retirement dates, or automatically migrate code.

**Limits:** four through 128 lifetimes; one second through one hundred years per lifetime; twelve distinct forecast horizons; 32 KiB lifetime evidence. A future cohort, changed event definition, informative censoring or a non-Weibull population can invalidate the forecast. The NIST reference dataset independently verifies the likelihood implementation: ten failures plus ten censored observations at 500 produce shape `1.7207972608`, scale `606.5275580`, and log likelihood `−75.1346182`.[2]

## 3. Spectral influence and Hodge decomposition

Vertices and edges carry exact evidence spans. Each undirected pair appears once, with an explicit orientation, positive weight and signed measured flow. Positive flow means the target exceeds the source under the user's declared measurement. A measurement may represent comparative preference, dependency pressure or another reviewed quantity; the software does not infer what it means from job titles or document rhetoric.

For incidence matrix `B`, weights `W` and pairwise flow `f`, the engine forms

\[
L=B^TWB,\qquad p=L^+B^TWf,\qquad f_{\mathrm{grad}}=Bp.
\]

The weighted least-squares projection gives zero-mean component potentials. Disconnected components have separate gauges and cannot be ranked against one another. The cyclic residual is decomposed using the triangle clique complex. With triangle boundary operator `C`, the curl subspace is the image of `W⁻¹Cᵀ`; the remaining residual is harmonic. Triangle cycles and longer non-filled cycles therefore remain distinguishable.[3]

Every report checks weighted energy reconstruction, pairwise orthogonality and the resistance-leverage identity. Edge leverage is

\[
\ell_e=w_e\,b_e^T L^+ b_e,\qquad \sum_e\ell_e=|V|-\#\mathrm{components}.
\]

The report includes edge resistance, leverage, true graph-bridge status, node degrees/potentials, cycle-space dimensions, spectra, gradient/curl/harmonic flows and numerical residuals. A tree carries only gradient flow; a triangular circulation is curl; an unfilled square circulation is harmonic. These are tested against finite mathematical oracles, including random positive-weight graphs.

**Limits:** 48 vertices, 96 edges, 512 triangles, 32 KiB evidence, positive weights between `1e-4` and `1e4`. Numerically unresolved Laplacian rank fails explicitly. Structural sensitivity can suggest which dependencies deserve review. It is not evidence that an individual controls a company, harbors hidden intentions, or causes 80% of an outcome.

## 4. Conjecture search and falsification

The search uses source-bound numerical observations such as:

```json
{"x":4,"target":16}
```

Each observation has a sample and group identity. Training and heldout groups must be disjoint, source slots cannot be reused, and duplicate input coordinates across the entire data set are rejected. Values must fit declared variable bounds. The target unit and variable units are retained; dimensional correctness is explicitly not automatically established.

The finite grammar starts with declared variables and bounded constants. Each round expands the training-ranked beam with selected arithmetic operators, then checks syntax, AST size and interval totality before evaluating training data. Ranking uses normalized training MSE plus an explicit AST-size penalty. Heldout target values do not affect candidate generation, pruning, ordering, stopping or selection. Only the frozen training winner is evaluated on the heldout set.

The returned candidate includes its exact expression/AST, attempt count, rejected candidate count, search budget, training and heldout errors, tolerance-defined counterexamples, and one of `not_falsified_on_supplied_samples` or `falsified_on_supplied_samples`. Neither label proves a universal theorem. `conjecture.check` requires new sample/group identities and input coordinates, runs the frozen candidate on those measurements, and returns concrete residuals without rewriting the expression.

**Limits:** four variables, eight constants, five allowed operator classes, four search rounds, beam width 24, 2,048 attempted candidates, 31 AST nodes per candidate, 48 training and 24 heldout observations. Follow-up falsification admits 48 new observations. The implementation is bounded symbolic regression, not an executed FunSearch island-model/LLM experiment or PySR deployment. FunSearch's evaluator-centered methodology motivates separating search from verification; its published scientific results are not Skylee results.[4]

## 5. Passive automata learning

Observations are complete source-bound JSON traces:

```json
{"symbols":["request","retry","success"],"accepted":true}
```

Both accepted and rejected examples are required. Duplicate or conflicting labels for the same word are rejected. The algorithm builds a prefix tree, then uses deterministic red/blue state merging. Each tentative union recursively merges same-symbol successor states, rejects conflicting observed labels, and replays every training trace before accepting the merge. A completed rejecting sink and partition refinement produce a minimal representation of the resulting hypothesis language. This does not establish a smallest model of the unknown real system.

The merge budget is visible. A budget-exhausted hypothesis remains consistent with the observations and reports that search stopped early. Unseen words can be accepted or rejected by this learned hypothesis; neither result establishes what an actual external system would do.

`automata.check` runs breadth-first product exploration over equal alphabets. A mismatch returns the shortest distinguishing symbol sequence and both acceptance values. Exhausting the reachable product proves equality of the two finite languages. Hitting the product-state budget returns `equivalent=null`, never a false equality assertion. `automata.predict` returns the complete finite state path for each explicitly selected trace.

**Limits:** eight symbols, 64 observed traces, 24 symbols per training trace, 128 prefix-tree states, 1,024 merge attempts and 16,384 product states. Prediction accepts sixteen source-bound traces of at most 256 symbols. There is no network oracle, endpoint discovery, credential use, pricing-page scraping, active L* membership query or inferred competitor P&L. Passive state merging is an established family of finite-state learning methods; Skylee's implementation is self-contained and does not wrap AALpy or LearnLib.[5]

## Validation and operational scope

The focused suite is `tests/test_v6_numeric.py`. It executes the real algorithms and uses explicit fixtures only for storage, consent and local tokenizer I/O. It covers NIST parameter/log-likelihood values and a finite-difference covariance oracle, event/censor ties, graph energy/projection invariants, deterministic DFA language witnesses, a learned parity automaton, lossless Unicode reconstruction, AST expansion attacks, training/heldout separation, numerical bounds, result mutation, source withdrawal during computation, cross-owner access and denied consent. Root-level release validation separately exercises actual database roles, the registered worker/controller paths and the frontend build.

No speed, compression, predictive accuracy, model-comprehension or production robustness advantage over another LLM product has been measured by this suite. The new modules make the quantities and limits inspectable so representative workload evaluation can establish those results later.

## Primary references

1. van den Oord, Vinyals and Kavukcuoglu, *Neural Discrete Representation Learning*: https://arxiv.org/abs/1711.00937 . The research concerns learned discrete latent representations, not a universal lossless shorthand understood by an unrelated LLM.
2. NIST/SEMATECH e-Handbook, *A Weibull maximum likelihood estimation example*: https://www.itl.nist.gov/div898/handbook/apr/section4/apr413.htm . Also *Maximum likelihood estimation*: https://www.itl.nist.gov/div898/handbook/apr/section4/apr412.htm . The published censored example provides independent numerical regression values.
3. Jiang, Lim, Yao and Ye, *Statistical ranking and combinatorial Hodge theory*: https://arxiv.org/abs/0811.1067 . The graph decomposition separates globally consistent gradient flow, local curl and harmonic inconsistency.
4. Romera-Paredes et al., *Mathematical discoveries from program search with large language models*, Nature: https://www.nature.com/articles/s41586-023-06924-6 . Evaluated program search is distinct from an LLM merely asserting that it discovered a law.
5. LearnLib's passive DFA implementation documentation: https://learnlib.de/learnlib/maven-site/latest/apidocs/de.learnlib.algorithm.rpni/de/learnlib/algorithm/rpni/BlueFringeMDLDFA.html . Passive state merging starts from observed examples and uses consistency or scoring decisions; it is not live black-box probing.
