# V5 executable artifacts, prediction, search and markets

This guide covers the five workflow families implemented in `artifact_apps.py`, `trajectories.py`, `tournament.py`, `markets.py`/`market_state.py` and `goal_planning.py`. Their seventeen operations use the same authenticated durable task API as the other Discovery capabilities. Exact request schemas, defaults and bounds are generated in [operation_catalog.json](operation_catalog.json).

All source quotations bind an owner-authorized source ID, complete payload hash, JSON pointer, Unicode code-point offset and exact text. The worker checks those bindings before computation and again before publishing. Models and derived records are encrypted with source lineage; source withdrawal or consent changes can make a completed result unavailable for future use. No workflow below observes arbitrary desktop activity or silently draws on another owner's files.

## 1. Executable artifact compiler

`artifact.compile` accepts a title, one to twelve numeric inputs, one to sixteen ordered outputs, explicit assumptions and one to sixteen exact source quotations. Owner approval and `artifact_execution` consent are required. Each input declares its range, initial value, unit, distribution and interpretation. An output can depend on inputs or earlier outputs, never a later output or hidden state.

The compiler accepts a deliberately restricted arithmetic language: numeric literals, declared names, addition, subtraction, multiplication, division, bounded integer powers, `abs`, `min` and `max`. It converts Python's parsed AST into data and interprets that data. It never invokes `eval`, `exec`, arbitrary imports, attribute access or user-supplied functions. Expressions are limited to 500 characters, 96 AST nodes and depth twelve. Integer powers are limited to -8 through 8. Finite magnitude checks reject huge integer literals before conversion to floating point.

Before emitting an artifact, interval arithmetic checks every formula over the **entire declared input box**. A denominator whose interval contains zero, a negative power that can reach zero, or a possible range overflow rejects the model. This admission is conservative: a safe expression whose variables are correlated can still be rejected because interval arithmetic does not establish those correlations. Units are recorded labels, not dimensional-analysis proofs.

### Interactive output

The generated HTML is an actual offline application containing:

- Range sliders, numeric controls and computed outputs.
- Fixed, uniform or explicitly clipped-normal sampling, with a deterministic seed and 100–5,000 draws.
- Output histograms, selected quantiles and source/model assumptions.
- JSON, CSV, XLSX, DOCX and Python exports, all generated locally.

The numerical runtime is a fixed JavaScript file, not a generated program. The HTML embeds only a declarative model and that runtime. It denies network access through CSP, escapes embedded data and pins the runtime with a SHA-256 CSP hash. The console verifies the artifact's length and hash before displaying it inside an iframe with `allow-scripts allow-downloads`, without `allow-same-origin`. Downloads are deliberate user actions. Browser restrictions are part of the deployment boundary and must be exercised in the actual target browser before production use.

`artifact.evaluate` reopens the source-bound model and evaluates an approved in-range scenario. `artifact.export` returns actual bytes, MIME types, sizes and SHA-256 hashes. CSV cells are protected against spreadsheet formula injection. OOXML exports use minimal valid package structures with XML 1.0 character validation. The exported Python interpreter consumes base64-encoded JSON data and the same restricted operators; it does not execute submitted Python code.

The seeded sampler supports reproducible sensitivity analysis. Its output is conditional on the selected ranges, distributions and formulas; it is not an empirical probability forecast. No Pyodide, DuckDB-Wasm, arbitrary web-app deployment or external application hosting is supplied by this compiler.

## 2. Project trajectories and precomputed drafts

`trajectory.fit` consumes owner-reviewed, source-linked project events. It supports two to sixteen milestone labels, at most 32 projects and 256 events, a timezone-aware observation cutoff, terminal states and explicit priors. Events must advance in time; a terminal state ends its project; an exact evidence span cannot represent multiple events. The final uncompleted interval contributes right-censored exposure through the observation cutoff.

For state i, destination probabilities use a Dirichlet update:

    P(j | i) = (count(i,j) + pseudocount) / (exits(i) + pseudocount × (number_of_states - 1))

The waiting-time rate has a Gamma posterior whose shape adds observed exits and whose rate adds observed exposure. `trajectory.predict` conditions on surviving the already elapsed time. Its posterior-predictive survival probability at remaining duration t is:

    S(t | elapsed) = ((beta + elapsed) / (beta + elapsed + t)) ** alpha

The response includes next-destination probabilities, within-horizon probabilities and remaining-time quantiles. A beam search returns at most eight paths to depth three. Path weights describe the embedded milestone chain; they do not claim the entire path completes within the requested time horizon.

The model assumes stationary, conditionally independent project histories, exponential holding times and destination independence from holding time. It reports that it is uncalibrated. It does not train a neural ODE or Hawkes process and does not infer a reliable event schedule from an arbitrary PDF.

### Exact-context staging

`trajectory.stage` requires both `memory` and `precompute` consent, exact current context, owner-approved templates, a minimum next-milestone probability, and a currently enrolled **local provider with an exact model revision**. It can stage at most three drafts, each bounded to 768 output tokens. Draft expiry is between one minute and one day. The staging record binds context, sources, prediction and provider revision.

`trajectory.materialize` checks that the owner has reached the named milestone, that the context hash and provider revision still match, and that the draft has not expired. It returns the staged draft without another inference call. It does not publish, file, sign, email or certify the draft. A model-generated legal or financial draft remains unverified until the relevant downstream review is performed.

## 3. Quality-diversity tournament

`tournament.define` creates an explicit numeric policy-search problem: at most eight tunable parameters, eight environment variables, eight nonnegative constraints and one or two behavior descriptors. Objectives use the restricted arithmetic compiler. The objective can aggregate mean or worst-case scenario performance. Each descriptor has a declared interval and two to sixteen bins.

Training scenarios number two to 24; holdout scenarios number two to sixteen. Their group labels, evidence spans, source records and complete numeric environments must be disjoint. These checks prevent literal reuse, but cannot prove that two real-world samples are statistically independent. The caller must justify the split.

`tournament.search` evaluates two to fifty candidates per generation for one to five generations. A seeded generator initializes policies, then blends and mutates parent parameters selected from a frozen archive for that generation. An archive cell keeps the best feasible candidate according to **training** objective. Holdout data enters only after selection, when every resulting elite is evaluated against the declared holdout threshold and constraints. The report includes attempted and distinct candidates, infeasible cases, grid coverage, history and elite results. Passing a holdout threshold does not activate any production policy.

This is a bounded implementation of the [MAP-Elites quality-diversity method](https://arxiv.org/abs/1504.04909). It evolves numeric parameter sets, not fifty independent professional minds or hidden reasoning traces. A maximum 50 × 5 search means at most 250 candidate evaluations before per-elite holdout checks, not 250 model calls. `tournament.review` separately adds two bounded local critiques of selected elites. The critiques do not change the objective, rerun selection or turn a failed holdout gate into a pass.

## 4. Virtual-credit epistemic markets

`market.open` records an owner-approved claim, two to eight mutually identified outcomes, a resolution rule, a closing time and up to sixteen declared forecasters. Each forecaster has a virtual-credit budget. Closing time must be between one minute and one year ahead. Source bindings and `memory` consent are mandatory.

The automated market maker uses the [logarithmic market scoring rule](https://mason.gmu.edu/~rhanson/mktscore.pdf):

    C(q) = b × log(sum(exp(q_i / b)))
    price_i = exp(q_i / b) / sum(exp(q_j / b))

Evaluation subtracts the largest exponent for numerical stability. Incremental cost is computed using `log1p` and `expm1`. Every purchase is limited to four liquidity units. Accounts and positions use integer microcredits; each trade costs the upward-rounded continuous amount plus one explicit guard microcredit, with a minimum charge of one. This prevents subprecision purchases from becoming free. The request also binds maximum spend, exact revision, one source quotation and a normalized forecast vector.

`market.trade` supports at most 500 trades. It checks available balance and slippage. `market.resolve` permits one owner-reviewed resolution after close and pays only virtual credits. It calculates a multiclass Brier score for each forecaster's **last submitted forecast**. `market.report` exposes current odds, accounts, exposure and resolution evidence. These odds are not automatically calibrated probabilities. A single scored claim is not a calibration study, and this implementation does not automatically recruit agents or redistribute compute budgets.

### Transactional state

Market balances and positions reside in an AES-GCM envelope bound to tenant, owner, market and purpose. The row also holds the definition hash, original consent revision, current state hash, latest result record and monotonic revision. Publication acquires the database row lock, reloads the current state, replays the proposed transition, checks the clock after acquiring the lock, and performs a compare-and-swap update. Database triggers independently reject skipped/repeated revisions, changing policy identity, late trades, early or repeated resolution, and attempts to reopen a terminal market.

A report admitted into Intelligence Studio must still match the current market revision and state hash at publication. If another trade changes it, the owner must obtain a fresh report. `discovery_maintenance()` retires the encrypted mutable state after source retirement or withdrawal of its original consent. Hash commitments and immutable transition receipts survive that retirement; they do not retain readable account content.

## 5. Private goal hypotheses

`goal.define` accepts a reviewed finite transition model, explicit candidate goals, priors, per-action rewards, choice-noise/rationality assumptions and a horizon. The implementation permits at most sixteen states, 64 transitions, eight goals and a horizon of twelve. A finite-horizon Bellman recurrence computes goal-conditioned optimal Q values. A Boltzmann choice model supplies the action likelihood for each candidate goal.

`goal.infer` updates those hypotheses using source-bound owner-confirmed observations. Episodes must begin at step zero, be contiguous prefixes, respect the declared transition support and chronological order, and avoid future timestamps or duplicate evidence spans. Likelihoods and posterior normalization operate in log space to avoid underflow. The result includes the assumptions, goal posterior, implied action distribution and observation trace.

The [Bayesian inverse-planning literature](https://projects.csail.mit.edu/publications/abstracts/abstracts07/clbaker/clbaker.html) motivates this model. It does not establish that the supplied candidate goals cover a person's actual motivation, that choices are perfectly rational, or that a high posterior discovers hidden intent. `goal.confirm` records the owner's confirmation of a hypothesis. It does not authorize any action, connector, file mutation or communication.

## 6. Use with Intelligence Studio

Eligible completed results expose **Use in Intelligence Studio**. The controller accepts up to four checked computational records, confirms the declared family and stored kind before decrypting, revalidates current source lineage and processing permissions, and calls the relevant replay adapter. For the five families in this guide, the adapter supplies the complete relevant model, request, result, assumptions and source bindings. Other numerical adapters can provide verified summaries rather than full dense representations.

Each selected computational record must appear as a valid citation in the local synthesis. There is one bounded citation repair attempt. Mandatory context is either retained or rejected for insufficient capacity; it is not silently truncated. Source citations and computational receipts identify provenance and checked calculations, not a blanket guarantee that the model's final prose is entailed by them.

## 7. Executable verification

The release contains real mathematical and lifecycle regression tests, including independent numerical witnesses, actual JavaScript execution through Node, byte-valid OOXML exports, encryption-context checks and PostgreSQL state-machine assertions. [VALIDATION.md](../VALIDATION.md) records the actual observed run and its infrastructure skips.

For a running local stack, `scripts/smoke_discovery.py` obtains actual source IDs and hashes, queues artifact and goal operations through the worker, checks output arithmetic and posterior ordering, checks idempotency and rejects another owner's reads. It uploads only its declared synthetic source, cleans up that source and restores any consent scopes it enabled. It makes no inference or external bounty call. Follow [V5_DEPLOYMENT.md](V5_DEPLOYMENT.md) to create the two disposable identities it requires.
