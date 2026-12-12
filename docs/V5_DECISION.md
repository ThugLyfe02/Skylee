# V5: finite verification and decision engines

These five modules implement fourteen local operations. They compute consequences of **explicit, reviewed finite models**. They do not infer hidden personality, certify natural-language interpretations, discover current law, transmit questions, run auctions, move funds or deploy contracts.

They use the existing encrypted task/Store layer and source publication barriers. No additional numerical package, model weights, external endpoint, interpreter, compiler or database table is required by these modules. Registry, controller and release migrations remain responsibilities of the integrated release.

## Operation contracts and checked result kinds

| Operation | Consent | Result record |
|---|---|---|
| `transition.define` | `simulation` | `transition.model` |
| `transition.check` | `simulation` | `transition.check` |
| `transition.differential` | `simulation` | `transition.differential` |
| `belief.define` | `simulation` | `belief.model` |
| `belief.update` | `simulation` | `belief.posterior` |
| `belief.plan` | `simulation` | `belief.plan` |
| `belief.design` | `simulation` | `belief.design` |
| `interrogation.rank` | `simulation` | `interrogation.ranking` |
| `interrogation.update` | `simulation` | `interrogation.posterior` |
| `mechanism.vcg` | `simulation` | `mechanism.vcg` |
| `mechanism.check_incentives` | `simulation` | `mechanism.incentives` |
| `mechanism.escrow_spec` | `simulation` | `mechanism.escrow` |
| `jurisdiction.define` | `memory` | `jurisdiction.model` |
| `jurisdiction.evaluate` | `memory` | `jurisdiction.evaluation` |

Submit through the ordinary sovereign task API. Definition and direct mechanism requests contain exact source `Quote` objects, explicit assumptions, `owner_approved: true`, and a review note. A quote binds an owned source UUID, payload SHA-256, JSON pointer, character offset and exact text. A subsequent operation supplies the returned definition's `record_id` as `model_id` and **its `payload_sha256`** as `model_sha256`. Each change to the approved model creates a new digest; a similar title is insufficient.

Source readers enforce owner/tenant ancestry and descriptor byte budgets before content reads. Opaque cryptographic records and excluded secret fields cannot become evidence. Definitions retain their quoted sources as parents; calculations retain their definitions and additional observation/answer/fact sources. Checks establish the source span, not the truth of a premise or the correctness of its interpretation.

Each module exports `analysis_context(ctx, record_id)` for its checked result kinds. It reauthorizes current sources, parses the stored typed request, recomputes the mathematical result, and requires exact structured equality with the stored result. It returns complete models, assumptions, request, result, source bindings and explicit scope. A generic excerpt does not acquire this authority. The controller must retain the normal source/consent/lease/cancellation/deadline publication fence and reject mandatory context that does not fit.

Checked records are capped at **256 KiB of canonical plaintext JSON**, leaving envelope-expansion room under the shared evidence reader's 512-KiB admission cap. The shared reader's source-count and aggregate limits still apply. An oversized record fails before creation; it is not truncated. These modules use bounded CPU work in `asyncio.to_thread`; cancellation does not magically kill a Python thread, so the inner numerical procedures also have finite counts, arithmetic bounds and time budgets.

## 1. Finite transition verification

[`transition_systems.py`](../backend/skylee/sovereign/transition_systems.py) accepts a deterministic labeled state graph: at most 128 states, 512 transitions, 64 propositions, eight initial states and 32 invariants. A state records its proposition set and terminal flag. One `(source, action)` has one successor; terminal states have no outgoing transitions. Descriptions and interpretations remain untrusted text and are never executed.

An invariant specifies an optional `when_all` antecedent and required/forbidden facts. `transition.check` has two modes:

- **Exhaustive:** explores reachable `(state, depth, goal-seen)` combinations up to the requested horizon, at most 64 transitions. This merging preserves the supported safety and bounded-eventuality properties. A failed invariant, nonterminal deadlock or unmet `eventually_any` obligation produces an executable step trace. `reachable_safety_complete` is true only if exhaustive exploration covered every outgoing edge of every visited state.
- **Coverage-guided:** bounded seeded walks prefer the least visited outgoing edges. Edge counts, seed and strategy are reported. A witnessed failure is a valid model counterexample; no failure found is not an exhaustive pass. This mode never reports complete reachable safety.

Bounded eventuality means a selected goal must have occurred by the stated horizon or a prematurely terminated path. It does not prove unbounded fairness or eventual completion. Up to sixteen counterexamples are returned with an explicit count of additional distinct failure locations. A trace retains every state/transition/action step; repeated state descriptions are available in the full model.

`transition.differential` explores pairs of approved states under the same action labels and reports the first observed proposition, terminal-state or enabled-action disagreement. The caller selects initial states and a shared proposition projection. It compares those model traces, not arbitrary program behavior or legal equivalence. A depth-bound result is labeled accordingly.

## 2. Declared beliefs, planning and honest information design

[`belief_design.py`](../backend/skylee/sovereign/belief_design.py) accepts two to eight states, one to five actions, one to five observations, a complete prior, action-conditioned transition/observation tables, and receiver/sender utility tables. Probabilities must sum **exactly** to one. Utilities and probabilities are rational strings; numeric floats, expression source, infinity and NaN are not accepted. Intermediate arithmetic is bounded to 2,048 bits; input magnitudes are at most one billion.

The model assumes a finite Markov state and an observation conditioned on the next state and selected action. Missing state, action or observation probabilities are errors rather than implicit zeros. An optional request `prior` is an explicit owner-supplied override, retained in the result; it is not inferred from behavior or silently linked to another session.

For `belief.update`, the computation is:

\[
\bar b(s')=\sum_s b(s)T(s'\mid s,a),\qquad
b'(s')=\frac{\bar b(s')O(o\mid s',a)}{\sum_x\bar b(x)O(o\mid x,a)}.
\]

Observed input requires an owner-confirmed exact source quote. A zero-probability observation fails with no fabricated posterior. Confirmation binds what the owner asserted; it does not prove a sensor or person was accurate.

`belief.plan` performs finite-horizon Bellman planning at the supplied belief for one to four stages. Utility is earned for the current state/action, followed by transition and observation; discounting is explicit. It reports exact root action values, the selected action, root observation branches and their continuation values. It enumerates belief branches, caches repeated belief/horizon pairs, and enforces an operation/time budget. The reported optimum covers this finite model/horizon and prior, not an infinite-horizon problem or every possible real-world state.

`belief.design` optimizes a disclosed signal kernel in a **finite probability grid**. It enumerates all row-stochastic signal distributions on the requested denominator, subject to a 20,000-policy ceiling and the numerical-work budget. The receiver chooses its exact best declared action after each signal with a fixed lexicographic tie rule. The objective is the declared sender utility. The winner is reconstructed to verify:

- Every conditional signal distribution sums to one.
- The probability-weighted posterior mixture equals the prior exactly—Bayes plausibility.
- The chosen receiver action has nonnegative obedience margins against every declared alternative.

The caller must confirm truthful reporting of realized signals and disclosure of the receiver model. The full chosen kernel, posteriors and utilities are returned. `exact_grid_optimum` never means a continuous-channel optimum, guaranteed persuasion, or an observed human's actual preferences. No messages are generated or sent.

## 3. Expected information gain and value of questions

[`interrogation.py`](../backend/skylee/sovereign/interrogation.py) ranks up to 24 explicitly modeled questions, each with two to six answers, a likelihood distribution for every declared state, a cost, and a stated likelihood assumption. The base is an approved belief model; additional source-bound evidence covers the question design.

All answer outcomes are enumerated. Bayesian posteriors and decision utilities use exact rational arithmetic. Expected information gain retains its exact symbolic terms:

\[
I(S;A)=\sum_{s,a}p(s)p(a\mid s)
\log\frac{p(a\mid s)}{p(a)}.
\]

Logs are evaluated using 60-digit `Decimal`; EIG ordering uses 40 decimal places and exposes numerical ties. This is finite exhaustive expectation, **not exact transcendental comparison**. No Monte Carlo estimate is substituted.

The decision criterion is separately computed:

\[
\operatorname{netVOI}(Q)=
\sum_a p(a)\max_d E[u(d,S)\mid a]
-\max_d E[u(d,S)]-\operatorname{cost}(Q).
\]

High information gain and high net decision value can select different questions. The response shows both. `interrogation.update` binds a reported answer to a checked ranking digest and exact evidence, reruns that ranking, and publishes the corresponding posterior. Impossible/unknown answers fail. A later request can explicitly use that posterior; the system does not silently profile or interrogate another person.

## 4. Finite VCG and symbolic escrow

[`mechanism_design.py`](../backend/skylee/sovereign/mechanism_design.py) solves a finite XOR-bundle allocation: at most six items and six bidders, at most one awarded bundle per bidder, with no overlapping items. All feasible bundle combinations are enumerated, subject to a 50,000-combination bound and the shared numerical budget. No greedy fallback is labeled optimal.

For selected allocation \(x^*\), bidder \(i\)'s payment is the Clarke pivot externality:

\[
p_i=\max_{x}\sum_{j\ne i}v_j(x)
-\sum_{j\ne i}v_j(x^*).
\]

The response includes the without-bidder optimizing allocation, other-bidder welfare and exact payment reconstruction for every bidder. Empty allocation is available. Values are nonnegative, private and quasi-linear in this declared model; budgets, externalities, identity changes and collusion are outside it.

`mechanism.check_incentives` evaluates at most 512 complete profiles over supplied finite type domains and every unilateral misreport within those domains. It records maximum positive regret, counterexamples and exact coverage counts. Unlisted bundles have value zero. A successful finite check is not a theorem about arbitrary types, collusion or real-world honesty. Bids remain internal plaintext inside the authorized computation; there is no FHE auction, MPC or auction transmission.

`mechanism.escrow_spec` produces a finite symbolic state graph with explicit buyer/seller/arbitrator roles and an unrolled integer clock. Funding, delivery and acceptance deadlines restrict enabled transitions. Every state's buyer/seller/escrow balances are reconstructed exactly and sum to the initial amount; terminal escrow balance is zero. The generated graph undergoes complete reachable safety checking. Disputes still require an external arbitrator event; fairness, real clock integrity, delivery and identity are not proved. It creates no Solidity, chain transaction, wallet or custody service.

## 5. Dated jurisdiction rule evaluation

[`jurisdiction.py`](../backend/skylee/sovereign/jurisdiction.py) implements a **finite ground** rule language, not arbitrary Prolog or full Datalog. It accepts at most 64 named propositions and 128 rules. Every rule carries exact source indices, an interpretation and an effective interval. The reviewed model records a jurisdiction, declared coverage interval and owner-supplied source-review date. Case facts need dated validity, owner confirmation and exact evidence.

Rules can derive explicit true or false assertions. Conditions can require such an assertion or, only for a proposition expressly marked closed-world, test its absence. Signed propositions are stratified: an absence dependency must be strictly lower than its conclusion. Cycles through negation are rejected; positive cycles terminate through finite least-fixed-point iteration. There are no functions, new symbol generation, imports, filesystem access or executable strings.

Evaluation uses the requested `as_of` date, not an assumed current legal state. Rule/fact effective starts are inclusive and ends exclusive; the model's declared coverage endpoints are inclusive. Outside that coverage the result is unknown. A jurisdiction mismatch fails. Each query returns supporting derivation steps, source indices, lower-stratum absence bases and any conflicting-assertion dependency.

Both true and false support yields `conflict`; neither yields `unknown`. A contradiction does not prove unrelated propositions. Open-world absence is not converted into falsehood. These are conditional derivations in the supplied rule set; legal truth, currentness, completeness and applicability remain unverified. This engine must not authorize platform access or legal action.

## Executed verification and limits

Run the focused suite from the repository root:

```sh
PYTHONPATH=backend pytest -q tests/test_v5_decision.py
python -m ruff check backend/skylee/sovereign/{transition_systems,belief_design,interrogation,mechanism_design,jurisdiction}.py tests/test_v5_decision.py --select F,E9
```

The suite compares production algorithms with independently formulated oracles: complete policy-tree trajectory sums, item-to-bidder assignments, explicit action-sequence paths, entropy differences and brute-force stable-model reduct enumeration. It also checks a known exact-grid information-design optimum, Bayes mixture/obedience, zero-probability observations, incentive-grid coverage, symbolic escrow conservation/deadline guards, negative-cycle rejection, dated conflicts/unknowns, source ownership and pre-read bounds, withdrawal, all fourteen operation paths, deterministic replay, altered stored results and output capacity.

Store, owner and consent I/O in these tests are controlled fixtures. Numerical computation and operation handlers are real. The suite makes no external model/service calls and does not establish production database locking, deployed lifecycle enforcement, empirical calibration, inference quality or latency SLOs. The integrated release separately records its exact executed pass counts and infrastructure skips.

## Primary references

- [Biere, Cimatti, Clarke, Strichman and Zhu: Bounded Model Checking](https://www.cs.cmu.edu/~emc/papers/Papers%20In%20Refereed%20Journals/Bounded%20Model%20Checking.pdf). Relevant to the distinction between bounded traces and broader verification. This implementation performs explicit finite enumeration, not a SAT encoding.
- [Cassandra: Basics of Solving POMDPs](https://www.pomdp.org/tutorial/pomdp-solving.html) and [finite-horizon value-iteration example](https://www.pomdp.org/tutorial/pomdp-vi-example.html). The implementation computes only the requested prior's bounded policy branches.
- [Kamenica and Gentzkow: Bayesian Persuasion](https://web.stanford.edu/~gentzkow/research/BayesianPersuasion.pdf). The implementation adopts disclosed finite signal kernels and Bayes plausibility, and claims optimality only over its enumerated grid.
- [Loredo: Bayesian Experimental Design](https://hosting.astro.cornell.edu/~loredo/bayes/scma3.pdf). Finite expected information and decision utility are separate objectives here.
- [Pass and Shi: Mechanism Design and Auctions](https://www.cs.cornell.edu/~rafael/networks-html/chapter10.html). Provides the finite quasi-linear setting and VCG/Clarke payment construction; deployment-specific strategic assumptions are not inferred by the code.
- [Soufflé: Datalog semantics](https://souffle-lang.org/docs/datalog/) and [language reference](https://souffle-lang.org/datalog-language). The shipped language is narrower: finite ground signed propositions, stratified absence and no functors/code execution.
- [Python 3.12 Decimal](https://docs.python.org/3.12/library/decimal.html). Used for explicit high-precision logarithms, rather than labeling floating-point entropy an exact rational result.
