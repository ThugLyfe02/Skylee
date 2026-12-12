# V5 capability and implementation matrix

The release contains executable bounded implementations for the twenty requested families. The third column states the applicable boundary, including major proposed mechanisms that are not shipped. All record-based inputs remain owner-scoped; there is no implicit cross-tenant training or inspection.

| # | Family and implemented method | Material boundary | Operations |
|---|---|---|---|
| 1 | Poincare projection/distance; exact rational graph transport with primal/dual verification; Ollivier snapshot comparison | Declared/local-PCA geometry, no learned truth hierarchy, continuous Ricci-flow evolution or predictive-arbitrage claim | `geometry.embed`, `.distance`, `.curvature`, `.compare` |
| 2 | Finite state exploration, invariant counterexamples, coverage-guided traces and version comparison | Reviewed finite models and explicit bounds; no unrestricted legal compiler or TLA+/KLEE service | `transition.define`, `.check`, `.differential` |
| 3 | Rational Bayesian updates, finite-horizon belief planning and discrete information-design search | Optimum over the supplied finite/grid model; no hidden-belief certainty or guaranteed human persuasion | `belief.define`, `.update`, `.plan`, `.design` |
| 4 | Benford/digit statistics, lexical style changes, PDF structure, numeric drift and checklist omissions | Signals for investigation, not fraud attribution; PDF parser resource limits are not a hardware sandbox | `forensics.benford`, `.style_compare`, `.pdf_structure`, `.numeric_drift`, `.completeness` |
| 5 | Two-part dictionary/data coding cost, bounded abstraction selection, exact binary archive reconstruction | Concrete finite MDL objective; no shortest-program solver, universal axioms or automatic source deletion | `abstraction.compress`, `.reconstruct` |
| 6 | Exact-span redactions, private reversible mappings, source-bound shard review and local processing | Local inference only; no FF1, hardware secrecy, FHE, chaff routing or traffic-analysis guarantee | `privacy.shard_plan`, `.shard_approve`, `.shard_run` |
| 7 | Dirichlet milestone transitions, Gamma-exponential waiting times with censoring, bounded path predictions, expiring draft staging | Stationary declared model; no neural-ODE/Hawkes training or automatically verified legal artifacts | `trajectory.fit`, `.predict`, `.stage`, `.materialize` |
| 8 | Seeded MAP-Elites search, mutation/crossover, behavior cells, separate holdout checks and local adversarial review | Up to 50 numeric candidates × 5 generations; not 250 independent expert-agent calls or a global optimum | `tournament.define`, `.search`, `.review` |
| 9 | Finite expected information gain, expected decision value, question cost and rational posterior updates | Supplied prior/likelihoods/utilities; no fixed 95% uncertainty-collapse or 30 ms guarantee | `interrogation.rank`, `.update` |
| 10 | Offline HTML app, safe arithmetic AST, full-range interval admission, sliders, seeded sensitivity histogram, JSON/CSV/XLSX/DOCX/Python exports | Fixed JS runtime; no arbitrary app deployment, Pyodide or DuckDB-Wasm runtime in this release | `artifact.compile`, `.evaluate`, `.export` |
| 11 | Typed finite relational models, exact isomorphism/subgraph witnesses and budget-exhaustion reporting | Structural preservation only; no automatic semantic transfer, Topos model or Catlab service | `structural.define`, `.match` |
| 12 | Exact bounded XOR allocation, VCG/Clarke payments, finite incentive-deviation checks and escrow state specification | Supplied valuations/type grids; no funds moved, EVM deployment or universal strategy-proofness claim | `mechanism.vcg`, `.check_incentives`, `.escrow_spec` |
| 13 | TT-SVD, rank caps, reconstruction/error/storage reporting, core contractions checked against dense data | Bounded numeric tensors; no lossless infinite context, logarithmic storage guarantee or language-archive DMRG | `tensor.decompose`, `.query` |
| 14 | Normal prototypes, negative-selection detectors, disjoint calibration and heldout groups, conformal ranks, Wilson activation gate | Expiring advisory profiles; no automatic threat blocking or guaranteed detection of unseen attacks | `immune.fit`, `.activate`, `.detect` |
| 15 | Virtual-credit LMSR, integer budget/position accounting, slippage bounds, transactional revisions, single resolution and Brier scores | Declared forecasters; prices are uncalibrated; no real-money market or autonomous credit allocation | `market.open`, `.trade`, `.resolve`, `.report` |
| 16 | Fixed-public-cohort, exact-integer finite exponential histogram mechanism; binned percentile postprocessing; immutable epsilon ledger | Central curator trust and replacement adjacency; no RDP accountant, MPC, zero-knowledge, secret membership or exact private percentile | `privacy.benchmark` |
| 17 | Source-bound narrative proposals, premise/rhetoric classifications, explicit owner review and replay | Interpretation with uncertain intent; no psychological diagnosis or causal proof from rhetoric | `narrative.propose`, `.review`, `.replay` |
| 18 | Sanitized task preparation, exact owner/provider/budget approval, committed intent, pinned HTTPS, signed receipt sequencing | Only enrolled protocol endpoints; ambiguous sends stay unknown; receipts attest provider statements, not ground truth | `bounty.prepare`, `.approve`, `.dispatch`, `.receipt`, `.status` |
| 19 | Reviewed dated jurisdiction models, restricted finite rules, derivation traces, unknown/conflict reporting | Rules must be supplied and reviewed; no autonomous current-law corpus, legal conclusion or Catala/Clingo service | `jurisdiction.define`, `.evaluate` |
| 20 | Declared goals/rewards/transitions, finite Bellman Q values, log-space Bayesian choice inference and owner confirmation | Hypotheses under stated choice noise; no discovery of a person's true hidden objective or action authority | `goal.define`, `.infer`, `.confirm` |

## Integration supplied with these methods

- `/discovery` displays all twenty families and the exact server schemas.
- The task editor retains its idempotency key across an uncertain submission and polls the durable task record.
- Source binding helper uses exact code-point spans and server-returned payload hashes.
- Fifteen computational families can enter Intelligence Studio through a kind-checked replay adapter. Its mandatory context is retained or the analysis is rejected. Some numerical adapters return verified summaries; they do not send every dense vector, transport plan or tensor core to the model.
- Opaque exchange/threshold artifacts, privacy raw maps/plans/approvals and bounty approvals cannot become ordinary model evidence.
- The artifact viewer verifies its downloaded hash and opens the compiled HTML in a restricted iframe.
- Six new database tables, role grants, RLS policies, monotonic guards and source/consent-aware market retirement are included in fresh and additive schema paths.
- CI runs the new real-PostgreSQL assertions and checks the browser runtime's CSP hash. An independent live-stack smoke script is included; its presence is not an execution claim.

For exact models and algorithmic bounds, see [V5_DECISION.md](V5_DECISION.md), [V5_GEOMETRY_MEMORY.md](V5_GEOMETRY_MEMORY.md), [V5_ASSURANCE.md](V5_ASSURANCE.md), [V5_WORKFLOWS.md](V5_WORKFLOWS.md), and `operation_catalog.json`.
