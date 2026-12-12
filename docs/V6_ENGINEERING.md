# V6 engineering evidence and simulation workflows

This release implements eleven operations in five owner-scoped families. They run in the existing encrypted durable workflow engine, with current tenant/owner authorization, exact source digests, source-lineage retention and consent publication fences. CPU parsing/search runs off the async event loop. No operation in these families performs an outbound request, purchases anything, files an application, delivers a document or executes uploaded infrastructure.

## Operation contracts

| Family | Operations | Consent | Durable record kinds | Checked Intelligence Studio result |
|---|---|---|---|---|
| Controlled challenge documents | `probe.prepare`, `probe.inspect` | `simulation` | `probe.preparation`, `probe.inspection` | None; issued artifacts and direct observation records remain inspectable |
| Prior-art review packets | `prior_art.define`, `prior_art.matrix`, `prior_art.draft` | `memory` | `prior_art.corpus`, `prior_art.matrix`, `prior_art.draft` | Matrix and draft replay |
| Deterministic model simulation | `chaos.define`, `chaos.run` | `simulation` | `chaos.model`, `chaos.run` | Source and exact execution replay; concise results carry assumptions and invariant interpretations |
| Hardware/BOM inspection | `hardware.parse`, `hardware.analyze` | `memory` | `hardware.parsing`, `hardware.analysis` | Raw-file digest, complete parse and analysis replay |
| Dated structuring alternatives | `structuring.define`, `structuring.optimize` | `simulation` | `structuring.model`, `structuring.optimization` | Exact rational discrete search replay |

The generated operation catalog is the authoritative JSON request schema. Definitions use the shared `Approval` envelope: exact `sources` quotes, bounded `assumptions`, `owner_approved: true` and a meaningful `review_note`. Subsequent operations pin the definition record ID and its `payload_sha256`. This digest is the canonical payload hash returned by the operation, not a hash of the API response wrapper.

All persisted complete replay payloads must fit within 256 KiB. The shared evidence reader also caps individual source payloads, aggregate decrypted bytes and the number of sources. A computation that cannot fit fails with a capacity error. It never silently omits a required source or substitutes a digest for missing reasoning evidence.

## 1. Visible controlled challenge documents

`probe.prepare` compiles an owner-authorized exercise into readable text and a genuine DOCX package. Each question names a source index and the support the reviewer requests. A random UUID identifies the issued copy. A conspicuous notice identifies the controlled exercise, explains the copy identifier and states that the document contains no network callback. The package contains only escaped text, a fixed content-type declaration and an internal document relationship. It contains no macro, remote relationship, pixel, script, hidden clause or altered financial figure.

The preparation stays in `prepared_for_owner_review`; no sender exists in this module. `probe.inspect` receives an exact authorized source quote containing an observed document. It replays the issued text, verifies its content commitment, then counts exact identifier occurrences and checks whether the entire observed span equals the prepared document.

**Interpretation:** a matching copy identifier can be removed, copied or forged. It does not identify who disclosed a document, establish a person's intent or prove deception. The identifier is not a digital signature. V4's separately implemented signed recipient-canary workflow remains available when signed marker authentication is needed. This new family adds structured source-grounded challenge questions and an explicitly controlled exercise artifact, not a covert surveillance path.

Bounds: twelve questions, sixteen source quotes, 200-character title, 1,200-character purpose, and bounded recipient reference. XML control characters and surrogate code points are rejected. Ordinary angle brackets, ampersands and user text are escaped correctly.

## 2. Prior-art claim review and drafting

`prior_art.define` stores a reviewed corpus containing:

- A declared comparison cutoff date.
- Up to 24 explicit claim elements, each tied to a source index.
- Up to twelve claims with acyclic single-parent dependencies.
- Up to twelve publication references with reviewed public HTTPS locators, publication dates and source indices.

The URLs are provenance metadata. The service does not fetch them or treat user-supplied dates as independently authenticated. Private user sources are never searched across owners. Original invention statements may be private owner sources; comparative references must be explicitly marked as public by the owner.

`prior_art.matrix` accepts up to 144 distinct element/reference mappings. Each mapping has an exact quote from the named reference, a reviewer rationale and a status: reviewed support, reviewed contradiction or unclear. Unmapped elements remain unreviewed. A dependent claim inherits every ancestor element. The matrix preserves separate reference columns, cutoff eligibility, complete reviewed element coverage in each reference, and elements with no reviewed prior support. Combining support from two publications never becomes a single-reference coverage result.

`prior_art.draft` orders the selected claims topologically and compiles only the supplied preambles and element language into a numbered review packet. Dependent claims must include their parents. It returns a reproducible content hash. That hash is not an external timestamp, defensive publication, filing date or patent right.

**Interpretation:** source-quote verification establishes that the quoted words occur in the pinned source. It does not establish legal relevance, enabling disclosure, inherency, arrangement of elements, eligibility as prior art, novelty, nonobviousness, validity or infringement. A gap in the supplied corpus is a research gap. It is not a patentability finding. The USPTO's actual anticipation analysis has substantive conditions beyond an element-presence matrix.[1]

## 3. Deterministic distributed-model chaos simulation

`chaos.define` encodes a finite explicit system of up to eight machines. Each machine has at most eight bounded integer variables and eight event handlers. Variables declare durability. Handlers contain guards, simultaneous local assignments and up to four emitted messages. The arithmetic language allows declared names, integer literals, addition, subtraction, multiplication, min/max and absolute value. It forbids arbitrary Python, calls, object access, division, floating-point literals, powers, shell, network and system APIs.

Messages run on a virtual tick clock. SHA-256 of the declared seed and event identity determines tie ordering and fault selection, independent of Python's randomized process hash. Machine crash/recovery events precede message delivery at the same tick. A crash resets only declared volatile variables; messages delivered to a crashed target are lost. Local writes are atomic and simultaneous. Emission values read the same pre-transition snapshot as guards and writes, so expression evaluation order cannot silently change the model.

`chaos.run` compares a no-fault baseline and requested fault schedule for every seed. Supported faults are packet loss, duplicate delivery, bounded delay, crash and recovery. Probability selection is a declared basis-point draw for each original delivered network event; duplicate/delayed events do not recursively reapply the same network schedule. Matching faults apply in lexical ID order. When duplicate and drop both match, the duplicated event survives dropping the original. This convention is recorded in every result.

The simulator checks invariants initially, after each event and at the final observation horizon. It also checks declared terminal conditions. State-bound violations emit the attempted update without corrupting the retained last valid state. Results include the exact event trace, trace hash, seed, event/handler coverage, pending count, final states, invariant witnesses and terminal-condition failures. An event-budget or horizon cutoff never qualifies as a successful complete run.

Bounds: eight seeds; sixteen faults; 10,000 virtual ticks; at most 256 processed events per execution; 1,024 queued events; one million for literal/state/message magnitudes and one trillion for arithmetic intermediates. Complete trace persistence is additionally limited by the 256 KiB replay budget. Intelligence Studio receives checked summaries and invariant meanings; the full trace remains in the owner record.

**Interpretation:** this is deterministic simulation of a declared model, not a microVM clone of uploaded production code. TigerBeetle's VOPR, for comparison, runs its actual production engine through simulated clock/network/disk boundaries.[2] These operations do not run TigerBeetle, eBPF, QEMU, Terraform, BGP attacks or a deployment. A counterexample identifies a flaw in the supplied model. A passing finite seed set does not prove all schedules safe. Fixes are reviewed model revisions and can be tested with identical seeds; nothing hot-patches production.

## 4. Hardware and supply-chain inspection

`hardware.parse` verifies the owner-authorized file bytes against their committed SHA-256 before and after reading. The supported inputs are:

| Format | Actual implementation | Limit and exclusions |
|---|---|---|
| `bom_csv` | Strict UTF-8 CSV, explicit parts, quantity, suppliers, countries, lead times, rational unit costs and assembly dependencies | 512 rows; 200 parts; unique part/supplier rows; ambiguous quantities/dependencies rejected |
| `kicad_xml` | KiCad intermediate `<export>` XML, component references/value/footprint and net-to-pin hyperedges | 200 parts, 256 nets, 1,000 pins, 10,000 XML elements, depth16; no DTD/entity/alternate-encoding admission |
| `stl` | Binary or ASCII triangle parser; explicit unit scaling, bounding box, area, edge incidence/orientation, degenerate faces and conditional signed-volume integral | 2 MiB input, 10,000 triangles; no STEP/CAD kernel, self-intersection test or manufacturing tolerance inference |

The BOM header is exactly:

```csv
part,quantity,supplier,country,lead_days,unit_cost,depends_on
```

The normal ingestion adapter exposes `model/stl` and `application/vnd.skylee.kicad+xml`. It produces a bounded structural JSON page for the existing local indexing pipeline. An automatically ingested STL has explicitly unknown native coordinate units: the adapter does not infer millimeters from an unannotated file. A separate `hardware.parse` request can declare the physical unit. Standard CSV ingestion remains available; `hardware.parse` applies the stricter BOM contract when selected.

`depends_on` is a semicolon-separated list of other component IDs. Each dependency is interpreted as a sequential procurement/assembly prerequisite. Multiple supplier rows for a component must agree on quantity and dependencies. Unit costs use bounded exact integer/decimal/rational strings. Country codes are supplied labels, not verified domicile or sanctions information.

KiCad electrical nets remain electrical incidence relations.[3] They never become invented material-flow, supply or causal edges. The parser returns each net's actual component/pin set, and the analysis computes electrical connected components and component net incidence.

STL supplies no authoritative physical unit or manufacturing semantics; the request declares millimeters, meters or inches. Binary length must match the facet count exactly. Coordinates must be finite. ASCII facets must match the admitted grammar and any closing solid name must agree. Area and edge-incidence computations are real. A volume is returned only when edge-incidence, orientation and nondegeneracy checks pass. The flag does not assert freedom from self-intersections or suitability for manufacture. Binary color/attribute fields are counted but not interpreted.[4]

`hardware.analyze` adds optional dated, reviewed supplier facts with exact source quotes. Expired facts do not silently fall back to an older CSV fact for the same supplier. Undated CSV supplier claims are excluded unless `use_undated_csv_supply_assertions` is explicitly enabled. Scenario blocklists for countries or suppliers remove declared routes. The engine selects the shortest declared lead time, then exact cost, then supplier ID as a deterministic tie-break. It reports single-declared-source exposure, alternatives, known extended cost and unresolved components. It computes critical paths for the declared assembly DAG. Cycles stay unresolved. Missing supply data is unknown, not free or instantaneous.

No module calls supplier inventories, computes tariffs from guessed rates, identifies counterfeit lots or certifies electrical design. The output is a replayable local evidence/contingency analysis of supplied facts.

## 5. Dated structuring Pareto search

`structuring.define` stores a finite model of explicit roles, candidate jurisdiction options, required capabilities, commodity flows, pair-specific flow-cost rules and prohibited combinations. Every option/rule/flow/exclusion carries source indices. Date ranges, cost unit and interpretations of ordinal risk and operational-substance units are required. The review date is owner metadata.

`structuring.optimize` enumerates the declared Cartesian product, up to 65,536 configurations. It filters unavailable dated options, missing capabilities and excluded combinations. Every used commodity flow requires a matching active rule for its exact source and target option. A missing rule is unknown and rejects that configuration; it never implies zero tax, automatic permission or a free transfer. Costs use exact rational arithmetic. Owner-supplied cost/risk/substance caps are applied before the engine constructs the Pareto frontier for all three minimization objectives. Equal-score configurations are retained so ties remain visible.

The result records enumeration counts, feasible counts, rejection counts by first reason, every retained assignment and its flow costs. More than 256 intermediate frontier configurations produces a capacity error with guidance to narrow the declared search, rather than silently discarding alternatives. An operation/time budget also bounds the search. The checked result can be replayed exactly from its pinned model and source quotes.

**Interpretation:** the search optimum is over the supplied finite model only. No statutory corpus, legal eligibility, treaty entitlement, transfer-pricing treatment, tax residence or substance sufficiency is inferred. Risk units are not probabilities. Choosing fewer declared substance units does not assert legal sufficiency. These are explicit owner-reviewed scenario costs and constraints for professional review.

## Validation and references

`tests/test_v6_engineering.py` contains numerical/finite oracles, real binary/text/XML/OOXML parsing, deterministic replay, ambiguous-input rejection, exact-source/hash substitution, cross-owner access and revoked-consent tests. The test storage and identity fixtures are clearly labeled I/O substitutes; real worker/database qualification is reported separately in the release validation record.

1. USPTO, [MPEP §2131: Anticipation](https://www.uspto.gov/web/offices/pac/mpep/s2131.html).
2. TigerBeetle, [Deterministic Simulation Testing / VOPR](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/internals/vopr.md).
3. KiCad, [Schematic Editor8: custom netlist and BOM formats](https://docs.kicad.org/8.0/en/eeschema/eeschema.html).
4. Library of Congress, [STL binary format description](https://www.loc.gov/preservation/digital/formats/fdd/fdd000505.shtml).
