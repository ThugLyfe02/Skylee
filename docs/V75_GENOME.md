# V7.5 AXIOM — Institutional Intelligence Genome

Additive extension of V7.4. Ten new durable, typed operations in `backend/skylee/sovereign/axiom_genome.py`, registered through `axiom.py`. Each requires `memory` consent, explicit owner approval and 1–16 exact authorized source quotations (32 KB aggregate). The worker revalidates sources before publication; complete replay records retain source dependencies through the existing store. Intelligence Studio adapters re-run the calculations and compare canonical records. Horizon has an additional capability group and replay mappings. No new package dependency or database migration.

| Operation | Implemented algorithm | Limits |
|---|---|---|
| axiom.aletheia | Versioned assertion commitments with exact source quotation and citation binding | Inferred/disputed/unknown statuses are owner declarations; exact text is not independent truth or NLI. |
| axiom.nemesis | Deterministic scalar interval boundary cases, including just-outside adversarial cases; stable case IDs and prompts | Development-only labels, not secret holdout data or live adversarial discovery. |
| axiom.chronos | Bitemporal selection on declared effective and observation timestamps; overlapping values retained as conflicts | Current withdrawal overrides historical selection. Dates and values are declared. No automatic temporal extraction. |
| axiom.daedalus | DAG validation, mandatory ancestor closure, exact subset optimization under declared additive benefit and cost | At most 16 stages; no model calls or policy deployment. |
| axiom.metis | Exact rational expected utility, perfect information upper bound, optional finite observation channel and expected sample information value | Declared probabilities/utility units/cost; no learned calibration or live compute allocation. |
| axiom.palimpsest | Transitive invalidation layers and impact closure over supplied graph, including cycles | Advisory. Does not mutate the vault or revoke records. |
| axiom.oracle | Binary Brier score, reliability-bin summaries, chronology checks and unresolved count | Outcomes/timestamps are declared; no immutable forecast preregistration service. |
| axiom.prometheus | Exact bounded prediction error and indexed counterexamples, experiment digest | Explicit supplied numeric experiment, not automated laboratory execution or novelty verification. |
| axiom.atlas | Case/category accounting, missing prediction failures, group-macro accuracy and critical errors | Group IDs are declared, not proof of independence. Existing pinned paired model runner and encrypted custody tools retained; no new live model benchmark. |
| axiom.aegis | Compare expected path/digest manifests, report missing/changed/added paths | Offline `scripts/aegis_restore.py` separately hashes actual expected regular files without traversing symlinks; trusted manifest and quiescent restore tree required. Does not prove database recovery or absence of extra files. |

## Example workflow

Open `/horizon`, select AXIOM institutional intelligence, select a source and its exact quotation with the existing source-binding helper, fill the operation schema, explicitly approve, and submit. Use the completed task's record in Intelligence Studio. Use NEMESIS cases as development inputs for the existing benchmark tooling; do not use them as confidential evaluation evidence. For METIS, the likelihood for each possible observation must sum to 10,000 basis points across observations for every outcome. The perfect-information bound is only a screening rule; a positive net expected sample information value is conditional on the supplied observation channel.

For actual file restore checks, retain an independently trusted JSON list of `{ "path": "relative/file", "sha256": "..." }` objects. On a POSIX host run `python scripts/aegis_restore.py /path/to/restored/tree /secure/manifest.json`. Exit status 1 indicates missing, altered, unreadable or nonregular expected files. Verify manifest authenticity separately; do not run against a tree being modified. Test actual PostgreSQL restore, object store recovery, key availability and application smoke separately.

## Compatibility

All V7.4 paths preserved. Ten operation schemas appended. The earlier catalog had a stale `intelligence.analyze` computation-family enum (43 entries despite 59 implemented). It now reflects 69 registered families. The historical digest check permits only the exact prefix-preserving additive expansion at that path and still hashes all other fields. A new V7.5 manifest pins all 231 catalog entries. The full HTTP OpenAPI artifact remains inherited pending actual service import. Full runtime catalog comparison is configured in CI but cannot execute locally because service import requires asyncpg. All other 220 historical catalog records remain semantically unchanged. No data migration; deploy together only after full qualification.

## Qualification outstanding

Independent reviewer enrollment and semantic entailment, actual local-model evaluations, empirical stage credit assignment, persistent operational forecasting, autonomous DAG mutation, full Redis/PostgreSQL/Docker/browser integration, real restore drills, and live adaptive compute remain open. Never treat advisory scores as release authorization. Keep separate custody and evaluation; preserve source revocation, provider signing, cache fencing and existing policy controls.
