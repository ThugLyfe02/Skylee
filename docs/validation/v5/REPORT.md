# Skylee V5 — observed validation

Release record: **1 December 2026, America/New_York**. Machine logs may use their local or UTC offset. This is an executed source-validation record, not a production security, model-quality or performance certification.

## Final result

The final combined Python suite completed with **872 passed, 1 skipped, 18 passing subtests and one dependency warning**, in **21.06 seconds**. It includes **323 new V5 test cases**, the inherited suites, seven actual role-separated PostgreSQL network integration tests and the V3.1/V4/V5 single-user PostgreSQL checks. There were no failing tests.

The React/TypeScript production build passed. The generated contracts contain **141 typed operations** and **39 documented HTTP paths** at application version **0.5.0**. Python syntax was checked across **131 source/script/test files**, and the full-source Ruff F/E9 check passed. The fixed artifact runtime's SHA-256 matches the parent console CSP.

## Actual PostgreSQL execution

The verification environment used **PostgreSQL 16.10** with **pgvector 0.8.1**. The full fresh-install schema executed successfully and produced **43 tables/views** in the `skylee` schema. The original dedicated fresh-schema run is preserved, and the final verification driver created two more disposable clusters, initialized them through actual PostgreSQL connections, applied the current complete schema and removed them after the suite.

The V5 additive schemas were reapplied twice during the test. The V5 SQL suite prepared **18 actual parameterized application statements** and passed **41 database assertions** covering role grants, tenant isolation, owner foreign keys, privacy limits and immutable identities, duplicate dispatch suppression, receipt commitments/sequences, market revisions/deadlines and source/consent retirement. The inherited V4 engine suite passed 24 assertions and V3.1 passed 13 descriptor checks.

The seven network integration tests used separate owner, application and worker connection pools. They exercised actual database roles and transaction scoping, audit write restrictions, encrypted owner/parent isolation, consent revision fencing, staged visibility and job leases, lineage retirement, and competing queue claims with one winner. These are targeted integration tests; they are not a sustained load, failover, availability or all-ledger contention qualification.

`scripts/verify_local_postgres.py` makes this setup reproducible without Docker when a local PostgreSQL installation includes pgvector. It uses temporary loopback-only test clusters and local trust authentication exclusively for the test run. The schema is initialized in normal server mode before standalone tests, avoiding reserved bootstrap relation OIDs that would invalidate representative RLS testing. It neither reads nor mutates a retained deployment.

## Evidence inventory

| Check | Observed result | Included evidence |
|---|---|---|
| Combined Python suite | 872 passed, one explicit infrastructure skip, 18 subtests, one warning | `docs/validation/v5/pytest.txt`, `pytest.xml` |
| Fresh complete schema | PostgreSQL 16.10 / pgvector 0.8.1; 43 tables/views | `docs/validation/v5/fresh-schema-engine.txt`, `fresh-schema.sql`, `postgres-setup.txt` |
| Actual role-separated network tests | All seven passed; three distinct pools and real concurrent queue claims | `tests/test_postgres_integration.py`, `docs/validation/v5/network-postgres.txt`, `pytest.xml` |
| Additive V5 migration and queries | Repeat application, 18 PREPARE statements, 41 actual SQL assertions | `tests/test_v5_database.py`, `docs/validation/v5/database-engine.txt`, `postgres_checks.sql` |
| Inherited engine checks | V4: 24 assertions; V3.1: 13 descriptor checks | `docs/validation/v5/v4-engine.txt`, `v31-engine.txt` |
| Finite decision methods | 92 V5 cases | `tests/test_v5_decision.py` |
| Geometry, archives, relations, tensor and detectors | 66 V5 cases | `tests/test_v5_geometry_memory.py` |
| Assurance, private statistics and external intents | 34 V5 cases | `tests/test_v5_assurance.py` |
| Artifacts, trajectories, tournaments, goals and workflow review | 41 V5 cases | `tests/test_v5_workflow_review.py` |
| LMSR numerical and state review | 37 V5 cases | `tests/test_v5_market_review.py` |
| Controller and numerical summary integration | 37 controller cases and 15 summary cases | `tests/test_v5_controller.py`, `test_v5_summary_review.py` |
| Frontend type check and production bundle | Passed; Vite built 36 modules | `docs/validation/v5/frontend-build.txt` |
| Python source/static checks | 131 parsed files; Ruff F/E9 passed | `docs/validation/v5/source_checks.json`, `ruff.txt` |
| Artifact script/CSP integrity | Exact runtime hash match | `scripts/sync_artifact_csp.py`, `docs/validation/v5/source_checks.json` |
| Generated contracts | 141 operations, 39 HTTP paths, version 0.5.0 | `docs/operation_catalog.json`, `docs/openapi.json` |
| Dependency inventory | 245 resolved components | `docs/dependency_sbom.cdx.json`; inventory of lockfiles, not an installed-runtime or vulnerability attestation |

The V4 release's separate observation record is retained at `docs/validation/v4/REPORT.md`. Older reports describe the older source and must not be substituted for the V5 run.

## What the tests actually compute

The numerical tests run actual Fraction arithmetic, finite transition exploration, rational belief/information calculations, exact transport and witness checks, reversible archive reconstruction, NumPy TT-SVD and dense comparisons, negative-selection/conformal fitting, MAP-Elites numeric search, and virtual-credit market calculations. Market review includes 100 independent high-precision cost comparisons and a 500-trade conservation/loss-bound sequence. Geometry includes 50 independent transport comparisons and 35 exhaustive relational-witness comparisons.

The artifact tests execute the actual fixed JavaScript runtime in Node, evaluate arithmetic and seeded simulations, and validate ZIP/CRC/XML structures for office exports. They test HTML escaping and the absence of arbitrary evaluator paths. **Node execution does not verify browser CSP enforcement or iframe isolation.** Those remain real-browser deployment checks.

Cryptography tests execute actual AES-GCM and the inherited Ed25519, X25519, Shamir and TenSEAL CKKS paths where applicable. The V4 CKKS tests retain their single-custodian threat model. Mathematical replay validates computations under the approved input model; it does not certify factual truth, legal completeness, causal identification or prediction calibration.

Controlled test fixtures replace external model, service and some SQL transport I/O only. The production implementations use real routers, parsers, encryption, databases and enrolled transport. Fixtures are labeled and are not presented as live-provider, remote-worker, payment or cloud-account execution.

## Explicit skip and unexecuted infrastructure

The sole skipped test is `RealGvisorTests.test_network_and_host_access_denied_and_artifact_captured`. It requires an explicitly enabled dedicated Docker/gVisor execution host, which is unavailable here.

The following were not executed or qualified in this environment:

- The complete Docker Compose stack, Redis/MinIO/Ollama integration and the four live-stack smoke scripts.
- Real-browser authentication, interaction, CSP/iframe enforcement and downloaded artifact UX.
- Production SSO/hardware MFA, cloud KMS/SSE-KMS, credential rotation, cloud-provider calls or vendor ZDR account settings.
- A paid external bounty dispatch, remote provider work, live secret delivery or live receipt reconciliation.
- GPU training/serving, LoRA promotion, confidential enclaves, network-oblivious execution or private-model performance.
- HA failover, backup restoration, sustained adversarial load, latency SLOs and a representative benchmark against another LLM product.

The emitted warning is an installed AnyIO pytest plugin's use of the deprecated `CallSpec2` name. It did not fail verification. The frontend build also emits an environment-level npm proxy-configuration notice recorded in its log.

## Reproduce

With a Python 3.12 environment containing the shipped verification dependencies and a local PostgreSQL/pgvector installation:

```sh
pip install -r requirements-test.txt
pip install --require-hashes --no-deps -r requirements-crypto.lock
python scripts/verify_local_postgres.py --pg-bin "$(pg_config --bindir)"
python scripts/sync_artifact_csp.py --check
python -m compileall -q backend scripts infra/sandbox tests
```

The local PostgreSQL driver creates fresh isolated clusters, exercises the entire suite, writes reports and stops its server. Its temporary trust authentication is not a production configuration. Tests using real Docker/gVisor remain opt-in on a dedicated execution host.

For a normal unit-only run, use `PYTHONPATH=backend pytest -q`. Without explicit database integration configuration, its infrastructure tests will skip and its counts will differ from this report. Build the console with `npm ci --ignore-scripts` followed by `npm run build` from `frontend`.

Follow [V5_DEPLOYMENT.md](docs/V5_DEPLOYMENT.md) for fresh startup, the additive V4 migration and actual live-stack smoke commands. Passing this validation is evidence for the shipped bounded implementation; production admission still requires that deployment's remaining gates.
