# Skylee V4 — observed validation

Release record: 1 December 2026, America/New_York. Some machine logs use 2 December UTC. This document reports executed checks of the delivered source, not a production security or performance certification.

## Result

The combined Python suite completed with **542 passed, 8 skipped, 18 passing subtests and one dependency warning**, in **19.44 seconds**. This includes 236 new V4 test cases and both the existing V3.1 and new V4 single-user PostgreSQL checks. The React/TypeScript production build passed. Generated contracts contain **80 typed operations** and **39 documented HTTP paths** at application version `0.4.0`.

The entire fresh-install schema executed successfully on a new disposable **PostgreSQL 16.10** database with pgvector **0.8.1**, creating 37 schema tables/views including the audit default partition and hourly view. The V4 additive migration also applied repeatedly to the existing baseline. The V4 SQL suite prepared **28 actual application query literals** and passed **24 database assertions**. This is real PostgreSQL execution in single-user mode; it does not test network connections or concurrent sessions.

Real TenSEAL CKKS, AES-GCM, X25519, Ed25519, Shamir sharing and the threshold client ceremony ran in the verification environment. Exact proof tests executed their own rational checker, a separate standard-library verifier, exact vertex-enumeration cases and installed Z3 comparisons. Test substitutes are restricted to controlled service/database/transport boundaries in the tests; they are not production implementations.

## Evidence inventory

| Check | Observed result | Included evidence |
|---|---|---|
| Combined Python suite | 542 passed, 8 explicit infrastructure skips, 18 subtests, one warning | `docs/validation/v4/pytest.txt`, `pytest.xml` |
| Fresh complete schema | Applied to a newly created disposable PostgreSQL 16.10 database; required objects present; 37 tables/views | `docs/validation/v4/fresh-schema.json`, `fresh-schema-engine.txt`, `fresh-schema.sql` |
| Additive V4 migration | Applied successfully and repeatedly on the existing schema | `docs/validation/v4/migration-engine.txt`, `prepare-engine.txt`, `database-engine.txt` |
| Application SQL and database policies | 28 PREPARE statements; 24 real engine assertions | `tests/test_v4_database.py`, `docs/validation/v4/postgres_checks.sql`, `database-engine.txt` |
| Proof and causal algorithms | 48 test cases; real exact arithmetic, portable verifier and Z3; no focused-suite skip | `tests/test_v4_proof_causal.py`, `docs/V4_PROOF_CAUSAL.md` |
| Studio/controller integration | 21 cases including nested citations, record roles, replay, source fencing and local synthesis boundaries | `tests/test_v4_controller.py` |
| Cryptographic protocols | 65 cases including actual CKKS and full client threshold ceremony | `tests/test_v4_crypto.py`, `docs/V4_CRYPTO.md` |
| Binary and connector operations | 70 cases in the combined run; actual bounded file readers, schema validation, pinned transport fixtures and expiry fencing | `tests/test_v4_connectors_binary.py`, `docs/V4_CONNECTORS_BINARY.md` |
| Canary, utility, multilingual and divergence | 22 cases exercising real transforms/statistics and policy paths | `tests/test_v4_frontier.py` |
| Independent focused review | Nine additional regression cases; four medium findings corrected | `tests/test_v4_review.py`, `docs/V4_REVIEW.md` |
| Python syntax | 97 backend/script/sandbox/test files parsed; compilation passed | `docs/validation/v4/contracts.json`, `source_checks.json` |
| Selected static diagnostics | Ruff F821/F822/F823/E9 passed | `docs/validation/v4/source_checks.json` |
| Unfinished implementation markers | No TODO, NotImplementedError, IMPLEMENT_ME or PLACEHOLDER matches in implementation paths | `docs/validation/v4/source_checks.json` |
| Generated contracts | 80 operation schemas, 39 HTTP paths, app 0.4.0 | `docs/operation_catalog.json`, `docs/openapi.json`, `docs/validation/v4/contracts.json` |
| Frontend build | TypeScript + Vite passed; 34 modules; JS 234.13 kB / gzip 73.20 kB; CSS 31.27 kB / gzip 7.22 kB | `docs/validation/v4/frontend_build.txt` |
| Dependency inventory | 169 locked CPU Python components, two optional crypto components and 74 npm components; 245 total | `backend/requirements.lock`, `requirements-crypto.lock`, `frontend/package-lock.json`, `docs/dependency_sbom.cdx.json` |

Focused counts are included in the combined total and must not be added again. Earlier guides retain their authoring-run totals where explicitly labeled. The V3.1 historical record is preserved in `docs/V31_VALIDATION.md`; V3 and V2 records remain historical evidence. The source manifest and release checksums identify the delivered files.

The AnyIO pytest plugin reported a `CallSpec2` alias deprecation for pytest 10. npm reported an environment-level proxy-configuration deprecation. No test failure or frontend build failure remained in the final combined run. The recorded build output contains the actual asset names and sizes.

## What was exercised

### Real database engine

The V4 engine test extracts query literals from the current `frontier_state.py` and `service.py` and submits them to PostgreSQL PREPARE. This caught a genuine ambiguous numeric parameter inference during implementation; threshold registration now explicitly casts its stored epoch parameters to bigint.

The SQL assertions execute restricted-role grants, replay uniqueness, owner-bound foreign keys, tenant RLS visibility/write denial, vault revision increments, immutable bindings, early-release rejection, terminal-state protection, expired-policy retirement, consent-revision retirement and crypto/general claim separation. Synthetic records are rolled back. These checks test the actual migration, triggers and role behavior, not a string match on SQL source.

The complete schema was separately expanded from its ordered source includes and applied to a new disposable database. The existing restricted application/worker roles were already provisioned in the test cluster. The exported `docs/schema_complete.sql` retains the fresh-install semantics; its fingerprint is recorded in `fresh-schema.json`. It is not the V3.1 upgrade script.

The additional existing V3.1 engine case rechecks thirteen descriptor-query assertions. No PostgreSQL network listener was used. Real multi-client lock contention, connection authentication, asyncpg codecs, connection-pool reset, concurrent leases and cross-host failures remain unexecuted.

### Mathematics and proof reuse

The source-bound proof suite checks non-vacuous entailment, strict-negation boundaries, equality directions, counterexamples, malformed or tampered certificates, bounded arithmetic, exact source offsets/hashes, secret-field and opaque-record rejection, and source withdrawal. Forty seeded two-dimensional cases are checked against independent exact vertex enumeration. Sixty-four generated rational cases are compared with Z3 negation checks. The portable verifier runs with Python isolated mode and does not import the application or solver.

Causal tests exercise exact abduction/action/prediction, a confounded example distinguishing intervention from conditioning, mediator interventions, common-random-number paired worlds, exact model means, time/graph validation, noise support, missing observations, numerical limits and deterministic replay before synthesis.

Controller checks verify full proof/model context, required computation references, valid nested source citations, no silent mandatory-context truncation, local-only generation, correct optional consent and denial after source/lease changes. They use controlled LLM/database fixtures to force cases; they do not measure local model formalization quality.

### Cryptography and bounded inspection

The crypto cases execute real installed TenSEAL with the fixed 384-dimension profile, public-context rejection of secret material, signed cohort/member/contribution binding, fixed aggregate behavior, expiry checks and native limits. The threshold ceremony uses actual AES-GCM, X25519/HKDF, Ed25519 and two independent 128-bit Shamir sharings; tests cover all valid two-of-three quorums and bad/mismatched/replayed/expired inputs. Client CLI round trips were executed. This is protocol implementation evidence, not hostile-client cryptanalysis, an FHE security proof or an enclave test.

Static inspection fixtures include actual generated ELF/PE byte structures, PCAP/PCAPNG variants and main-file SQLite snapshots created by a real test SQLite database. The production SQLite reader itself does not execute SQL. The suite tests truncated/malformed bounds, schema compilation, secret handling, DNS pinning, cancellation/backpressure and approval expiry with controlled transport fixtures. No real remote vendor, Ghidra, tshark or isolated broker was used in these tests.

### Review findings fixed

The independent focused review reproduced and verified corrections for four material paths:

1. Translations/expanded queries could preserve original markers while inventing new URLs or citations; all newly introduced protected literals are now rejected.
2. Utility profiles could expire during dependent reads or publication; expiry now binds intermediate rechecks and the final publication deadline.
3. Threshold time was sampled before a row-lock wait; authoritative time is now sampled after locking, checked in SQL and propagated to publication.
4. Connector/analyzer approvals could expire after a remote response but before result publication; the original approval deadline now fences publication as well.

The separate integration review corrected acceptance of valid nested proof citations and verified that completed Workbench tasks export/use their actual result. Frontend task replay, idempotency key renewal and preservation of unsaved input while visiting Permissions were corrected. Frontend compilation passed after those changes; real browser interaction was not exercised.

## Unexecuted gates and limitations

The eight final skips are seven tests requiring explicit disposable PostgreSQL owner/app/worker TCP DSNs, and one test requiring an explicitly enabled Docker+gVisor execution host. The two configured single-user engine tests ran. Without their explicit environment variables, they become additional skips on another machine; without optional crypto dependencies, crypto-dependent checks may also skip.

Docker is unavailable in this authoring environment. No full Compose deployment, container image build, browser-driven end-to-end test, Redis/object-storage outage drill, actual OCR/ASR/reranker loading, local language-model inference, production OIDC, cloud KMS, live cloud provider call, Ghidra/tshark execution, GPU training/serving or blue/green cutover was run.

No latency, throughput, retrieval-quality, translation-fidelity, model-calibration or consumer-product superiority benchmark was performed. Source restrictions and tests do not prove a remote GET has no side effects, a third-party provider deleted data, a watermark survives rewriting, a user-supplied SCM describes reality, or a reviewed formal encoding captures every real obligation.

The dependency inventory is CycloneDX 1.6-shaped resolved-lock metadata. Its generator validates exact Python pins/hashes and npm integrity fields; it is not an installation, SBOM completeness, license or vulnerability attestation. The unchanged CPU lock was resolved and dry-run checked during V3.1; it was not rebuilt into a full Docker image here. The optional crypto libraries were installed and exercised in the verification environment. Base images, system packages, tool binaries and model weights need separate deployment qualification.

The CI workflow now installs the optional crypto lock and runs generated V4 SQL checks against its disposable networked database. That remote workflow has not been executed from this workspace. Its configuration is not a claimed CI result.

## Reproduction

From the extracted repository, for the supported CPython 3.12 Linux x86_64 verification environment:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-test.txt
pip install --require-hashes --no-deps -r requirements-crypto.lock
PYTHONPATH=backend pytest -q -ra
python -m compileall -q backend scripts infra/sandbox tests
PYTHONPATH=backend python scripts/export_contracts.py
python scripts/dependency_inventory.py
cd frontend
npm ci --ignore-scripts
npm run build
```

The actual engine checks additionally need `SKYLEE_V31_SINGLE_USER_POSTGRES`, `SKYLEE_V31_SINGLE_USER_DATA` and a disposable `SKYLEE_V31_SINGLE_USER_DATABASE` ending in `_test`. Never run two single-user processes on the same cluster concurrently. `SKYLEE_V4_ENGINE_REPORT` selects the raw engine-output report path. Use the repository CI setup or the existing V3.1 database validation guide to provision the isolated engine/roles; never point these fixtures at a production database.

For a real deployed stack, use [V4_DEPLOYMENT.md](docs/V4_DEPLOYMENT.md), including the sovereign, document/model and intelligence smoke tests. Enable CKKS, connectors and analyzers only after their stated operator and isolation prerequisites have been met. Production rollout still requires the gates above and the project's agent contract.
