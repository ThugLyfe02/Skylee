# Skylee V3 — observed validation

## Result

The combined Python suite completed with **194 passed, 8 skipped, 18 passing subtests and one dependency deprecation warning**. The React/TypeScript production build passed. The full schema, repeat V3 migration and 12 role/lineage assertions executed successfully in the real PostgreSQL 16.10 engine with pgvector 0.8.1 and pgcrypto.

This is evidence for the code paths and invariants described below. A complete networked Compose deployment, real model inference, GPU training, confidential hardware and a live Kubernetes rollout were not run in this environment. No measured superiority, universal latency target, external-deletion certificate or production certification is asserted.

## Checks performed

| Check | Observed result | Evidence |
|---|---|---|
| Combined Python suite | 194 passed; 8 explicit infrastructure skips; 18 passing subtests | `docs/validation/pytest.txt`, `docs/validation/pytest.xml` |
| Python syntax/import byte compilation | Passed for backend, scripts and sandbox source | `docs/validation/source_checks.json` |
| Undefined-name and syntax diagnostics | Ruff F821/F822/F823/E9 passed; this was not a full style/security audit | `docs/validation/source_checks.json` |
| Typed operation catalog | 49 registered operations; schemas and FastAPI OpenAPI regenerated from the actual code | `docs/operation_catalog.json`, `docs/openapi.json` |
| React/TypeScript production build | `tsc --noEmit && vite build` passed; 32 modules; JavaScript 183.89 kB / gzip 58.52 kB | `docs/validation/frontend_build.txt` |
| Fresh complete PostgreSQL schema | Passed in the actual engine | `docs/V3_DATABASE_VALIDATION.md` |
| Repeat additive V3 migration | Passed against the same disposable database | `docs/V3_DATABASE_VALIDATION.md` |
| Restricted-role database invariants | 12 assertions passed | `tests/postgres_engine_checks.sql`, `docs/validation/postgres_engine.txt` |
| CI release controller | 24 transport-contract tests passed, included in the combined count | `tests/test_release_controller.py`, `docs/V3_RELEASE.md` |

The Python warning comes from the environment's AnyIO pytest plugin importing a pytest alias scheduled for removal in pytest 10. The frontend command emitted an environment-level npm proxy-configuration deprecation notice. Neither command reported a failed build or test. Warnings are preserved in the raw reports.

## What the tests establish

The suites exercise actual cryptographic operations, exact arithmetic, proof-certificate/witness checking, deterministic simulations, PDF creation/inspection, filesystem path and artifact protections, source-dependency traversal, permission/cancellation barriers, bounded inference accounting, citation identifier validation, reviewed-answer scheduling, explicit preference collection, dataset lineage separation, software receipt verification and independent CI evidence verification.

External HTTP/model transports and selected stores are replaced with test-only doubles where isolation is necessary. Those doubles are not production fallbacks. The source connects to the configured services in production and fails explicitly when a required model/runtime is unavailable. A contract test verifies behavior under its modeled transport; it does not prove the remote service behaves identically.

The 12 actual PostgreSQL checks cover:

1. Restricted application and worker roles with superuser status off.
2. Tenant-isolated reads and rejected cross-tenant writes.
3. Application-role denial of worker job claiming.
4. Audit append permission and denial of audit rewriting.
5. Rejection of a superseded lease token by the lease predicate.
6. Source deletion under the worker role and its real database trigger.
7. Private record, attachment, conversation ancestry and memory-source traversal.
8. Recursive withdrawal of downstream shared publications across owners within one tenant.
9. Revocation of derived few-shot examples.
10. Cache invalidation.
11. Inspection-grant invalidation.
12. Cancellation and ciphertext invalidation of derived task results.

The PostgreSQL execution used single-user mode because the environment rejected socket creation. The exact setup, official source archive verification, bootstrap-OID adjustment, source fingerprints and reproduction steps are in `docs/V3_DATABASE_VALIDATION.md`. This tested the actual PostgreSQL policy/trigger engine; it did not test live client authentication, concurrent API requests, asyncpg pool behavior or a distributed queue under load.

## Explicitly unexecuted checks

Seven tests in `test_postgres_integration.py` require real owner/application/worker database connections and were skipped. One gVisor smoke test requires an explicitly enabled dedicated execution host and was skipped. They are present as opt-in tests and are not counted as passes.

The following also require their real deployment environments:

- Full Compose startup, object-store operations, Redis outages, browser interaction, end-to-end SSE and concurrent load/failover.
- Local model weight loading, end-to-end RAG quality, OCR throughput, model agreement quality and production cost/latency measurements.
- Real gVisor isolation, host/runtime cleanup during faults, mTLS provisioning and sandbox resource exhaustion.
- Nitro/SEV/TDX hardware, NSM/quote verification, KMS policy deployment and enclave lifecycle.
- Approved upstream account configuration and its actual contractual/data-retention controls.
- DPO/ORPO training, GPU activation interventions, LoRA serving, speculative decoding and independent domain benchmarks.
- Real Kubernetes rollout/rollback, admission/CNI compatibility, controller crash recovery, protected CI signing and workload state compatibility.

The shipped CI workflow initializes a disposable PostgreSQL service, applies/reapplies the schema, runs the SQL assertions and connected tests, and builds the console. That workflow has not been pushed or run on a remote CI service here.

## Reproduction

From the extracted source root:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-test.txt
PYTHONPATH=backend pytest -q -ra
python -m compileall -q backend scripts infra/sandbox
cd frontend
npm ci --ignore-scripts
npm run build
```

Use `docs/V3_RUNBOOK.md` for the full stack and migration; `docs/V3_DATABASE_VALIDATION.md` for a disposable networked database rerun; `docs/V3_EXECUTION.md` for the real sandbox; `docs/V3_LEARNING.md` for model research; and `docs/V3_RELEASE.md` for independently controlled unattended deployment.

The release archive contains a source manifest and SHA-256 checksums. They identify the delivered bytes. Checksums and software signatures establish integrity/authenticity relative to a trusted reference; they do not certify factual answers, external data deletion or the absence of undiscovered vulnerabilities.
