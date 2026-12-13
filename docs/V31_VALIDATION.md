# Skylee V3.1 — observed validation

## Result

The final combined Python suite completed with **306 passed, 8 skipped, 18 passing subtests and one dependency warning**. This run included the actual PostgreSQL 16.10 descriptor-query test and its thirteen SQL assertions. The React/TypeScript production build passed. The generated catalog contains **50 typed operations**; FastAPI exposes **38 documented paths** at application version `0.3.1`.

The separate CPU backend dependency lock resolved successfully, passed a hash-required dry-run resolution, and contains 169 exact Python package pins. The frontend npm lock remains versioned. A 243-component CycloneDX inventory covers both resolved dependency sets. The complete Docker image and model runtime were **not** built or run here; the isolated verification environment is recorded separately.

The previous V3 record, including 194 passing tests, complete-schema execution, repeat migration and twelve SQL role/lineage assertions, is preserved in `docs/V3_VALIDATION.md` and `docs/V3_DATABASE_VALIDATION.md`. Those are historical evidence, not rebranded V3.1 results. V3.1 introduces no new DDL; schema fingerprints remain unchanged.

## Checks performed

| Check | Observed result | Evidence |
|---|---|---|
| Combined Python suite | 306 passed; 8 explicit infrastructure skips; 18 passing subtests | `docs/validation/v31/pytest.txt`, `pytest.xml` |
| Real PostgreSQL descriptor queries | Thirteen assertions passed under restricted role and tenant RLS | `docs/V31_DATABASE_VALIDATION.md`, `docs/validation/v31/postgres_combined.txt` |
| Conditional consent and independent integration review | Seventeen focused cases passed, including the engine case; included in the combined total | `tests/test_v31_review.py` |
| Native cloud protocol/authentication cases | Forty-five focused cases passed; included in the combined total | `tests/test_cloud_providers.py`, `docs/V31_PROVIDERS.md` |
| Evidence bridge | Twenty-nine focused cases passed; included in the combined total | `tests/test_evidence_bridge.py`, `docs/V31_EVIDENCE.md` |
| Learning-source withdrawal | Six focused cases passed; included in the combined total | `tests/test_v31_learning_lineage.py` |
| Python compilation | Passed for backend, scripts, sandbox and tests | `docs/validation/v31/source_checks.json` |
| Selected static diagnostics | Ruff F821/F822/F823/E9 passed; this is not a complete security/style audit | `docs/validation/v31/source_checks.json` |
| Unfinished implementation markers | No TODO, NotImplementedError, IMPLEMENT_ME or PLACEHOLDER matches in implementation source | `docs/validation/v31/source_checks.json` |
| Generated contracts | 50 operation schemas; 38 OpenAPI paths; integrated example validates | `docs/operation_catalog.json`, `docs/openapi.json`, `examples/integrated_analysis.json` |
| Frontend build | TypeScript and Vite passed; 33 modules; JS 213.81 kB / gzip 66.65 kB; CSS 26.50 kB / gzip 6.27 kB | `docs/validation/v31/frontend_build.txt` |
| CPU dependency resolution | 169 packages; exact pins and permitted distribution hashes; dry-run validation succeeded | `backend/requirements.lock`, `docs/validation/v31/dependency_lock.txt` |
| Dependency inventory | 243 resolved Python/npm components; passed the upstream CycloneDX 1.6 JSON Schema | `docs/dependency_sbom.cdx.json`, `docs/validation/v31/sbom_validation.json` |

The Python warning is from the environment's AnyIO pytest plugin using an alias deprecated for pytest 10. The npm command also reported an environment-level proxy-configuration deprecation. Neither command reported a failed test or build. Raw reports retain the warning text.

## What the V3.1 checks establish

The controller tests exercise actual exact formal solving and seeded simulation, typed policy plans, mandatory computation references, citation allowlists, one bounded repair, context admission, source/consent withdrawal and publication denial. Local model and storage substitutes exist only in isolated tests. Their answers are not production fallback output or a quality benchmark.

The independent review found a real queued-consent defect and verified the fix. Optional memory/corrections/simulation scopes are now captured before task insertion, including their exact revisions. Missing permission prevents encryption and queue writes. A previously admitted revision cannot be revived by revoking and re-enabling the scope. This review also checks metadata-only admission, parent authorization without decryption, inherited consent, and refusal to approve a candidate with withdrawn ancestry.

The real PostgreSQL test extracts the four descriptor SELECT literals from the implementation. It verifies correct encrypted lengths, owner isolation, foreign-tenant denial, file parsed-byte aggregation, current versus stale staged generations, complete-interaction filtering and attachment scope. It runs synthetic fixtures under `skylee_app` with superuser status off and row security active, then rolls back. The report includes the exact executed SQL, engine output, provenance and hashes.

The evidence tests exercise tenant/owner delegation, descriptor-first file retrieval, source version changes, stable citations, exact numeric/quoted spans, Unicode budgets, monotonic packing, consent, expired memory, current correction fingerprints, bounded decryption, untrusted-source encoding and invalid reranker output.

The learning regressions prevent queued evaluation of a withdrawn source, prevent post-judge recreation of candidates after withdrawal, preserve actual frozen intelligence references and authority labels, reject oversized reference sets, and propagate live few-shot source IDs into consumers.

Cloud tests exercise the production Router and native protocol implementations with test-owned HTTP/SDK fixtures. They include real botocore SigV4 signing, CRC-validating EventStream parsing, OAuth refresh/expiry checks, account binding, isolated AWS profiles, no MinIO credential reuse, token/finish normalization, thought suppression, bounded credential execution, first-token/total deadlines, cancellation cleanup, pre-output failover and post-output interruption. HTTP 400/403 and recognized policy-filter events are tested as terminal rather than provider-shopping triggers. No real cloud account or approved user payload was used.

## Explicit limits

Docker is not installed in this execution environment: `docker compose version` returned exit 127. Socket creation also prevented a networked PostgreSQL service, so actual SQL checks ran through a stopped disposable single-user PostgreSQL cluster. That executes the real engine and RLS rules; it does not test asyncpg network codecs, connection authentication, pool reset, concurrent transactions or distributed lease behavior.

The eight skips in the final configured run are seven connected PostgreSQL owner/app/worker integration cases and one dedicated gVisor smoke test. The new single-user engine case ran in that final suite; on another machine without its explicit opt-in configuration, it will be an additional skip rather than a claimed pass.

The following remain unexecuted deployment gates:

- Full Compose startup, actual Redis/object-store interaction and outage injection, real browser interaction, end-to-end SSE and load behavior.
- Complete backend image installation against the new CPU lock; actual Docling/OCR, embeddings, local language-model, reranker and audio weight loading.
- Live Azure/Bedrock/Vertex identity, model availability, provider account retention settings, geographic processing and inference/failover qualification.
- gVisor host isolation and fault cleanup, mTLS provisioning, hardware attestation, KMS/IAM policy deployment and enclave lifecycle.
- GPU DPO/ORPO, activation-steering evaluation, LoRA serving, speculative decoding and empirical model-quality comparisons.
- Live Kubernetes blue/green cutover/rollback, protected signing infrastructure, CNI/admission policy and real workload state compatibility.

No zero-latency guarantee, measured accuracy win, universal correctness claim, external-deletion proof or production security certification follows from this test run. Software receipts verify their signed statements relative to a trusted key; they do not make the signed statement a fact about an unrelated service.

## Reproduction

From the extracted repository:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-test.txt
PYTHONPATH=backend pytest -q -ra
python -m compileall -q backend scripts infra/sandbox tests
python scripts/dependency_inventory.py
cd frontend
npm ci --ignore-scripts
npm run build
```

Use `docs/V31_DATABASE_VALIDATION.md` for the actual single-user SQL gate and its explicit configuration. The repository CI workflow also generates the descriptor SQL and runs it through `psql` against its disposable networked database alongside the earlier SQL assertions. That remote workflow has not been run from this workspace.

Use `docs/V31_INTEGRATION.md` for the connected task and chat workflow, `docs/V31_PROVIDERS.md` for cloud enrollment, `docs/V31_DEPENDENCIES.md` for the CPU lock and component inventory, and `docs/V3_RUNBOOK.md` for runtime setup. The release manifest and SHA-256 files identify the exact delivered bytes.
