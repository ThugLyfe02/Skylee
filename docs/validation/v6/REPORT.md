# Skylee V6 — observed validation

Release record: **1 December 2026, America/New_York**. Machine logs may use their own local or UTC offset. This report describes executed source validation, not a production deployment, security certification, model-quality benchmark or performance guarantee.

## Final result

The final combined suite completed with **1,167 passed, 1 skipped, 18 passing subtests and one dependency warning**, in **24.90 seconds**, with no failures. It contains **295 new V6 cases** plus the preserved platform suites. The V5 baseline was also rerun before modification: 872 passed, one infrastructure skip and 18 subtests.

The React/TypeScript production build passed and transformed **39 modules**. The registry contains **191 typed operations**, including **50 new operations across twenty families**. Seventeen new checked replay families bring the Studio total to **32**. The HTTP schema contains **39 paths** at application version **0.6.0**; capability version is **6.0**.

Python syntax checks passed across **162 source, script and test files**. Ruff F/E9 passed over backend, scripts, tests and sandbox source. Both fixed artifact-runtime hashes match the parent CSP. The regenerated lockfile inventory contains **245 dependency components**; this is an inventory, not a vulnerability scan or installed-image attestation.

## Actual PostgreSQL qualification

The driver created two disposable loopback PostgreSQL clusters, initialized the complete current schema through real TCP connections, ran the checks with separate owner/application/worker roles and removed both clusters. The observed engine was **PostgreSQL 16.10 / pgvector 0.8.1**, with **46 tables/views** in the `skylee` schema after fresh initialization.

The V6 migration was reapplied during the test. The new engine suite prepared **8 actual parameterized application statements** and passed **43 SQL assertions** covering tenant RLS, restricted grants, owner/payer/outcome/beneficiary composite foreign keys, immutable pool identity/budget/expiry, monotonic spending, append-only journals, unique outcomes and deferred credit conservation. Missing, insufficient, excessive and unmatched entries caused transaction rollback.

Four new network-role tests used real encrypted source records and actual database transactions:

1. Explicitly published contributions, current `shared_get`, settlement, beneficiary totals and role restrictions.
2. Barrier-synchronized competing 60-credit awards against a 100-credit pool: exactly one committed.
3. Reusing the same outcome through another pool failed without creating that second pool.
4. Contribution withdrawal after preparation but before commit rejected settlement and preserved prior accounting.

Together with seven inherited network-role tests, **eleven actual database network integration tests** passed. Inherited V5 engine checks passed 41 assertions, V4 passed 24 and V3.1 passed 13 descriptor checks. These are targeted correctness/contention tests, not proof of every concurrency schedule, HA recovery or production throughput.

## Evidence inventory

All current raw evidence is under `docs/validation/v6`.

| Check | Observed result | Evidence |
|---|---|---|
| Combined Python suite | 1,167 passed; one explicit infrastructure skip; 18 subtests; one warning | `pytest.txt`, `pytest.xml` |
| Fresh complete database | PostgreSQL 16.10, pgvector 0.8.1, 46 relations | `postgres-environment.json`, `postgres-setup.txt`, `fresh-schema.sql` |
| New actual engine checks | 8 prepared statements; 43 assertions | `database-engine.txt`, `postgres_checks.sql`, `tests/test_v6_database.py` |
| Network authorization and concurrency | Eleven combined, including four V6 accounting tests | `network-postgres.txt`, `pytest.xml`, integration test source |
| Numerical algorithms | 76 V6 cases | `tests/test_v6_numeric.py` |
| Engineering workflows and parsers | 75 V6 cases | `tests/test_v6_engineering.py` |
| Experience, voice and browser runtimes | 60 V6 cases | `tests/test_v6_experience.py` |
| Control, cryptography and admission | 33 V6 cases | `tests/test_v6_control.py` |
| Independent control review | 11 V6 cases | `tests/test_v6_security_review.py` |
| Computation-to-controller integration | 35 V6 cases | `tests/test_v6_controller.py` |
| Frontend build | TypeScript and Vite passed; 39 modules | `frontend-build.txt` |
| Python/static/config wiring | 162 parsed files; Ruff F/E9 passed | `source_checks.json`, `ruff.txt` |
| Generated API contracts | 191 operations; 39 HTTP paths; version 0.6.0 | `docs/operation_catalog.json`, `docs/openapi.json` |
| Fixed artifact CSP | Both runtime digests match | `scripts/sync_artifact_csp.py`, `source_checks.json` |

The preserved V5 report remains at `docs/validation/v5/REPORT.md`; its counts describe the previous source. The current release manifest commits to the delivered source and evidence files.

## What was actually executed

### Algorithms and independent oracles

The tests execute production algorithms: exact finite Shapley arithmetic and integer allocation; literal UTF-8 reconstruction and full wire costs; restricted AST reuse; Kaplan–Meier and censored Weibull fitting; spectral/effective-resistance and Hodge decomposition; arithmetic candidate search and held-out counterexamples; passive DFA learning/minimization; finite event/state chaos; rational BOM costs and STL geometry; finite dated structuring; diagonal LQR; Beta preference posteriors; and exact-span knapsack selection.

Independent oracles include permutation Shapley values, the NIST censored Weibull example (shape approximately 1.7208 and scale approximately 606.528), known graph decompositions, scalar LQR, SciPy Beta distributions, exhaustive subset selection and an independent restart-time expectation formula. Correct calculations do not establish factual input accuracy, legal completeness, causal identification or empirical predictive performance.

### Cryptography and worker rejection

The suite uses actual X25519/HKDF/AES-GCM encryption, Ed25519 signatures and salted Merkle commitments. It rejects wrong signer/recipient/device keys, changed ciphertext/metadata, wrong audience, expiry and altered membership paths. Signed three-way return edits preserve conflicts and owner/source lineage.

Invalid credential and portable-delta signatures run through the real encrypted dispatcher and worker process logic with explicitly recorded database I/O. Both become permanent input failures, record `retryable=false`, complete the queue item and create no published output/effect. These fixture-based worker tests are separately identified from the actual network database tests.

### Browser runtime and audio boundaries

Node executes the actual spatial JavaScript with an explicit DOM/Canvas fixture, the actual TypeScript PCM encoder and the same-origin AudioWorklet. A separate Python WAV reader checks format and sample values. Cases cover downmix, ordered frames, the twelve-second sample cap, explicit stop, one terminal event, malformed framing and input bounds.

Generic WAV/MP3 ingestion and voice transcription share the enrolled-model loader. Missing or changed digests block construction. Approved I/O fixtures check local-only CPU/int8 loading and lazy iteration under the model lock. No real ASR weights, microphone or speech-accuracy test ran.

Node execution does not verify real browser CSP enforcement, audio permission behavior, resampling or export UX. The production frontend build and source review check wiring; those browser/device checks remain deployment work.

### Controller and source authorization

V6 controller tests invoke actual replay adapters and the existing synthesis orchestration with controlled model/I/O fixtures. They check accepted kinds, source and consent bindings, required citations, capacity failures and bounded computation summaries. Opaque portable ciphertext and credential-private records are denied as generic LLM evidence. These are not loaded-model quality benchmarks.

## Explicit skip and unexecuted infrastructure

The sole skipped test is `RealGvisorTests.test_network_and_host_access_denied_and_artifact_captured`, requiring an explicitly enabled dedicated Docker/gVisor host. Neither Docker nor a Redis server executable was available here.

The following were **not executed or qualified**:

- The complete Compose stack, Redis/MinIO/Ollama integration or live HTTP smoke scripts, including the new seven-operation `smoke_horizon.py`.
- Actual Redis execution/load for the admission Lua; focused tests use command-boundary fixtures.
- Browser microphone, loaded ASR accuracy, real-browser spatial/CSP/iframe behavior and permission revocation.
- Production OIDC/hardware MFA, KMS/SSE-KMS, key restoration/rotation, cloud inference or vendor ZDR enrollment.
- Paid dispatch, cloud spot procurement, live KV transfer, checkpoint migration or a physical offline appliance.
- GPU training, LoRA promotion, VQ-VAE communication, zkVM proving, TPM boot attestation or enclave deployment.
- Production latency/cost, HA/failover, full backup restoration or a benchmark against another LLM product.

The warning is AnyIO's pytest plugin using deprecated `CallSpec2`; it did not fail verification. The frontend also recorded an environment npm proxy-configuration notice without a build failure.

## Reproduce

Use Python 3.12+, Node, verification dependencies and a local PostgreSQL installation containing pgvector. Install TypeScript before pytest because the suite executes the browser encoder:

```sh
python -m pip install -r requirements-test.txt
python -m pip install --require-hashes --no-deps -r requirements-crypto.lock
npm --prefix frontend ci --ignore-scripts
python scripts/verify_local_postgres.py --pg-bin "$(pg_config --bindir)"
python scripts/sync_artifact_csp.py --check
npm --prefix frontend run build
```

The driver creates disposable clusters with loopback trust authentication only for validation; it does not use a retained deployment. Plain `PYTHONPATH=backend pytest -q` without database settings skips infrastructure cases and produces different counts. Real gVisor remains opt-in on a dedicated host.

Follow [V6_DEPLOYMENT.md](../../V6_DEPLOYMENT.md) for actual startup, ASR enrollment, the additive V5 migration, live smoke and remaining deployment qualification.
