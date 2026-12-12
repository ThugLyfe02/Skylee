# V7.6 observed verification

- Selected regression suite: 358 passed, one inherited Google ADC case deselected. 44 new focused tests. Live VERITAS uses a test transport; composite replay substitutes source/consent/storage I/O. Actual restore fixture bytes and symlink rejection checked.
- 231 V7.5 contracts compatible: 230 unchanged, one additive Studio replay-family enum expansion; 240 current catalog entries match frozen digests. Runtime full-catalog comparison blocked by missing asyncpg.
- Python compilation passed; 14 TypeScript source files syntax-transpiled, no dependency-aware build. Full collection: 23 errors involving missing dependencies, notably asyncpg. No live model, PostgreSQL, Redis, Docker, browser or service disaster recovery qualification. No new migration or package dependency.
- Selected command: `PYTHONPATH=backend:tests pytest -q tests/test_v76_institution.py tests/test_v75_genome.py tests/test_v74_assurance.py tests/test_v73_qualification.py tests/test_v72_frontier.py tests/test_v71_hardening.py tests/test_v7_axiom.py tests/test_core.py tests/test_intelligence.py tests/test_cloud_providers.py -k 'not google_adc_refreshes_expired_tokens_and_rejects_failed_refresh'`.
- Raw logs accompany this report. Historical V7.5 test results are retained separately and not counted as additional tests.
