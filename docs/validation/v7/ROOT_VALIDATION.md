# Skylee V7 — actual increment validation

- 81 focused V7 tests passed (see `docs/validation/v7/pytest-focused.txt`). These execute the numerical algorithms, real Ed25519 signatures, PCM analysis, finite state checks, and the actual reasoning DAG with explicit test model transport. Source storage/consent I/O in the replay test is explicitly substituted; real database authorization is not exercised by these tests.
- 159 selected tests passed with one explicit deselection of a Google ADC test requiring `google.auth` (`pytest-selected-available.txt`). The first selected run had 159 passes and one dependency failure (`pytest-selected.txt`).
- Full-suite collection attempt failed on 23 test modules because `asyncpg` is unavailable (`full-collection.txt`). The complete V6 regression suite was NOT rerun. Package installation was attempted but the index supplied no asyncpg distribution.
- Python source compilation passed. 14 TypeScript/TSX source files syntax-transpiled with zero reported syntax errors; this is not a dependency-aware type check or Vite build.
- 11 new operation schemas generated directly from Pydantic, catalog now contains 202 entries and 43 replay-family identifiers. Existing affected contract enums/metadata were updated; full FastAPI schema generation remains to be executed in the complete runtime.
- No database migration in this increment. PostgreSQL/Redis/MinIO, live model inference, browser, Docker, GPU and external integrations were not run. Prior V6 reports are historical and preserved under docs/validation/v6.

The release does not claim live-model accuracy improvements, production readiness or execution of untested integrations.
