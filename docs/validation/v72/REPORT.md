# V7.2 actual verification

- 242 selected tests passed, one Google ADC dependency-dependent test deselected. Includes 35 new cases and 207 previously selected cases. One historical test was updated to assert the exact eleven original operation names, rather than assume all future additions were V7.1 operations. No historical feature assertion removed.
- Tests execute exact allocation against exhaustive enumeration, decay, contamination ancestry and cycles, paired comparison, mutation rejection, source indices, durable module replay/tamper rejection with substituted storage, actual paired orchestration with substituted model transport, budget rejection before calls, and Ed25519 reviewer receipts including wrong key/report/identity and signature tampering.
- 14 TypeScript/TSX source files syntax-transpiled. Dependency-aware frontend build and browser execution not performed.
- Python compilation passed. Operation catalog extended by generating actual Pydantic request schemas; previous 212 entries retained unchanged. 59 replay families. HTTP OpenAPI snapshot inherited from V7.1, not regenerated.
- Full suite collection failed (23 errors; missing asyncpg, see collection log). Full FastAPI runtime registry and HTTP schema generation, live PostgreSQL/Redis, Docker, model inference, real benchmark quality, GPU and production identity not tested.
- No schema or package dependency change. Historical reports retained. No automatic production activation or improvement claim. See docs/V72_FRONTIER.md.
