# Observed PostgreSQL validation — V3

## Result

**The latest fresh schema, repeat V3 migration, and 12 SQL assertions passed in the real PostgreSQL 16.10 engine with pgvector 0.8.1 and pgcrypto.** No production SQL changes were needed during this validation. This was PostgreSQL single-user execution through stdin, not a substitute SQL parser or a mocked database.

The following ran successfully:

1. Full `db/schema.sql`, recursively including the audit, telemetry, intelligence and sovereign schemas.
2. A second application of `db/sovereign_schema.sql`, exercising its additive/idempotent DDL.
3. `tests/postgres_engine_checks.sql`, including actual restricted `SET ROLE skylee_app` / `skylee_worker` assertions with `is_superuser=off`.

The engine emitted this result:

```json
{
  "result": "passed",
  "engine": "PostgreSQL 16.10 on x86_64-pc-linux-gnu, compiled by gcc (Debian 14.2.0-19) 14.2.0, 64-bit",
  "vector": "0.8.1",
  "checks": [
    "actual restricted roles",
    "tenant RLS read/write",
    "app cannot claim worker jobs",
    "audit append and rewrite denial",
    "stale lease predicate",
    "worker source-deletion trigger",
    "record and interaction lineage traversal",
    "recursive shared publication withdrawal",
    "few-shot revocation",
    "cache invalidation",
    "inspection grant invalidation",
    "task result invalidation"
  ]
}
```

All SQL check fixtures were synthetic and transactionally rolled back. They tested source-file deletion flowing through records, attached interactions, thread ancestry, explicitly referenced intelligence records, downstream shared publications across owners within the same tenant, examples, cache, inspection grants and stored task results. This validates SQL traversal and grants; API-level recursive authorization still needs the connected integration suite.

## Environment and limits

The execution environment had no Docker, PostgreSQL server binaries, pg_config, or runsc. PostgreSQL 16.10 was compiled from the [official release source](https://ftp.postgresql.org/pub/source/v16.10/postgresql-16.10.tar.bz2), matching the Compose deployment's PostgreSQL 16 major. The official release SHA-256 file verified the archive:

```text
de8485f4ce9c32e3ddfeef0b7c261eed1cecb54c9bcd170e437ff454cb292b42
```

pgvector 0.8.1 was compiled from [the upstream tagged source](https://github.com/pgvector/pgvector/archive/refs/tags/v0.8.1.tar.gz), whose downloaded archive SHA-256 was:

```text
a9094dfb85ccdde3cbb295f1086d4c71a20db1d26bf1d6c39f07a7d164033eb4
```

pgcrypto was linked against the environment's OpenSSL libcrypto and zlib. No downloaded opaque installation scripts were used and nothing was installed into system paths. Runtime binaries and source archives are deliberately excluded from the project deliverable. These test versions are evidence of schema compatibility, not a recommendation to deploy an unreviewed or outdated patch level.

The environment denied socket creation with `EPERM` before a PostgreSQL client/server connection could be established. No network restrictions were bypassed. Consequently:

- The seven opt-in tests in `tests/test_postgres_integration.py` were **skipped here**.
- Client connection setup, authentication, asyncpg codecs, pooled transaction-state reset, actual concurrent queue claims and complete FastAPI/worker operations were **not validated against a running network server** here.
- Real gVisor isolation remains unexecuted in this environment; the execution suite explicitly skips that smoke test.
- SQL execution does not establish production availability, throughput, encryption-service security, or a complete application authorization guarantee.

### Single-user OID detail

PostgreSQL single-user mode can allocate new objects in the bootstrap OID range. In the first isolated database, `users` received OID 13397, below `FirstNormalObjectId` (16384); PostgreSQL intentionally excludes these bootstrap catalog OIDs from row-security processing. The initial RLS assertion correctly failed, so that run was not counted as a pass.

To obtain representative user-table behavior without modifying PostgreSQL or bypassing policy, temporary tables were allocated in the disposable cluster to advance its ordinary object counter beyond the bootstrap range. The test database was then recreated and the exact current schema reapplied. Both restricted-role RLS assertions and all recursive trigger checks passed in this fresh database. A normal postmaster deployment allocates user objects in the normal range and does not need this test-only setup.

## Reproduce on the real deployment stack

Provision an exclusively allocated disposable database named with the `_test` suffix, real `skylee_app` / `skylee_worker` restricted roles, and the pgvector/pgcrypto extensions. Use a fresh database and apply the complete schema as its owner with these commands:

```sh
psql "$SKYLEE_TEST_DB_OWNER_URL" -v ON_ERROR_STOP=1 -f db/schema.sql
psql "$SKYLEE_TEST_DB_OWNER_URL" -v ON_ERROR_STOP=1 -f db/sovereign_schema.sql
psql "$SKYLEE_TEST_DB_OWNER_URL" -v ON_ERROR_STOP=1 -f tests/postgres_engine_checks.sql
SKYLEE_RUN_DATABASE_TESTS=1 PYTHONPATH=backend python -m unittest discover -s tests -p 'test_postgres_integration.py' -v
```

The network suite additionally requires `SKYLEE_TEST_DB_APP_URL` and `SKYLEE_TEST_DB_WORKER_URL`, each using its actual restricted login role. It checks encryption through the real Store, tenant/owner/parent isolation, consent revision fencing, stale job generation and staged visibility, simultaneous claim behavior and descendant ciphertext revocation. It creates bounded synthetic audit fixtures and expects the whole disposable database to be destroyed after review. No connected-suite pass is claimed until that command actually runs successfully in your environment.

## Validated source fingerprints

These are the exact source files present when the successful run completed. Later changes require rerunning validation.

| File | SHA-256 |
|---|---|
| `db/schema.sql` | `bf0ded1c96195c4ff9ec2d92764086bd1e6d8e02f82bfae8a69db85590bd42ea` |
| `db/audit_schema.sql` | `df72274792d9ffa704e145b249bf604781ae309a1e79a704f1aa93ee820fe8a1` |
| `db/telemetry_schema.sql` | `25975c45377c641669a2952cdf6fc340b4524bdb19d475548f967218f92db560` |
| `db/intelligence_schema.sql` | `6c6dac4ed2de96094ef133dbba44abd55e48a1cd0f7f390a274a11feca641d61` |
| `db/sovereign_schema.sql` | `0043e5ac195330e35cf67b704f92918d5f700eab15f4c3e0e04ce657af6974e0` |
| `tests/postgres_engine_checks.sql` | `88240e0daecf36880bf350b62ea070e0b00b6b8de66ff368a07014ab523ca22b` |
