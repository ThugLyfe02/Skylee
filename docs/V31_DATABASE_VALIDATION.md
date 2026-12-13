# Observed independent integration review — V3.1

## Result and scope

On 2026-12-01, the independent V3.1 review suite completed with **17 passed**: sixteen application-policy tests and one real PostgreSQL engine test containing thirteen SQL assertions. The engine test ran the current `Store.describe` query literals, extracted directly from the Python method, against PostgreSQL 16.10 with pgvector 0.8.1. It did not substitute a mock SQL evaluator.

The review found and reproduced a conditional-consent admission defect. An `intelligence.analyze` request using memory, corrections, or simulation previously queued without capturing those optional scopes' consent revisions. This could allow queued work to bind to newly enabled consent after an intervening revocation. The implementation now resolves required conditional scopes before encrypting or inserting the task and persists their exact revision snapshot. The regression suite verifies admission, denial, and revoke → re-enable fencing.

Only `tests/test_v31_review.py` and this report were written by this independent review. Implementation fixes were made by the integration owner. No other concrete implementation regression was established during this pass; that finding is bounded by the checks below.

## Application checks

The sixteen application-policy cases call the real submission, consent-fence, descriptor, record-creation, and admin-review code with test-owned database and identity adapters. They establish these behaviors:

- Memory, corrections, simulation, and their combined use capture the right enabled consent revisions at task admission.
- Missing or disabled conditional consent prevents both payload encryption and task insertion.
- A queued task holding memory revision 7 fails both worker fencing and repeated consent acquisition after the current consent has been revoked and re-enabled at revision 9.
- A direct analysis with no optional data use does not request unrelated consent.
- Descriptor reads check source liveness and kind before exposing metadata. No source payload is decrypted by the metadata admission path.
- Withdrawn ancestry blocks a descriptor before its metadata query runs.
- Interaction descriptors report the actual conversation ID and deduplicated record, attachment, and thread lineage.
- Creating a derived record authorizes parents through metadata descriptors, without decrypting potentially large parent payloads, and inherits parent consent scopes.
- An independent admin cannot approve a few-shot candidate with withdrawn source ancestry. The response is HTTP 409 before the candidate mutation. Rejection is still allowed and audited. These tests exercise the review decision function, not the SSO or HTTP dependency stack.

## Actual PostgreSQL assertions

The optional engine test extracts the four SELECT query literals from `Store.describe` using Python's AST. It substitutes only synthetic UUID parameters, creates bounded fixture rows in a transaction, switches to `skylee_app`, enables the tenant GUC, checks `is_superuser=off` and active row security, executes the assertions below, and rolls back all fixtures.

| # | Actual engine assertion |
|---|---|
| 1 | An active record returns its exact encrypted length of 500 bytes. |
| 2 | A record descriptor requested under another owner returns no row. |
| 3 | Tenant RLS blocks a foreign tenant even if query parameters explicitly name that tenant and its valid owner. |
| 4 | A staged record is invisible outside its workflow. |
| 5 | The exact staged task and generation can read their record. |
| 6 | A stale generation cannot read the staged record. |
| 7 | Parsed-page encrypted lengths sum to 5 bytes without including the foreign tenant's same-ID file; PostgreSQL returns `bigint`. |
| 8 | A file with no parsed pages returns integer zero. |
| 9 | Another owner cannot read the file descriptor. |
| 10 | A complete interaction returns the correct total of 14 encrypted bytes and its actual conversation ID. |
| 11 | An incomplete interaction returns no descriptor. |
| 12 | The attachment query returns the correct authorized file. |
| 13 | Another owner cannot read the interaction's attachment association. |

The observed marker was:

```text
SKYLEE_V31_DESCRIPTOR_CHECKS_PASSED:13
```

The runner rejects `ERROR`, `FATAL`, or `PANIC` output and requires the success marker; PostgreSQL single-user exit status alone is insufficient to determine whether SQL passed. The optional `SKYLEE_V31_ENGINE_SQL` and `SKYLEE_V31_ENGINE_REPORT` paths preserve the exact generated SQL and engine output.

## Engine and schema provenance

This run reused the isolated PostgreSQL 16.10 source build, pgvector 0.8.1, pgcrypto, schema, and restricted roles documented in `docs/V3_DATABASE_VALIDATION.md`. The five current schema fingerprints still matched the previously applied and engine-validated schema. No new schema migration was needed for these descriptor queries.

The PostgreSQL release archive matched its official SHA-256 file:

```text
de8485f4ce9c32e3ddfeef0b7c261eed1cecb54c9bcd170e437ff454cb292b42
```

The upstream tagged pgvector archive SHA-256 was recorded as:

```text
a9094dfb85ccdde3cbb295f1086d4c71a20db1d26bf1d6c39f07a7d164033eb4
```

The pgvector hash is a reproducibility fingerprint of the downloaded upstream archive, not a claim of independent signature verification. No opaque installation scripts ran. Compiled tools, database files, and downloaded archives are excluded from the source release.

## Reproduce

The default command runs the sixteen policy cases and explicitly skips the engine case unless an isolated PostgreSQL single-user executable and data directory are supplied:

```sh
PYTHONPATH=backend python -m pytest -q tests/test_v31_review.py
```

For the engine case, provide a stopped, exclusively allocated disposable PostgreSQL cluster containing the full Skylee schema and restricted roles. The database name must match `[a-z][a-z0-9_]*_test`. Do not point single-user mode at a live postmaster's data directory. Set these environment variables to your dedicated validation paths, then rerun the same test command:

```text
SKYLEE_V31_SINGLE_USER_POSTGRES   path to the trusted PostgreSQL executable
SKYLEE_V31_SINGLE_USER_DATA       isolated validation cluster directory
SKYLEE_V31_SINGLE_USER_DATABASE   disposable database; default skylee_test
SKYLEE_V31_ENGINE_SQL             optional generated SQL output file
SKYLEE_V31_ENGINE_REPORT          optional engine output file
```

The exact generated SQL can also be rerun through `psql -v ON_ERROR_STOP=1` against an exclusively allocated disposable database. It contains real restricted-role checks, synthetic fixtures, and a final rollback. A new generated script uses new UUIDs, so its full-file hash changes while the extracted implementation queries and assertion semantics remain the same.

## Limits

Socket creation is denied in this execution environment. The actual SQL ran through `postgres --single -D … -j skylee_test`, not a network server connection. The data cluster's user tables have ordinary OIDs above 16383; the engine test explicitly rejects bootstrap-range user tables because that single-user setup would not exercise representative row security. The earlier OID initialization issue and its test-only remedy are documented in the V3 report.

This review does **not** establish asyncpg wire-protocol/codec compatibility, connection authentication, pool transaction reset, concurrent lock or lease behavior, complete API SSO enforcement, live inference, gVisor isolation, provider ZDR approval, production latency, or availability. The descriptor SQL check does not independently prove the recursive Python `source_live` traversal; application tests exercise its admission call ordering, and the earlier V3 engine evidence covers the SQL revocation triggers. Connected integration and real-stack smoke gates remain separate requirements.

One dependency warning was observed from the environment's AnyIO pytest plugin about a deprecated pytest alias. It did not affect test outcomes.

## Exact validated implementation fingerprints

Later changes to these files require rerunning the relevant checks.

| File | SHA-256 |
|---|---|
| `backend/skylee/sovereign/store.py` | `713f6837c4ab9ee226beb052444a0858954b56de564d3aca2528509cad6c3f40` |
| `backend/skylee/sovereign/controller.py` | `569d402922ad7f8f4cf120cb651f3cce874132d19d39b58492d57a13c0a89047` |
| `backend/skylee/sovereign/service.py` | `007532de75042fb2c1b09aed26c998459ba5e1f8f4e2101ab587bb26d946a298` |
| `backend/skylee/sovereign/common.py` | `99e724d4ac1991ef2f8151514e24c0c257c451f5f6e0857f1834515bb6253c28` |
| `backend/skylee/admin.py` | `4d85b09aef05765d182386c90890b3b379e5c90d453a207b5f1cab881e18e9a8` |
| `tests/test_v31_review.py` | `b257d54758a60de6bd93c516026884d32e23a04c002d827c78b0dc24ca36e381` |

The final observed generated SQL hash was `0e476e1ecd02b736d17fec57bef53e1c9d04a9a8556aca0861a781687dc7bcf5`; its engine-output hash was `17c5c37428336a50205ecab8291d286cd8efc0317da059a563aa24ea6107b751`.
