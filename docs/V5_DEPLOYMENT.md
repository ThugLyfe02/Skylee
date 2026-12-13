# Skylee V5 deployment and upgrade guide

V5 adds Discovery Studio at `/discovery`, twenty capability families, 61 new operations and fifteen families of checked computation replay in `/intelligence`. The complete registry contains **141 operations**, application version **0.5.0**, and sovereign capability version **5.0**. The [architecture blueprint](V5_BLUEPRINT.md) and [capability matrix](V5_CAPABILITY_MATRIX.md) describe the actual implementations and their boundaries.

This guide supplies deployment commands; it does not report a deployment. **Docker is unavailable in the authoring environment, so the Compose stack and the live smoke scripts below were not executed here.** The actual Python, frontend and PostgreSQL-engine checks are recorded separately in [VALIDATION.md](../VALIDATION.md). No paid external dispatch, cloud inference, production SSO/KMS qualification or production rollout occurred. Passing isolated checks is not a production-readiness certificate.

The base deployment remains local inference, owner-scoped encrypted records, a durable general-worker queue and optional processing disabled until its applicable consent and enrollment requirements are satisfied.

## 1. Fresh local installation

Use Python 3.12+, Docker Engine with Compose v2 and a machine sized for the selected document and language models. The base worker has an 8 GiB memory limit; the host also needs capacity for the API, Ollama, database and other services. This is a single-instance development topology, not an HA deployment. Run commands from the extracted `skylee` directory:

```sh
python scripts/bootstrap.py init
python scripts/sync_artifact_csp.py --check
docker compose config --quiet
docker compose --profile setup run --rm weights
docker compose --profile setup run --rm llm-download
docker compose up -d --build
docker compose ps
curl -fsS http://localhost:8000/healthz
```

`bootstrap.py init` creates `.env` once, with random local secrets and mode `0600`, and refuses to overwrite an existing file. The source archive contains no model weights or credentials. Preserve the generated `LOCAL_MASTER_KEY`, database and object-store credentials, JWT signing secret, any explicit graph key and any separately configured receipt signing key. Do not run initialization as an upgrade or repair operation.

The setup services download public model assets into `model_assets` and `llm_assets`. They require provisioning-time network access. Normal application services use the local assets with the offline flags already in Compose. Downloads currently identify repositories/model names; independently retain and qualify actual model revisions and digests before production use.

A **fresh empty PostgreSQL volume** executes `db/init.sh`, creates restricted `skylee_app` and `skylee_worker` identities, and applies `/schema/schema.sql`. Its ordered includes finish with:

```text
intelligence_schema.sql
sovereign_schema.sql
frontier_schema.sql
assurance_schema.sql
discovery_schema.sql
```

The last two scripts add four assurance tables and two market tables, their grants, RLS policies and state constraints. Existing database volumes do not rerun container initialization; use the upgrade sequence below.

Only the API and frontend publish host ports, both on loopback: `http://localhost:8000` and `http://localhost:5173`. PostgreSQL, Redis, MinIO and Ollama are on the internal Compose network. The base worker has `SERVICE_ROLE=worker`, distinct worker database credentials and the `general` queue lane. The optional crypto worker is a separate deployment described in [V4_DEPLOYMENT.md](V4_DEPLOYMENT.md); V5 does not enable it automatically.

### Create actual disposable development identities

The live smoke scripts require different authenticated users in one tenant. Generate their UUIDs and signed local tokens rather than using documentation identifiers:

```sh
SKYLEE_LOCAL_TENANT=$(python scripts/bootstrap.py uuid)
SKYLEE_LOCAL_MEMBER=$(python scripts/bootstrap.py uuid)
SKYLEE_LOCAL_OTHER=$(python scripts/bootstrap.py uuid)
SKYLEE_LOCAL_OPERATOR=$(python scripts/bootstrap.py uuid)

export MEMBER_TOKEN=$(python scripts/bootstrap.py token \
  --tenant "$SKYLEE_LOCAL_TENANT" --user "$SKYLEE_LOCAL_MEMBER" \
  --role member --minutes 60)
export OTHER_MEMBER_TOKEN=$(python scripts/bootstrap.py token \
  --tenant "$SKYLEE_LOCAL_TENANT" --user "$SKYLEE_LOCAL_OTHER" \
  --role member --minutes 60)
export OPERATOR_TOKEN=$(python scripts/bootstrap.py token \
  --tenant "$SKYLEE_LOCAL_TENANT" --user "$SKYLEE_LOCAL_OPERATOR" \
  --role super_admin --minutes 60)
export SKYLEE_API=http://localhost:8000

curl -fsS "$SKYLEE_API/v1/me" \
  -H "Authorization: Bearer $MEMBER_TOKEN"
curl -fsS "$SKYLEE_API/v1/me" \
  -H "Authorization: Bearer $OTHER_MEMBER_TOKEN"
curl -fsS "$SKYLEE_API/v1/sovereign/capabilities" \
  -H "Authorization: Bearer $MEMBER_TOKEN"
```

The authenticated requests enroll the actual local identities. The capability response should report version `5.0`, its operation schemas, conditional consent requirements and receipt public key. Use the member token to authenticate in the local frontend; the operator token is for separate authorized inspection checks. The bootstrap signer works only in `SKYLEE_MODE=local`; it is not enterprise SSO or hardware MFA. Tokens expire after at most 60 minutes, so issue fresh ones for a long session.

### Execute the live checks on your running stack

With the generated environment variables still set:

```sh
python scripts/smoke_sovereign.py
python scripts/smoke_discovery.py
```

`smoke_sovereign.py` submits a real queued exact-solver operation, verifies its idempotency key and rejects cross-owner task access. `smoke_discovery.py` checks the V5 catalog, uploads a synthetic text source, waits for actual ingestion, binds the server's exact source hash, and executes these five real worker operations:

```text
artifact.compile
artifact.evaluate
artifact.export
goal.define
goal.infer
```

The discovery smoke verifies artifact bytes/hashes, arithmetic replay, a finite goal posterior, durable task polling, idempotency and owner isolation. It makes no generative LLM call and no external task dispatch. Ingestion still needs the installed local document/embedding assets and a functioning worker. It has a 180-second deadline per ingestion/job stage and no simulated-service fallback.

Use disposable identities: the discovery smoke temporarily enables `memory` and `artifact_execution` if needed, then attempts to delete its uploaded file and disable only the scopes it enabled. If interrupted or the service becomes unavailable, inspect that disposable account's remaining files, tasks and consents before reusing it.

The additional inherited model, retrieval and inspection-grant checks are:

```sh
python scripts/smoke.py
python scripts/smoke_intelligence.py
```

Those scripts invoke actual local inference and can take longer on CPU. A health response or a completed numerical smoke does not qualify OCR, ASR, model quality, performance under load or production authentication.

## 2. Additive upgrade from the delivered V4 release

Preserve the existing Compose project name, deployment overlays, `.env`, named volumes, encrypted object bucket, model assets and cryptographic keys. Install the reviewed V5 source into the same deployment path. Merge new configuration entries from `.env.example`; do not replace existing secrets. If the deployment uses a custom `-p` project name or `-f` overlays, retain those same options on every Compose command.

Schedule a maintenance window and stop admission plus **every API and worker replica** using this database, including independently deployed instances and optional crypto workers. The base Compose services can be stopped with:

```sh
docker compose stop api worker frontend
```

If the inherited crypto overlay is deployed, stop its worker as well:

```sh
docker compose -f docker-compose.yml -f docker-compose.crypto.yml stop crypto-worker
```

Do not treat these commands as stopping replicas on other hosts, in another Compose project or in Kubernetes. Quiesce those through their actual deployment controls. PostgreSQL and object storage must remain available for backup and migration. A remote request already accepted by an external provider may continue after local workers stop; preserve its dispatch intent and reconcile its status.

Create a consistent, restorable backup before migration. These commands capture the database and PostgreSQL role definitions into a new private directory:

```sh
umask 077
V5_BACKUP_DIR="backup-v5-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir "$V5_BACKUP_DIR"
docker compose exec -T postgres pg_dump -U skylee_owner -d skylee -Fc \
  > "$V5_BACKUP_DIR/skylee-v4.dump"
docker compose exec -T postgres pg_dumpall -U skylee_owner --globals-only \
  > "$V5_BACKUP_DIR/postgres-roles-v4.sql"
```

The role file contains sensitive authentication material. Protect both outputs under the deployment's encrypted backup policy. This database dump is only part of the backup: complete the corresponding encrypted-object snapshot and key/configuration backup through the established storage process, and verify a restore on a separate environment. Never use `docker compose down -v` during this upgrade; it deletes the retained volumes.

From the delivered V4 database, apply **only these two additive scripts, in this order**, as the database owner:

```sh
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 \
  -U skylee_owner -d skylee -f /schema/assurance_schema.sql
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 \
  -U skylee_owner -d skylee -f /schema/discovery_schema.sql

docker compose exec -T postgres psql -v ON_ERROR_STOP=1 \
  -U skylee_owner -d skylee \
  -c "SELECT to_regclass('skylee.assurance_dp_budgets'), to_regclass('skylee.assurance_dp_members'), to_regclass('skylee.assurance_dp_releases'), to_regclass('skylee.assurance_bounties'), to_regclass('skylee.discovery_markets'), to_regclass('skylee.discovery_market_events'), to_regprocedure('skylee.discovery_maintenance()');"

python scripts/sync_artifact_csp.py --check
docker compose config --quiet
docker compose up -d --build api worker frontend
docker compose ps
curl -fsS http://localhost:8000/healthz
```

The object query should return every named table and maintenance function, without `NULL` entries. Compose mounts the source `db` directory at `/schema`; confirm that an operator-specific mount points at the reviewed V5 files. Each additive script is transactional and repeatable. If either fails, keep all replicas stopped, investigate the actual error and complete the reviewed migration before reopening traffic. Do not rerun `schema.sql` against the existing V4 database.

Rebuild and restart all replicas at the same release, using the original overlays for optional services, then issue fresh disposable identities and run the live smoke commands from section 1. Older V3/V3.1 installations must complete the documented V4 migration first; this sequence assumes the delivered V4 schema is already present.

Rollback planning must account for durable privacy spending and external intents. Do not delete new tables or restore an older accounting snapshot merely to reset a failed job: doing so can erase privacy spend or forget a potentially accepted remote request. Use a reviewed compatibility or coordinated restoration plan that preserves those obligations.

## 3. Discovery Studio, checked replay and consent

| Route | V5 use |
|---|---|
| `/discovery` | Twenty family workspaces, exact schemas, source binding, durable jobs, result exports and eligible Studio handoff |
| `/intelligence` | Synthesize selected sources with up to four checked computation records |
| `/frontier` | Inherited V4 workflows |
| `/lab` | Complete 141-operation registry, owner records and processing consents |
| `/admin/inspector` | Authorized operational visibility and grant-based private-content inspection |

The workbench editor accepts an operation's **payload JSON**, not the outer task envelope. Complete required fields with real owner records, approved modeling assumptions and exact source spans. The source helper uses the server's payload hash and Unicode code-point offsets. An example UUID or a digest computed only over the selected excerpt is not a valid source commitment.

Eligible completed results offer **Use in Intelligence Studio**. The server checks the declared family against an allowed result kind, verifies current consent and source ancestry, and runs that family's replay adapter. Up to four `computation_records` can be selected. The fifteen supported families and admission scopes are:

| Scope | Checked computation families |
|---|---|
| `memory` | `geometry`, `abstraction`, `trajectory`, `tensor`, `immune`, `market`, `jurisdiction`, `goal` |
| `simulation` | `transition`, `belief`, `interrogation`, `tournament`, `mechanism` |
| `artifact_execution` | `artifact` |
| Owner/source authorization without an additional optional scope | `structural` |

A type-checked result remains conditional on its source encoding and assumptions. Market reports must still match the current mutable market revision. Expired reviews/profiles and withdrawn sources fail replay. If complete mandatory computation context cannot fit the admitted synthesis budget, analysis fails explicitly instead of silently dropping premises.

Other workflows have their own additional requirements:

- `immune.fit` requires **memory and training**, captured together at admission. The inherited `twin.fit` has the same two-scope requirement.
- `trajectory.stage` and `trajectory.materialize` require **memory and precompute**. A timing prediction alone uses memory.
- `privacy.benchmark` requires **shared_patterns** and an exact operator-enrolled policy; consent alone does not create a cohort or authorize another owner's data.
- `privacy.shard_*` and narrative workflows require memory and their explicit plan/review approvals. Shard inference remains local.
- Bounty preparation, approval, dispatch and receipt import require **artifact_execution**. `bounty.status` requires owner access; it does not disclose the task body.
- Source diagnostics and structural definitions still require owner-authorized live evidence even where no optional consent is required.

For an owner who has chosen memory processing, the actual consent request is:

```sh
curl -fsS -X PUT "$SKYLEE_API/v1/sovereign/consents/memory" \
  -H "Authorization: Bearer $MEMBER_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"enabled":true,"acknowledged":true}'
```

Enable other scopes separately only for the selected intended workflow. Consent does not fabricate an approval, enroll a vendor, publish a private source, issue a payment or authorize arbitrary execution. Revoke/re-enable changes revision; previously admitted work cannot inherit the new authorization.

## 4. Optional privacy cohorts and external-task enrollment

The two new registries are already forwarded to API and general worker by the base Compose environment, with these defaults:

```dotenv
SKYLEE_PRIVACY_COHORTS_JSON=[]
SKYLEE_BOUNTIES_JSON=[]
```

Keep them empty until there is an actual reviewed enrollment. Neither guide nor smoke script supplies fabricated approval evidence, provider keys or contributor identities. The strict field contracts and threat models are in [V5_ASSURANCE.md](V5_ASSURANCE.md).

### Fixed public cohorts

A privacy policy binds the actual dataset, tenant and curator owner UUIDs, exact source-file SHA-256, public member UUIDs and canonical membership hash, public bins, lifetime epsilon budget, approval commitment and timezone-aware expiry. The input contains one bounded scalar for every enrolled member. This is central differential privacy with a trusted curator and public fixed membership; it is not anonymous cross-tenant collection, MPC or zero-knowledge inference.

The three privacy ledger tables preserve dataset identity, member accounting and release identity. Spending never decreases. The same release is reused from encrypted storage rather than redrawing noise; changing a dataset ID cannot reset the same enrolled members' owner-scoped budgets. Record deletion, consent withdrawal or configuration removal does not refund privacy already spent or retract a released statistic. Preserve these ledgers in backup and disaster recovery.

### Approved external tasks

A bounty policy binds the actual tenant/owner, provider ID, one public HTTPS origin and fixed path, retained approval commitment, expiration, currency and maximum minor-unit amount, provider idempotency support and an independently obtained Ed25519 receipt key. Owner approval additionally binds the exact sanitized task, intended provider, disclosure and budget. A record or model output cannot authorize its own dispatch.

If the provider needs a bearer, `secret_ref` names an operator-supplied `SKYLEE_BOUNTY_SECRET_...` environment reference. The base Compose file does **not** automatically forward arbitrary secret names. Map the actual approved secret only into the relevant worker through a reviewed deployment overlay or secret-management system. Never put the bearer in the registry JSON, task input, uploaded source or receipt file.

The general worker's default network is internal. Enrollment does not establish outbound connectivity. Supply a reviewed overlay and external destination/DNS controls that permit only the enrolled provider connections. The transport pins a validated public address, verifies the enrolled TLS hostname, checks the deadline after TLS and before disclosure, and does not use environment proxies, redirects or automatic retries. A generic bridge network or setting `HTTPS_PROXY` is not the required egress policy.

Recreate API and worker after registry changes, retaining the operator's existing overlays. Changed policy fingerprints or expired approvals require a new exact review; never synthesize approval metadata to make a rejected operation run. Keep inherited cloud inference, public research, connector and crypto permissions separately governed.

Before transmitting, the service commits an encrypted intent with state `unknown`. An existing intent suppresses another attempt for that approval. A timeout or process crash can mean the provider received the task; reconcile with a request-bound signed receipt rather than automatically resending. A signed receipt authenticates a provider statement, not work quality or payment settlement. **No paid dispatch was performed in authoring or validation.** Real provider testing requires the separately authorized enrollment, disclosure and cost controls.

## 5. Browser artifact CSP and release synchronization

The interactive artifact is compiled from a restricted arithmetic model into HTML with a fixed runtime at `backend/skylee/sovereign/artifact_runtime.js`. The viewer checks the returned byte count and SHA-256, then uses an iframe with `sandbox="allow-scripts allow-downloads"`, without same-origin permission. The artifact's own CSP denies network access and permits only its runtime's exact script hash.

The parent console at `frontend/nginx.conf` must allow that **same** script hash because inherited CSP also applies to the frame. Check the shipped files before building:

```sh
python scripts/sync_artifact_csp.py --check
```

If the reviewed fixed runtime changes, synchronize the policy and rebuild all components together:

```sh
python scripts/sync_artifact_csp.py
python scripts/sync_artifact_csp.py --check
docker compose up -d --build api worker frontend
```

The synchronization script updates only the compiled runtime hash; it does not approve the new code. Requalify the changed runtime through the release process. Preserve the same restriction in any additional reverse-proxy CSP, use actual production API/WebSocket origins, and do not add `unsafe-inline` or `unsafe-eval` to script policy to bypass a mismatch. A stale frontend/runtime pair can yield an intact but blocked artifact. Browser behavior and real exports must still be checked on the deployed stack.

## 6. Retention, operations and production gates

The default `.env.example` retains `RETENTION_DAYS=30` and `MAX_CONTENT_AGE_DAYS=90`. Source withdrawal, the shorter applicable retention policy, review expiry or original consent revocation can make a derived result unusable earlier than its requested lifetime. Exported files cannot be recalled by deleting a platform record.

Market updates use locked revisions, replayed transitions and database-time checks. Market retirement clears its encrypted mutable state when the definition/latest record or original memory consent becomes unavailable, preserving committed hashes and receipt metadata. It does not reset virtual trading history. These are virtual credits only; no monetary market or deployed escrow contract is provided.

The privacy and external-intent ledgers intentionally survive ordinary result withdrawal. Their metadata records irreversible disclosures/accounting and potentially accepted external work. Administrative retention planning must cover the encrypted external request and durable reconciliation state as described in [V5_ASSURANCE.md](V5_ASSURANCE.md). Deleting accounting to reclaim a budget is not a valid retention implementation.

Consult [VALIDATION.md](../VALIDATION.md) for the exact executed release checks. The final suite includes actual role-separated PostgreSQL connection pools and competing queue claims, separately from the SQL transport fixtures used by focused tests. It does not qualify all new-ledger contention patterns, worker failover, production credentials or the complete Compose stack. Run fixture-creating database suites only against a designated disposable test database, never the retained upgraded deployment. `scripts/verify_local_postgres.py --pg-bin "$(pg_config --bindir)"` creates and removes its own isolated clusters when the local PostgreSQL installation includes pgvector.

Use the existing [production runbook](V3_RUNBOOK.md), [operations guide](OPERATIONS.md), [provider enrollment guide](V31_PROVIDERS.md) and [independently controlled release guide](V3_RELEASE.md) for the remaining gates:

| Gate | Evidence required before admitting production data |
|---|---|
| Identity and access | Actual OIDC validation, admin authentication context, IP restrictions, revocation and owner/grant isolation |
| Storage and keys | Live KMS/SSE-KMS policy tests, separate workload identities, key custody/rotation and a complete database/object/key restore drill |
| Model and service qualification | Reviewed dependency/image/model digests, representative parsing/retrieval/inference quality, measured concurrency and latency |
| New ledgers | Real transaction/lock contention, expiry after lock acquisition, no privacy reset, stale market revisions and dispatch reconciliation drills |
| Browser runtime | CSP hash synchronization, isolated-frame behavior, exports and deployment-origin policy |
| Optional egress | Actual enrolled destinations, TLS/DNS denial tests, expiry, secret rotation and ambiguous-send handling |
| Recovery and release | Source/consent deletion during work, retained accounting, backups, alerting, compatibility rollback and independently signed release evidence |

The release controller remains separate from inference workers and requires its own trusted CI evidence and deployment identity. Native PDF parsing, optional CKKS, gVisor analyzers, GPU/training, confidential hardware and live cloud-provider behavior retain their individual deployment requirements. This guide does not convert them into an executed production assurance claim.
