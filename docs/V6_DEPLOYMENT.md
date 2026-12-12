# Skylee V6 deployment and upgrade

V6 adds `/horizon`, fifty operations, seventeen checked replay families and a three-table noncash credit ledger. The complete operation catalog reports **191 operations**, capability version **6.0**, and HTTP application version **0.6.0**.

These are deployment instructions. Docker, a real Redis server, local model weights, a browser microphone and confidential hardware were unavailable in the authoring environment. The full Compose deployment and HTTP smoke were not executed there. Actual source, numerical, cryptographic, frontend and role-separated PostgreSQL results are in [VALIDATION.md](../VALIDATION.md).

## 1. Fresh local installation

Prerequisites are Python 3.12+, Docker Engine with Compose v2, sufficient host memory/disk for the selected models and provisioning-time network access. The base worker's memory limit is 8 GiB; the host also needs capacity for the other services. This remains a single-node development topology. Production requires the existing identity, KMS, storage, egress, backup and recovery qualification described in [OPERATIONS.md](OPERATIONS.md) and [V3_RUNBOOK.md](V3_RUNBOOK.md).

Run from the extracted `skylee` directory:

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

Bootstrap creates local secrets once and refuses to overwrite an existing `.env`. Preserve the generated master key, database/object-store credentials and any separately enrolled receipt signing key. The archive includes no private keys, credentials or model weights. Setup downloads are public model provisioning; normal application services use the offline model assets.

A fresh PostgreSQL volume runs `db/init.sh` and the ordered `db/schema.sql` includes, now ending with `horizon_schema.sql`. Existing volumes do not rerun initialization. The base deployment publishes only loopback API port 8000 and frontend port 5173; database, Redis, MinIO and Ollama remain internal.

### New configuration

The base Compose model environment forwards all four settings to both API and general worker:

```dotenv
SKYLEE_ROYALTY_POOLS_JSON=[]
CHAT_REFILL_PER_MINUTE=60
CHAT_BURST=10
SKYLEE_VOICE_ASR_SHA256=
```

An empty royalty registry authorizes no settlement. Rate limits are actual admission policy; an unavailable limiter rejects new chats with 503. Empty ASR enrollment prevents both generic audio ingestion and voice-WAV transcription from constructing a model. Text/PDF workflows do not require ASR enrollment.

### Enroll the actual local speech bundle

After provisioning model assets, independently review the chosen speech model and compute its bundle digest with the delivered code:

```sh
docker compose run --rm --no-deps worker python -c \
  'import os; from skylee.sovereign.voice import model_revision; print(model_revision(os.environ["ASR_MODEL"]))'
```

Place that actual digest in `SKYLEE_VOICE_ASR_SHA256` in the existing `.env`, then recreate API and worker:

```sh
docker compose up -d --build api worker
```

The checksum commits to the bounded top-level `.bin`, `.json` and `.txt` bundle, including required `model.bin`, `config.json` and `tokenizer.json`. Model assets are mounted read-only. Hashing an untrusted download does not establish its quality or provenance; retain the approved upstream revision and qualification evidence separately. A changed bundle must be reviewed and enrolled again. There is no online ASR fallback.

The browser requires HTTPS or localhost, microphone permission and a current supported AudioWorklet implementation. Test start, stop, cancel, hidden-tab stop, permission denial, preview, upload interruption, utterance branching and transcript accuracy on the target browser/device. Generic file ingestion and explicit voice transcription can process the same uploaded clip separately, so budget for both workloads. No real-time latency SLO is established by the unit tests.

## 2. Upgrade an existing V5 installation

Preserve the original deployment path, Compose project name, overlays, `.env`, volumes, model assets, keys and external accounting state. Merge the four new configuration entries; do not rerun bootstrap or replace existing secrets.

Stop admission and every API/worker replica using the database, including independently deployed and optional crypto workers. For the base project:

```sh
docker compose stop api worker frontend
```

If the crypto overlay is deployed, stop it with the same deployment flags used to create it. These commands do not stop replicas on other hosts. Preserve any already committed external-dispatch intent and reconcile it rather than assuming the remote task stopped.

Take a consistent restorable backup of PostgreSQL, encrypted objects and key custody. A local database capture can use a newly created private directory:

```sh
SKYLEE_BACKUP_DIR=$(mktemp -d ./skylee-v5-backup.XXXXXXXX)
chmod 700 "$SKYLEE_BACKUP_DIR"
docker compose exec -T postgres pg_dump -U skylee_owner -Fc skylee \
  > "$SKYLEE_BACKUP_DIR/skylee.dump"
docker compose exec -T postgres pg_dumpall -U skylee_owner --globals-only \
  > "$SKYLEE_BACKUP_DIR/roles.sql"
chmod 600 "$SKYLEE_BACKUP_DIR/skylee.dump" "$SKYLEE_BACKUP_DIR/roles.sql"
```

Database dumps alone are not a complete restoration plan. Keep objects and encryption keys consistent with the backup and validate recovery on an isolated host.

Apply only the additive V6 migration:

```sh
docker compose exec -T postgres psql -U skylee_owner -d skylee \
  -v ON_ERROR_STOP=1 -f /schema/horizon_schema.sql
docker compose up -d --build
```

The base Compose mount supplies the reviewed `db` directory at `/schema`. If a custom deployment uses another mount, confirm the target first. The migration is transactional and repeatable. If it fails, leave admission stopped until the actual error is resolved. Do not apply the fresh-install `schema.sql` to a retained V5 database. Older versions must complete their earlier additive migrations in documented order.

The migration adds immutable budget policies, positive append-only journals/entries, composite owner foreign keys, tenant RLS and deferred conservation constraints. Preserve these ledger tables during recovery. Removing a result or withdrawing a contribution does not reset spending or cancel an already earned credit. A rollback that restores older credit balances can double-award outcomes; use coordinated restoration or a compatible forward release.

## 3. Use Horizon and checked computation replay

| Route | Purpose |
|---|---|
| `/horizon` | Twenty new workspaces, request schemas, exact-source helper, task polling and result exports |
| `/intelligence` | Local synthesis using selected sources and up to four verified computation records |
| `/discovery` | Preserved V5 decision/discovery families |
| `/frontier` | Preserved V4 workflows |
| `/lab` | Complete 191-operation catalog, owner records and consent controls |
| `/admin/inspector` | Operational metadata and explicitly authorized private-content inspection |

The operation editor accepts the inner payload, not the task envelope. Required identifiers and hashes come from real owner records. The source helper binds exact passages using the server payload hash and Unicode code-point offsets. Default approval fields remain false; selecting a starter form does not grant consent or authorize an action.

New replay scopes are:

| Processing consent | V6 families |
|---|---|
| `memory` | dialect, governor, survival, voice, prior_art, hardware, spectral, shield, consolidation, adaptive |
| `simulation` | chaos, conjecture, structuring, automata |
| `artifact_execution` | spatial |
| `shared_patterns` | royalty |
| `precompute` | compute |

Canary exercises require `simulation`, portable context requires `desktop_sync`, and verification credentials require consent for each selected computation. They are not additional generic replay families. `portable.package` and `credential.private` cannot become model evidence. `portable.merge` creates ordinary owner notes with preserved source ancestry.

Selecting an eligible result in Horizon offers **Use in Intelligence Studio**. The server verifies the accepted record kind, source ancestry, hashes, computation and current consent before synthesis. Expired profile reviews do not become current settings merely because an older analysis mentions them. Archived analysis is historical evidence; fresh replay is needed for a new computation-backed decision.

## 4. Actual identities and live smoke

Use two distinct disposable member identities in the same local tenant. They must be generated by your deployment's bootstrap or actual identity provider:

```sh
SKYLEE_LOCAL_TENANT=$(python scripts/bootstrap.py uuid)
SKYLEE_LOCAL_MEMBER=$(python scripts/bootstrap.py uuid)
SKYLEE_LOCAL_OTHER=$(python scripts/bootstrap.py uuid)
export MEMBER_TOKEN=$(python scripts/bootstrap.py token \
  --tenant "$SKYLEE_LOCAL_TENANT" --user "$SKYLEE_LOCAL_MEMBER" --minutes 60)
export OTHER_MEMBER_TOKEN=$(python scripts/bootstrap.py token \
  --tenant "$SKYLEE_LOCAL_TENANT" --user "$SKYLEE_LOCAL_OTHER" --minutes 60)
export SKYLEE_API=http://localhost:8000
python scripts/smoke_sovereign.py
python scripts/smoke_discovery.py
python scripts/smoke_horizon.py
```

The Horizon smoke performs seven real durable operations across dialect, governor and spatial workflows. It uploads a synthetic text document and checks ingestion, exact source hashes, ownership denial, idempotency, computed outputs, exported artifact integrity and source-deletion invalidation. It does not invoke an external provider or generative LLM. Local ingestion assets and an actual worker are still required. The script attempts cleanup and reports failures; run it only under disposable identities and review remaining state if interrupted.

The local bootstrap token is a development credential, not enterprise SSO or hardware MFA. Production identity and administrator access remain subject to the existing OIDC, ACR, network and grant policies.

## 5. Verification and release qualification

The test suite includes executed Node/TypeScript audio encoding and artifact runtime checks. Install the frontend development dependencies before pytest, as CI now does:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-test.txt
python -m pip install --require-hashes --no-deps -r requirements-crypto.lock
npm --prefix frontend ci --ignore-scripts
PYTHONPATH=backend python -m pytest -q
npm --prefix frontend run build
python scripts/sync_artifact_csp.py --check
```

Without explicit database settings the network database tests skip. To exercise actual roles on a disposable local PostgreSQL installation with pgvector:

```sh
python scripts/verify_local_postgres.py --pg-bin "$(pg_config --bindir)"
```

The driver creates two private test clusters, initializes the complete schema through real TCP connections, runs the single-engine and application/worker/owner network tests, records output in `docs/validation/v6`, and removes the clusters. Never repoint fixture tests at a retained deployment.

The parent console now pins **two** fixed runtime script hashes: numeric artifact and spatial explorer. `scripts/sync_artifact_csp.py --check` must pass. Rebuild parent and runtime together after an approved change. The outer CSP allows local `blob:` audio preview; microphone permission is restricted to the same origin and camera/geolocation are disabled. Configure real production API/WebSocket origins and TLS in your actual edge deployment.

Before admitting production data, qualify the full stack, enrolled model quality, actual Redis admission/recovery, SSO/KMS, restored encrypted state, browser microphone/CSP behavior, source revocation under load, independent release evidence and latency/cost under representative concurrency. The bounded compute scheduler does not purchase capacity, the credential does not prove zkVM execution, and the portable context package does not attest a bootable confidential computer.
