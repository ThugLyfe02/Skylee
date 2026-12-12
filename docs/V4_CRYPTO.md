# V4: explicit encrypted exchange and threshold vaults

This slice implements two working cryptographic protocols with separate client and server responsibilities. Neither protocol supplies external-provider deletion proofs, hardware attestation, zero-knowledge proofs, ORAM, attribute-based encryption, or a malicious-secure multiparty computation system.

The optional CKKS path is an **experimental, trusted enrolled-cohort protocol**. Threshold encryption and recovery execute on clients. The server stores signed opaque artifacts, enforces owner authorization and current consent, records single-use commitments, and runs an atomic liveness policy. No gateway operation accepts a CKKS secret context, plaintext threshold share, recipient private key, or recovered wrapping key.

## Components and data boundaries

```mermaid
flowchart TD
  C[Enrolled contributor clients] -->|Signed encrypted vectors| G[Owner-scoped gateway records]
  K[Contributing key custodian] -->|Signed enrollment and public context| G
  G --> W[Dedicated experimental CKKS worker]
  W -->|Encrypted aggregate| G
  G -->|Exported ciphertext and signed releases| K
  K -->|Signed coarse alert| G
  O[Vault owner client] -->|Signed encrypted package| G
  G --> P[Atomic liveness policy]
  P -->|Short signed release certificate| R[Recipient custodians]
  O -->|Encrypted per-recipient shares| R
  R -->|Signed recovery-encrypted capsules| Q[Offline quorum recovery client]
```

`exchange.*` and `threshold.*` records are opaque. They cannot be selected as language-model evidence or inspected through ordinary document/retrieval readers. The owner record layer encrypts them again at rest and checks source ancestry. There is no cross-tenant SQL read and no operator-wide plaintext embedding collection. Cross-tenant participation occurs through an explicit signed export that another enrolled member elects to import into their own record namespace.

### Optional environment

Python 3.12 and the already-installed core dependencies are required. For an isolated client/test environment, install the repository's `requirements-test.txt` first; it supplies `cryptography`, `pydantic` and NumPy used by these commands. Production workers start from the existing hash-locked backend environment. Then install the optional add-ons:

```sh
python -m pip install -r requirements-test.txt
python -m pip install --require-hashes --no-deps -r requirements-crypto.lock
PYTHONPATH=backend pytest -q tests/test_v4_crypto.py
python scripts/threshold_vault.py --help
python scripts/private_exchange.py --help
```

`requirements-crypto.txt` pins TenSEAL 0.3.18 and PyCryptodome 3.24.1. The separate `requirements-crypto.lock` contains SHA-256 artifact hashes for those two add-ons, resolved for Python 3.12/Linux x86_64; it deliberately excludes transitive packages already in the core lock. It is not a complete standalone Python environment. The core 169-package CPU lock remains unchanged. Reproduce the optional lock with:

```sh
uv pip compile requirements-crypto.txt --no-deps --python-version 3.12 \
  --python-platform x86_64-unknown-linux-gnu --generate-hashes \
  --default-index https://pypi.org/simple --output-file requirements-crypto.lock
```

These add-ons are not dependencies of the default inference image. The server additionally requires `ENABLE_EXPERIMENTAL_CKKS=true` in its dedicated crypto worker deployment. `exchange.import_cohort` and `exchange.evaluate` belong to the crypto job lane; ordinary workers do not execute native CKKS input. Client commands operate locally and make no network calls.

The optional dedicated-worker overlay and lane configuration are infrastructure controls, not a proof that native code is safe. A separate, narrowly authorized worker deployment with restricted egress, process visibility and privileges is required before accepting native artifacts. The Python subprocess limits described below do **not** isolate native deserializer exploits or prevent same-UID `/proc` access. Arbitrary public internet ciphertext enrollment is outside this implementation's threat model.

## 1. Encrypted embedding convergence

### Protocol

The custodian creates a fresh CKKS key for exactly one enrolled cohort. Enrollment fixes three to six distinct `(tenant_id, owner_id)` pairs, contributor identifiers and Ed25519 signing keys, and at least three declared diversity groups. The custodian must itself contribute. Group declarations are signed metadata; the implementation does not establish independent organizations, prevent Sybil enrollment or prove contributor identity outside the deployment's enrollment process.

The signed manifest binds the public context hash, stable public-key fingerprint, exact model artifact SHA-256, dimensions, normalization rule, threshold, uncertainty margin, complete membership and a lifetime of at most seven days. Each contributor explicitly selects a local vector, checks the custodian pin and model commitment, normalizes the vector to unit length, encrypts it under the cohort public key, and signs the resulting contribution with scope `shared_patterns` and an explicit release assertion.

Evaluation requires exactly one valid contribution from **every** enrolled member. Missing members, repeated member identities, nonces, ciphertexts, mismatched contexts, models or dimensions, expired releases, and bad signatures fail. It computes the encrypted sum of all pairwise normalized dot products. It returns one encrypted scalar; the server does not decrypt it. Subset queries and individual pair score APIs are absent.

The custodian independently recomputes that exact public calculation and compares the resulting serialized evaluation before opening its private context. It then decrypts locally and releases only a signed `convergent`, `not_convergent`, or `uncertain` result. The exact score never enters an API response or stored alert. Each owner namespace accepts one cohort/key, one contribution per member, one evaluation and one final alert through atomic single-use claims. A local exclusive finalization reservation prevents accidental repeats by the CLI. It cannot constrain a malicious custodian that copies keys or bypasses the client.

### Numeric and resource policy

| Property | Enforced value |
|---|---|
| Scheme and implementation | CKKS, TenSEAL 0.3.18 |
| Polynomial modulus degree | 4096 |
| Coefficient modulus bit sizes | `[35, 29, 35]`, native parameter identity checked |
| Scale | `2**29` |
| Dimensions | 8–384 |
| Cohort size / pair count | 3–6 members / 3–15 pairs |
| Public context | At most 6,100,000 raw bytes |
| Individual ciphertext | At most 262,144 raw bytes |
| Native request / output | 12 MiB / 512 KiB |
| Native limits | One thread, 30 s CPU, 45 s wall clock, 1 GiB address space, no core dump |
| Threshold margin | At least 0.02; configurable up to 0.2 |

An admission-time pure Python protobuf scanner accepts only the pinned public context fields and rejects `private_context`, unknown fields, duplicates, noncanonical integers and excessive lengths **before task persistence**. The native worker separately rejects a secret-bearing context, checks the fixed native parameter identity and public-key fingerprint, and validates each vector's size. The protobuf field contract is taken from the installed TenSEAL 0.3.18 `tensealcontext.proto` and `tensors.proto` files.

Record reads call `Store.describe` before decryption. Cohort plaintext is capped at 8,200,000 bytes; contributions at 400,000; evaluations at 100,000. Encrypted-envelope caps account for the existing AES-GCM envelope's base64 expansion. Aggregate per-operation limits are 12 MiB plaintext and 16 MiB encrypted bytes. Decrypted identity, kind, lineage and SHA-256 commitment must match the descriptor. Cohort, contribution and alert expirations bind the transaction's publication deadline. Native computations recheck their release windows after evaluation; the final publication predicate uses the database clock after source locks. An evaluation's expiry is the earliest contributing release expiry.

CKKS is approximate. The deadband is a conservative product rule, **not** a formally proved error interval, confidence interval or privacy guarantee. Unit-vector tests measure numerical error on their actual fixtures. Different distributions, platforms and parameter changes require qualification; this implementation does not claim semantic truth from vector agreement.

### Security limits that matter

The custodian holds one secret key and can decrypt individual submitted vectors if it chooses. This is single-key homomorphic evaluation, not threshold CKKS or MPC. Contributors disclose their membership metadata to the cohort. Signatures authenticate the release, but do not prove a vector was generated by the declared model or correctly normalized. Malicious enrolled clients remain outside the qualified threat model.

Microsoft SEAL documents that CKKS targets IND-CPA and does not provide IND-CPA-D protection for released decryptions. Authenticated origin alone does not establish well-formed ciphertexts. This protocol therefore exposes no raw decrypted scores, permits only the fixed all-member calculation, rotates the cohort key, and releases a coarse result once per owner namespace. Those restrictions reduce exposure; they are **not a cryptographic proof** that the coarse result is a safe decryption oracle. A hostile-client production system requires a separately reviewed protocol and stronger guarantees. See [Microsoft SEAL's security guidance](https://github.com/microsoft/SEAL/blob/main/SECURITY.md).

### Client ceremony

Generate signing keys on each actual contributor's own machine. Passphrase files must be owned by the current user and mode `0600`; use a secret manager or an existing securely provisioned local file. The CLI writes password-encrypted PKCS#8 files exclusively and never prints private key material:

```sh
python scripts/threshold_vault.py keygen --kind ed25519 \
  --password-file contributor.passphrase \
  --private-out contributor-signing.pem --public-out contributor-signing-public.json
```

The enrolled `members.json` is an array of objects with `member_id`, `tenant_id`, `owner_id`, `diversity_group`, and `signing_key`. The latter is the canonical base64url `public_key` from each independently exchanged public-key file. The caller supplies actual authenticated owner and tenant identifiers; inventing accounts in a manifest does not authorize gateway access.

The custodian creates the signed manifest, public context, password-encrypted private context and optional ready-to-submit API payload:

```sh
python scripts/private_exchange.py create-cohort \
  --members members.json --custodian "$CUSTODIAN_MEMBER_ID" \
  --signing-key contributor-signing.pem --password-file contributor.passphrase \
  --model-sha256 "$EMBEDDING_MODEL_SHA256" --dimensions 384 \
  --expires-at "$COHORT_EXPIRES_UNIX" --threshold 0.8 --margin 0.02 \
  --acknowledge-trusted-client-research \
  --manifest-out cohort.json --public-context-out cohort-public.json \
  --private-context-out cohort-private.enc.json --api-import-out cohort-import.json

python scripts/private_exchange.py contribute \
  --cohort cohort.json --public-context cohort-public.json \
  --trusted-custodian-key custodian-signing-public.json \
  --member "$CONTRIBUTOR_MEMBER_ID" --signing-key contributor-signing.pem \
  --password-file contributor.passphrase --embedding selected-embedding.json \
  --model-sha256 "$EMBEDDING_MODEL_SHA256" --release --output contribution.json
```

`selected-embedding.json` is a numeric array of the declared dimension, produced locally from the exact enrolled model artifact. The CLI validates and normalizes it; it does not infer which document or model actually generated it. The encrypted private context uses scrypt (`N=32768,r=8,p=1`) plus AES-256-GCM, bound to the signed cohort and public-key fingerprint. Never upload that file or a client signing key.

After explicitly exchanging signed contribution files, public evaluation can run on the dedicated gateway worker or locally:

```sh
python scripts/private_exchange.py evaluate \
  --cohort cohort.json --public-context cohort-public.json \
  --trusted-custodian-key custodian-signing-public.json \
  --contributions contribution-1.json contribution-2.json contribution-3.json \
  --output evaluation.json

mkdir -m 700 cohort-finalizations
python scripts/private_exchange.py finalize \
  --cohort cohort.json --public-context cohort-public.json \
  --trusted-custodian-key custodian-signing-public.json \
  --contributions contribution-1.json contribution-2.json contribution-3.json \
  --evaluation evaluation.json --private-context cohort-private.enc.json \
  --signing-key contributor-signing.pem --password-file contributor.passphrase \
  --state-directory cohort-finalizations --output alert.json
```

If private decryption fails after the one-shot reservation, the client will not automatically retry that cohort. All output files use exclusive creation; existing files are not overwritten. Client memory is ordinary process memory: Python does not supply a key-erasure proof or guaranteed zeroization.

## 2. Threshold envelope vault

### Construction

The owner's client generates an independent random 256-bit payload key and wrapping key. AES-256-GCM encrypts the payload and wraps the payload key. The wrapping key is split into two independent 128-bit Shamir sharings using the pinned PyCryptodome implementation. A recipient's share concatenates its matching pieces; any `t` distinct matching recipients reconstruct the complete wrapping key. Both halves use independently generated polynomial coefficients.

Each share is encrypted to its recipient using a fresh ephemeral X25519 key, HKDF-SHA256 and AES-256-GCM. AAD binds the protocol, full vault-header digest, recipient, share index, ephemeral key and recipient public key. The owner signs the complete package with Ed25519. The owner/tenant, payload size, recipients, threshold, deadlines, intended recovery public key and platform release-authority key are committed by that signature.

The gateway receives only that package. It does not generate or reconstruct shares. The client that originally seals the package transiently knows the wrapping key and shares; this is a dealer-based protocol, not distributed key generation or verifiable secret sharing.

The implementation accepts 2–16 recipients, a threshold from 2 to `n`, distinct recipient identities/encryption/signing keys, and a payload of at most 4 MiB. AEAD authenticates final recovery. A malicious enrolled recipient can withhold or supply a bad signed share and prevent a particular recovery attempt; the client does not search combinations or expose per-share validity oracles.

### Atomic policy and certificates

`threshold.register` requires the `memory` consent and pins the deployment's actual Ed25519 receipt key. Registration and a single-use package commitment publish atomically with the task result. The controller records the consent revision and source lineage and schedules a durable release task for the deadline.

`threshold.heartbeat` requires the expected revision, a live source and the same current consent revision. An armed, not-yet-due vault may extend its deadline up to expiry; a heartbeat never shortens the deadline. It schedules a replacement release job. Superseded jobs fail their revision check. `threshold.release` performs an atomic state/revision check and issues a short policy-event certificate only when due. `threshold.cancel` remains available after consent withdrawal and does not need to decrypt the package. Terminal states do not revive when consent is re-enabled.

The authenticated owner endpoint `GET /v1/sovereign/threshold/{vault_id}` returns current policy metadata. In the released state, while the original consent/source ancestry remain valid and before package expiry, it can issue a fresh five-minute release certificate. Every retrieval is audited. The certificate binds package hash, vault/tenant/owner, release revision, deadline, intended recovery key, issuance, expiration and a nonce. The offline verifier accepts at most fifteen minutes and checks its independent owner and release-key pins; the shipped controller issues five minutes.

Each actual recipient retrieves the **same certificate** through an authorized owner/delegate handoff, validates it, opens only its own share, and creates a signed capsule encrypted to the fixed recovery public key. Capsules bind the exact certificate digest. A reissued certificate requires a fresh round of recipient capsules; old and new rounds cannot be mixed. `--expected-revision` must match the authenticated policy state.

This owner-authenticated retrieval is not a complete unattended succession or third-party handoff service. A recovery delegate needs a separately authorized channel to obtain the encrypted package, fresh certificate and recipient releases. The application supplies no automatic email delivery, identity-proofing or emergency-account delegation.

### Offline commands

Generate separate X25519 encryption and Ed25519 signing keys for each recipient, and an X25519 recovery key on the intended recovery machine. Reuse the `keygen` command with the corresponding `--kind`. `recipients.json` contains `recipient_id`, `encryption_key` and `signing_key`; `policy.json` contains `not_before`, `expires_at`, `heartbeat_seconds`, `recovery_public_key` and `release_authority_key`. Unix timestamps are integer seconds. Obtain and verify the deployment receipt key independently before sealing.

```sh
python scripts/threshold_vault.py seal \
  --input confidential.bin --tenant "$TENANT_ID" --owner "$OWNER_ID" \
  --recipients recipients.json --threshold 2 --policy policy.json \
  --owner-key owner-signing.pem --password-file owner.passphrase --output vault.json

python scripts/threshold_vault.py inspect \
  --package vault.json --trusted-owner-key owner-signing-public.json

python scripts/threshold_vault.py release-share \
  --package vault.json --trusted-owner-key owner-signing-public.json \
  --certificate release-certificate.json --trusted-release-key platform-release-public.json \
  --expected-revision "$RELEASE_REVISION" --recipient "$RECIPIENT_ID" \
  --encryption-key recipient-encryption.pem --signing-key recipient-signing.pem \
  --password-file recipient.passphrase --output recipient-release.json

python scripts/threshold_vault.py recover \
  --package vault.json --trusted-owner-key owner-signing-public.json \
  --certificate release-certificate.json --trusted-release-key platform-release-public.json \
  --expected-revision "$RELEASE_REVISION" --recovery-key recovery.pem \
  --password-file recovery.passphrase --shares recipient-1-release.json recipient-2-release.json \
  --output recovered-confidential.bin
```

Only the final client writes recovered plaintext, to a new mode-`0600` file. No plaintext key/share export command exists. Private input paths reject symlinks and unsafe ownership/modes on POSIX; JSON readers reject duplicate keys and nonfinite values.

**Expiration, heartbeat and cancellation are server/client policy checks, not time-lock cryptography or deletion.** A sufficient colluding quorum with saved keys and ciphertext can reconstruct outside this software's policy. Released keys and exported capsules cannot be recalled. Backups and copied private keys remain the operator's responsibility. Revocation stops new in-platform processing and certificate issuance; it does not erase previously exported artifacts or prove that nobody retained bytes.

## Operation contract

Submit these operations through the existing encrypted sovereign task API. Gateway responses return owner-private record identifiers; export ciphertext through the authenticated record endpoint and distribute it only through an authorized channel.

| Operation | Consent | Payload / result |
|---|---|---|
| `exchange.import_cohort` | `shared_patterns` | Signed `cohort`, `public_context`, pinned `trusted_custodian_key`; returns cohort record ID |
| `exchange.import_contribution` | `shared_patterns` | `cohort_record_id`, signed `contribution`, optional own `source_ids`; returns contribution record ID |
| `exchange.evaluate` | `shared_patterns` | `cohort_record_id`, all `contribution_record_ids`; returns encrypted `evaluation` and record ID |
| `exchange.finalize_alert` | `shared_patterns` | `cohort_record_id`, `evaluation_record_id`, signed client `alert`; returns coarse verdict and record ID |
| `threshold.register` | `memory` | Signed `package`, pinned `trusted_owner_key`, optional own `source_ids`; returns armed state, revision, record ID and scheduled task |
| `threshold.heartbeat` | `memory` | `vault_id`, `expected_revision`; returns new revision and deadline |
| `threshold.release` | `memory` | `vault_id`, `expected_revision`; due-only released state and signed certificate |
| `threshold.cancel` | None | `vault_id`, `expected_revision`; atomic terminal cancellation |

Foreign exports may be imported only by an enrolled member; an imported foreign contribution cannot claim local document lineage. Own source references remain owner checked and revocable. Withdrawal cannot automatically propagate across copies that another participant already exported; that is a protocol/deployment governance limitation, not an implicit grant to share more data.

## Verification and primary references

Executed in the authoring environment with the optional libraries installed:

```text
PYTHONPATH=backend pytest -q tests/test_v4_crypto.py
65 passed, 1 warning in 12.78s
```

There were no skipped crypto tests. The warning is the environment's existing pytest/anyio `CallSpec2` deprecation. All four Python modules/CLIs compiled. The optional hash-lock install dry run found both required versions installed and no changes necessary; that dry run is not a fresh wheel installation. The exchange CLI test executes a complete synthetic local ceremony through `create-cohort`, three `contribute` commands, `evaluate` and `finalize`, including the password-encrypted private-context file and public-only API payload.

The focused tests execute actual AES-GCM, X25519, Ed25519, Shamir and TenSEAL operations. Coverage includes all 2-of-3 threshold combinations, a signed malformed share reaching final AEAD rejection, wrong owner/recipient/authority/recovery keys, duplicate and mixed shares, certificate expiry/revision, secret-context admission rejection, 384-dimensional encrypted dot products, inability of a public context to decrypt, deterministic recomputation, native subprocess evaluation, replay/scope checks, metadata-before-decrypt limits, encrypted client keys, exclusive output files and local recovery. Missing optional libraries cause corresponding tests to skip; a skip is not crypto qualification.

No real multi-party deployment, hostile-client security proof, native-parser fuzzing campaign, hardware enclave, browser hardware key, live cloud KMS, internet-scale workload, cryptographic deletion or formal protocol audit was performed for this slice. Database concurrency/authorization and worker-lane tests belong to the integrated V4 validation record.

Primary documentation consulted:

- [OpenMined TenSEAL implementation and tensor operations](https://github.com/OpenMined/TenSEAL).
- [Microsoft SEAL security model and ciphertext caveats](https://github.com/microsoft/SEAL/blob/main/SECURITY.md).
- [PyCryptodome secret-sharing API](https://www.pycryptodome.org/src/protocol/ss). This code deliberately uses two 16-byte splits; that path was executed against the pinned 3.24.1 package.
- [Cryptography X25519 key agreement](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/x25519/).
- [Cryptography authenticated encryption](https://cryptography.io/en/stable/hazmat/primitives/aead/).
- [Cryptography key-derivation functions](https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/).
