# V4 focused security and correctness review

Review date: 1 December 2026 (America/New_York; some execution logs are dated 2 December in UTC). This records a focused review of the working V4 implementation and the executable checks performed during that review. It is not a production security certification or a cryptographic protocol audit.

## Scope

The review covered the publication transaction and durable replay claims; threshold registration, heartbeat, release, cancellation and delayed jobs; source authorization and metadata admission; exact-quote selection; canary issuance and selected-variant inspection; multilingual literal preservation and public retrieval; utility fitting and approved-profile expiry; and connector/analyzer enrollment.

Reviewed implementation included `frontier_state.py`, `frontier_common.py`, `canary.py`, `insights.py`, `multilingual.py`, `twin.py`, `common.py`, `controller.py`, `service.py`, `lineage.py`, `store.py`, configuration/parser wiring, and `db/frontier_schema.sql`. The cryptographic review also read `private_exchange.py`, `threshold_vault.py`, and both corresponding client scripts. Connector and binary analysis checks covered their enrollment, metadata and publication boundaries.

No real external egress, cloud operation, deployment, or separate PostgreSQL process was performed by this review.

## Findings and implemented fixes

| Finding | Severity | Implemented correction | Regression evidence |
|---|---|---|---|
| A translation or expanded query could retain every original marker while adding an invented URL or source citation. The output check examined newly added numbers but did not examine newly added links/citations. | Medium | `multilingual.restore` now rejects any new protected literal after the expected markers are removed. Existing marker multiplicity and exact restoration checks remain in place. | Injected URL, record citation, rule citation and document citation are rejected; original links, citations and numeric values round-trip exactly. |
| An approved utility profile could expire during its dependent fit read, evidence revalidation, inference, source-lock waits, or result encryption. Its expiry was initially checked only before loading the fit. | Medium | `active_profile` registers its deadline and rechecks it after the fit read. `profile_context` checks again after revalidation. `ServiceContext` carries publication deadlines, checks the database clock after source locks, and the final task update checks the deadline again. | A deterministic clock advances during the fit read and the operation fails. A separate fixture advances the authoritative database time during source-lock acquisition and publication fails. |
| A threshold transition sampled time before waiting for its vault row lock. If a preceding holder rolled back after a deadline, the unchanged revision could be processed using stale time. Expiry also needed to survive the later task-result encryption step. | Medium | Transition time is sampled after the vault row lock. Registration and transition SQL contain current-clock predicates. A released transition carries the vault expiry into the final publication deadline; a heartbeat carries the original release deadline. Expired and cancelled terminal transitions remain executable. | A row-lock fixture crosses expiry without changing the revision and produces `expired`, with no certificate. A live release is checked for propagation of its deadline to final publication. |
| Connector and deep-analyzer approval checks could pass before an awaited store or publication step, then expire before the final task result was published. | Medium | Both enrollment helpers call `ctx.require_valid_until(policy.expires)`. The same helpers already run again after the remote connector/analyzer response, so both the post-response check and final database publication remain bound to approval expiry. | Both enrollment types are admitted while live, then denied by the final publication fence when database time has passed expiry. Connector compilation also records the approval deadline. |

The fixes above are implemented. The focused review did not identify another concrete high- or medium-severity defect in the reviewed paths after these changes, within the boundaries below. This statement is limited to the inspected working tree and executed tests.

## Authorization and protocol observations

### Durable effects and threshold state

Replay claims are inserted with unique owner/tenant/namespace/nonce keys in the same publication transaction as the task result. A collision aborts the transaction rather than replacing the prior statement. The worker role receives no update/delete grant on these claims. Source revocation therefore does not make an already consumed statement reusable.

Threshold registration stores the original memory-consent revision. Release and heartbeat compare against that revision and reauthorize the package and its ancestry. Cancellation does not depend on continued content consent. The state transition uses a locked row, an expected revision, terminal-state checks, and a database trigger that prevents changes to the package, original consent, recipients' recovery policy and other immutable bindings. Delayed release jobs are written through the transaction's durable outbox, with obsolete queued release work superseded when a heartbeat advances the revision.

The offline protocol binds the package owner and tenant, exact signed package digest, recovery key, release policy authority, release revision and validity window. Recipient releases also bind the exact certificate digest, recipient identity and share index. The supplied recipient/recovery CLI requires an expected revision obtained through an authenticated state read. Certificate expiry and consent withdrawal do not erase recipient-held private keys, previously exported packages or recovered plaintext.

### Optional encrypted cohort computation

The review found consistent member/tenant/owner, cohort, model, context, contribution and evaluation bindings. The fixed evaluation requires one signed contribution from every enrolled member; subset and individual pair-score operations are absent. Public context admission rejects private-context fields before persistence. Native work additionally checks the pinned parameter identity, key fingerprint and vector size, and runs with bounded input/output, CPU, memory and wall time. Cancellation terminates the subprocess process group.

The cryptographic path remains an experimental protocol for trusted enrolled clients. It uses one CKKS custodian key, and that custodian can decrypt individual vectors. Signatures authenticate origin; they do not prove honest model execution, normalized encrypted inputs, independent organizations, or malicious-ciphertext safety. The native subprocess is a resource boundary, not a security sandbox. The dedicated worker lane and documented restricted deployment are prerequisites, not a proof of parser safety. The coarse convergence verdict is not an exact score, a confidence interval, differential privacy, MPC, or a proof of semantic truth.

Cohort, contribution and alert deadlines now enter the publication deadline mechanism. Evaluation validity is bounded by the earliest contributor expiry, and an imported alert may not outlive that evaluation window.

### Source material and semantic claims

The reviewed source readers authorize owner-scoped descriptors and admit byte limits before payload decryption or file download. Cryptographic record kinds are excluded from language-model evidence. Quote selection checks a payload digest, canonical JSON-pointer traversal and an exact nonempty source substring; this verifies the quotation rather than its truth or entailment. Sensitive/opaque field exclusions are enforced during pointer traversal.

Canary inspection is limited to explicitly selected owner-authorized issuance records. A matching visible token can be copied into another document or removed. The report distinguishes an exact issued artifact from a token match and does not claim that a named recipient caused disclosure. Canary issuance preserves the original numeric text rather than making secret numeric edits.

Utility fitting uses the declared pairwise features and a fixed held-out gate. It rejects repeated decision groups, repeated context/choice pairs, and overlapping explicitly declared source identifiers across its partitions. Group independence, source completeness and feature quality remain owner assertions. The reusable user-owned holdout is not a hidden certification set, and its result does not establish expertise, factual accuracy, a recovered human utility function, or authority to act.

The divergence and categorical posterior paths distinguish mathematical calculation from factual validation. The executed checks include known Jensen–Shannon/total-variation cases and infinite KL support mismatch; they do not establish that owner-supplied observations or independence claims are true.

Connector descriptions cannot enroll an origin or credential. Operator policy fixes the origin, exact specification digest, owner, allowed operations, approval expiry and secret reference. An operator's explicit read-only attestation is required; GET alone does not prove that an external service has no side effects. Transport tests exercise IP pinning, rejected private DNS answers, bounded schema validation, cancellation and reflected-secret rejection through local fixtures.

## Executed verification

Using the review environment's virtual environment, the following four suites ran together from the repository root:

```sh
PYTHONPATH=backend pytest -q \
  tests/test_v4_frontier.py \
  tests/test_v4_review.py \
  tests/test_v4_crypto.py \
  tests/test_v4_connectors_binary.py
```

Observed result after the connector/analyzer deadline changes: **166 passed, no skips, one warning, 9.78 seconds**. The warning was the installed AnyIO pytest plugin's `CallSpec2` deprecation warning.

`tests/test_v4_review.py` supplies nine independent regression cases for the translation and deadline findings. The connector/binary suite adds approval-to-publication expiry checks for both enrollment types. The broader selected suites exercise actual AES-GCM, X25519, Ed25519, Shamir and installed TenSEAL operations; real bounded ELF/PE/capture byte fixtures; and SQLite bytes generated by a test database and then inspected through the production static reader.

The database/time interfaces in the independent deadline tests are deterministic fixtures. They verify application ordering and deadline propagation; they do not execute PostgreSQL locking, migrations, privilege grants, SQL parameter inference or worker claim functions. Those require the separate integrated database validation record.

No Ghidra, tshark, gVisor broker, external API or live model inference is represented as executed by this review. No native-parser fuzzing campaign, cryptographic formal proof, hostile-client deployment test or production performance qualification was performed.
