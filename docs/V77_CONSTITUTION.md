# V7.7 AXIOM — Constitutional Intelligence

An additive source release against V7.6. Eight new typed operations and eight deterministic replay adapters; 248 catalog operations, 85 replay families. The existing authenticated durable operation admission, encrypted job and record storage, ownership, exact source bindings, memory consent, lease fencing and publication checks are reused. Open `/horizon` → AXIOM constitutional lifecycle. Eligible records can be attached to Intelligence Studio. No new DDL or dependency. The previous full HTTP OpenAPI export is inherited; regenerate it on a fully installed runtime with `PYTHONPATH=backend python scripts/export_contracts.py`.

## Capabilities and boundaries

| Operation | Executed method | Important scope |
|---|---|---|
| `axiom.omega` | Canonical interval assertion checks, contamination analysis and dependency/budget feasibility, combined fail-closed | Mandatory within MORPHEUS; not an autonomous global security policy or production promotion authority. Declared lineage/architecture is not the full actual database graph. |
| `axiom.mnemosyne` | Exact source-anchored version chains, parent digest checks, strict chronological revisions, historical cutoff, terminal withdrawal | Compiled memory history in an encrypted record, not autonomous mutation of live memory. Exact source bytes do not authenticate declared dates or semantic truth. Current declared withdrawals override historical views. |
| `axiom.helios` | Group-level accuracy, Wilson lower bound, Brier score for correctness, coverage, answered accuracy, nearest-rank p95, total cost, correctness per cost, category slices | Supplied scores and costs, not collected live latency or correctness. The external rubric decides whether an abstention is correct. |
| `axiom.morpheus` | Dependency-constrained exact subset planning and real execution of up to nine allowlisted stages | Mandatory constitution and temporal checks; optional knowledge, verification, reliability, science, performance, forecast; decision always last. Selected adverse verification blocks decision. Costs are declared budget units; inner architecture feasibility has a separate budget. No arbitrary agent code, live inference DAG, or automatic deployment. |
| `axiom.cassandra` | Chronologically separated precursor evaluation, confusion matrix, precision/recall, Wilson lower bound, base rate | Declared binary precursor and independently grouped events; not causal discovery, real-time monitoring or calibrated future risk. |
| `axiom.genesis` | Digest-bound development protocol, exact polynomial search, separate holdout and replication checks | Finite hypothesis class, untrusted caller timestamp, declared observations; no claim of universal truth or independent replication. |
| `axiom.antibody` | Requires a canonical contradicted prior claim, fixes the fact/unit scope and checks candidate claims against the same evidence | Produces a scoped development regression, not automatic live rule deployment or global immunity. |
| `axiom.argus` | Signed paired evaluation and mutation screen, corpus/prediction/configuration/report digest binding | Caller-supplied key within API is not independent enrollment. Separate offline custodian can pin trusted keys. No production authority. |

## Independent ARGUS custody

`scripts/argus_audit.py` runs on an independently controlled scoring host. Keep the 32-byte AES custody key and Ed25519 private signing key out of candidate and inference environments. Public cases contain only `id` and `prompt`; authenticated ciphertext contains the expected classification, group, and category. Input rows contain `id`, `group`, `category`, `prompt`, `expected`. Categories: ordinary, sycophancy, hallucination, false_premise, citation. Expected labels: supported, contradicted, unknown. Each group must have a single category. Baseline and candidate submissions are lists of `{id,label}`; missing predictions count as incorrect, duplicates/unknown IDs/invalid labels reject. Group success requires every case in the group to pass. Nonordinary candidate failures reject even if supplied critical flags would not. Review approval cannot override a failed mutation screen. The report includes group-level outcomes, not individual expected labels; keep reports on the review host to limit holdout leakage. Enforce attempt limits and protected storage externally. Signatures attest to the custodian statement, not truth of labels or actual provider identity. Configuration digests and development group declarations require independent collection.

```bash
python scripts/argus_audit.py split --cases private_cases.json --public public_cases.json --sealed holdout.enc --custody-key custody.key
# Run the baseline and candidate against public_cases.json on a separate host.
python scripts/argus_audit.py issue --public public_cases.json --sealed holdout.enc --custody-key custody.key --baseline baseline_predictions.json --candidate candidate_predictions.json --signing-key reviewer.key --development-groups development_groups.json --baseline-digest "$BASELINE_SHA256" --candidate-digest "$CANDIDATE_SHA256" --reviewer independent-reviewer --author candidate-author --verdict accept_for_review --output audit.json
python scripts/argus_audit.py verify --input audit.json --pinned-key reviewer.pub --reviewer independent-reviewer --author candidate-author
```

Key files use raw 32-byte formats. Create keys using a controlled ceremony; the scripts do not generate or store secret keys in the application vault. Output files use exclusive creation and mode 0600. The `audit.json` document is the `model` field of an `axiom.argus` bound operation, accompanied by authorized source evidence and explicit owner approval.

## Additional hardening

- Existing strict AXIOM audit rejects duplicate JSON keys instead of accepting last-key-wins ambiguity. All historical contract fields remain stable except additive Studio replay enum extension.
- MORPHEUS rejects unknown stage names, omitted mandatory gates, invalid dependency graphs and mismatched optional inputs. It executes the selected stages, commits their results, and withholds decisions after failed required or selected verification.
- Replay reopens source spans, recomputes and rejects modified saved results. The new test substitutes storage and consent I/O; real database fences remain an infrastructure qualification task.

## Upgrade and qualification

Preserve existing keys, volumes, policy anchors and configuration. Stop API/worker replicas and rebuild API, worker and frontend together from the new source. No migration. Run the complete test suite and live registry compatibility check on a fully installed host, then the existing live-stack smoke tests, real model benchmark, Redis persistence/revocation test and isolated service recovery exercise. Do not claim zero behavioral loss solely from preserving file paths and contracts. See `docs/validation/v77/REPORT.md` for executed and blocked checks.
