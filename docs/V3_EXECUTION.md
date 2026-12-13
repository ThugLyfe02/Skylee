# V3 executable verification and artifact isolation

This subsystem adds actual exact arithmetic, a certificate-producing linear solver, reproducible Monte Carlo experiments, a verifier-driven synthetic-task generator, isolated Python artifacts, a signed tool review lifecycle and in-memory patch experiments. It does not deploy generated changes, certify natural-language legal/financial interpretations, or turn a successful script into proof of general correctness.

## Execution boundaries

```mermaid
flowchart TD
    A[Owner request and explicit scope consent] --> J[Encrypted durable job]
    J --> D[Typed arithmetic and scenario interpreter]
    J --> C[Sandbox client with mutual TLS]
    C --> B[Dedicated execution broker]
    B --> P[Runtime digest and resource checks]
    P --> G[gVisor container without networking]
    G --> H[Bounded artifact validation]
    D --> V[Owner-scoped encrypted result]
    H --> V
    V --> T[Tool or mutation candidate]
    T --> R[Independent signed review]
    R --> X[Explicit approved tool execution]
    X --> C
```

The gateway and ordinary worker do not receive a Docker socket, `runsc`, privileged containers, host shell execution, or a mount of the deployed repository. All arbitrary Python runs on a separately operated execution host. No local execution fallback exists. Mathematical DSL expressions are interpreted by a finite operator switch without `eval` or `exec`.

The broker is part of the trusted computing base: it controls a Docker daemon on its dedicated host. Do not put it on the gateway/database/KMS host or grant its container access to production secrets. Docker control is effectively privileged host control. The broker protocol accepts source, bounded input bytes, tests and resource limits; it does not accept mounts, images, command-line options, environment secrets or executable paths from users.

## Operation catalog

Submit operations through `POST /v1/sovereign/tasks` with `operation`, `payload`, and a unique `idempotency_key`. Poll the returned task through the sovereign task API. Results and complete encrypted records are owner scoped. Optional uses must first be enabled through the corresponding consent endpoint.

| Operation | Consent | Actual behavior |
|---|---|---|
| `formal.solve` | Core processing | Solves bounded rational-real linear constraints and checks its returned witness or contradiction certificate. |
| `simulation.run` | `simulation` | Runs an explicitly specified seeded Monte Carlo model; reports conditional sampling uncertainty. |
| `artifact.execute` | `artifact_execution` | Sends a Python program, input bytes and optional tests only to the approved mTLS gVisor broker. |
| `tool.propose` | `artifact_execution` | Builds a tool candidate from a successful isolated run with submitted tests; records source/AST digests and runtime identity. |
| `tool.approve` | `artifact_execution` | Verifies a distinct trusted reviewer's signed manifest, independent suite/report digests, pass assertions and expiry. |
| `tool.run` | `artifact_execution` | Rechecks approval, lineage, source/runtime identity and expiry, then executes explicitly supplied inputs in gVisor. |
| `mutation.propose` | `artifact_execution` | Applies an exact-context patch to a pinned in-memory snapshot; optionally executes reproducible baseline/candidate tests in gVisor. |
| `selfplay.generate` | `training` | Generates at most 256 synthetic linear problems, correct certificates and falsified counterexample answers. It creates a dataset candidate. |

No operation activates a production prompt, changes model weights, executes a Git hook, changes the running codebase, or deploys a binary. Revoking or deleting a parent record invalidates dependent outputs through the central lineage store. Exports and already trained weights require separate lifecycle management.

## Exact formal co-processor

`formal.py` implements exact rational arithmetic and Fourier–Motzkin elimination. The solver works over real variables with rational coefficients, not integer-only variables, nonlinear equations, natural-language clauses, or an implicit domain ontology. Constants are decimal or fraction **strings**; `0.1` becomes exactly `1/10`.

Supported expression nodes are `const`, `var`, `add`, `sub`, `mul`, `div`, `neg`, `min`, `max`, and `abs`. Arithmetic evaluation supports all these nodes. The linear solver accepts only expressions that reduce to affine forms; multiplication of variable-bearing expressions, variable denominators, `min`, `max`, and `abs` are rejected there. Constraints use `le`, `ge` or `eq`. Strict inequalities are not silently approximated.

Example task payload:

```json
{
  "operation": "formal.solve",
  "idempotency_key": "5d109f76-3c71-41a4-8b8c-82ba203dd30e",
  "payload": {
    "problem": {
      "variables": ["debt", "equity"],
      "constraints": [
        {
          "id": "capital_required",
          "left": {"op": "add", "args": [{"op": "var", "name": "debt"}, {"op": "var", "name": "equity"}]},
          "relation": "eq",
          "right": {"op": "const", "value": "100"}
        },
        {
          "id": "debt_ceiling",
          "left": {"op": "var", "name": "debt"},
          "relation": "le",
          "right": {"op": "const", "value": "60"}
        },
        {
          "id": "equity_ceiling",
          "left": {"op": "var", "name": "equity"},
          "relation": "le",
          "right": {"op": "const", "value": "30"}
        }
      ],
      "check_z3": false
    }
  }
}
```

This model is infeasible. Its result includes nonnegative weights over the expanded original inequalities that sum to a contradiction, `0 <= negative`. `verify_certificate` independently recomputes that combination. A feasible result contains exact assignments checked by `verify_witness` against every original row. Neither verification routine accepts missing variables, unknown row identifiers or negative proof weights.

Bounds: 12 variables, 64 constraints, 2,048 total expression nodes, expression depth 24, 2,048-bit rational intermediates, 4,096 simultaneous generated rows and 20,000 elimination combinations. Capacity exhaustion produces an error, never a fabricated `unsat`. There is no optimization-objective or integer-feasibility claim.

`check_z3=true` additionally uses `z3-solver` if it is installed, with a 2-second/250,000-resource-unit limit and QF_LRA solver. The result explicitly reports `unavailable` or `unknown` if appropriate. A disagreement with the exact certificate fails the operation. The optional package is not required for the exact solver. Z3's arithmetic and Python interfaces are documented by [Microsoft](https://microsoft.github.io/z3guide/docs/theories/Arithmetic/) and [the Z3 Python guide](https://microsoft.github.io/z3guide/programming/Z3%20Python/Introduction/).

Natural-language extraction can be wrong. A reviewer must validate variables, units, assumptions and clause translations before relying on the result. A correct proof establishes the supplied formal proposition only.

## Scenario stress testing

`simulation.run` requires a seed, explicit assumptions, 100–20,000 samples, 1–16 named distributions and 1–8 outcome expressions. Uniform, normal, triangular and finite discrete distributions are implemented. Inputs are drawn independently. Correlation, empirically fitted shocks, agent behavior, endogenous equilibrium and market prediction are not inferred.

Metrics contain an expression and an event threshold, for example revenue minus fixed costs with the event `margin <= 0`. Reports include the mean, sample standard deviation, Monte Carlo standard error, approximate normal 95% interval for the mean, 5th/50th/95th empirical quantiles, Dvoretzky–Kiefer–Wolfowitz sampling bands and Wilson intervals for event probability. A null lower/upper quantile-band endpoint denotes an open bound at negative/positive infinity. No failed numerical sample is silently dropped.

The seed, serialized specification digest, algorithm version and Python version are retained. Total expression/input evaluation is capped at two million steps. These intervals quantify sampling error **conditional on the assumed model**; they do not quantify misspecified assumptions, structural uncertainty, real-world causal effects or future market outcomes.

## gVisor deployment

Deploy the files in `infra/sandbox/` on a separate Linux execution host with a current reviewed gVisor installation, Docker configured with the `runsc` runtime, cgroup v2 and working memory/swap/CPU/PID limits. gVisor's [installation](https://gvisor.dev/docs/user_guide/install/), [Docker integration](https://gvisor.dev/docs/user_guide/quick_start/docker/) and [networking documentation](https://gvisor.dev/docs/user_guide/networking/) describe the runtime controls. Pin and audit the complete installed runtime distribution, including companion binaries required by the chosen release.

Build `Dockerfile.runtime` with `PYTHON_BASE` set to an independently reviewed Python 3.12+ base **digest**, then publish to your private registry and record the resulting repository digest. No image tag is accepted by the broker. Pull that approved image on the execution host ahead of time; execution uses `--pull=never`.

Required execution-host configuration:

| Variable | Meaning |
|---|---|
| `SKYLEE_SANDBOX_IMAGE` | Exact private image reference ending in `@sha256:` and its real digest. |
| `SKYLEE_RUNSC_SHA256` | Actual SHA-256 of the executable configured as Docker's `runsc` runtime. |
| `SKYLEE_SANDBOX_SERVER_CERT` / `SKYLEE_SANDBOX_SERVER_KEY` | Server certificate/key issued by your private CA; certificate must match the broker DNS name. |
| `SKYLEE_SANDBOX_CLIENT_CA` | CA bundle trusted for client certificates; use a dedicated execution-service CA. |
| `SKYLEE_SANDBOX_BIND` | Private network bind address; defaults to loopback. |
| `SKYLEE_SANDBOX_SPOOL` | Private ephemeral spool; defaults to `/run/skylee-sandbox`. Use a bounded tmpfs or encrypted ephemeral filesystem. |
| `SKYLEE_SANDBOX_DOCKER` | Operator-owned Docker CLI path; defaults to `/usr/bin/docker`. |

Install the broker's Python dependencies using the repository's reviewed lock/dependency policy and provide the repository's `backend` directory on `PYTHONPATH`. `skylee-sandbox.service` supplies a hardened systemd service layout for `/opt/skylee`, a dedicated user and a private environment file. That user needs access to the execution host's Docker daemon; it must have no access to the gateway's secrets or vault. Start the broker through `python infra/sandbox/broker.py`, whose server requires client certificates. Do not bypass that entrypoint with an unauthenticated public ASGI server.

Required gateway/worker configuration:

| Variable | Meaning |
|---|---|
| `SKYLEE_SANDBOX_ENDPOINT` | Private HTTPS origin for the execution host, with no URL credentials, query or path. |
| `SKYLEE_SANDBOX_CA` | CA bundle validating the broker server. |
| `SKYLEE_SANDBOX_CLIENT_CERT` / `SKYLEE_SANDBOX_CLIENT_KEY` | Dedicated workload identity for this service. These are never passed into the sandbox. |
| `SKYLEE_SANDBOX_IMAGE` / `SKYLEE_RUNSC_SHA256` | Same approved identities expected from the broker. |

Use your network controls to permit this one mTLS service relationship. `httpx` ignores proxy environment variables and rejects redirects. No broker URL comes from an end-user payload.

Check `/healthz` using the approved client certificate. Readiness verifies real Docker resource capabilities, hashes the configured `runsc` executable and checks the installed image's repository digest. The response identifies these approved versions. This is authenticated **software identity**, not Nitro/SEV/TDX hardware attestation or proof of absence of vulnerabilities. A software hash or successful sandbox run cannot prove that an unrelated upstream provider erased data.

### Runtime constraints

Every run uses `--runtime=runsc`, `--network=none`, read-only rootfs and input mount, UID/GID 65532, no capabilities, no-new-privileges, no Docker log driver, bounded PID/CPU/memory/swap limits, restricted file descriptors/file sizes and two 16 MiB tmpfs work areas. The image and Python entrypoint are operator-selected constants. The only bind mount is that job's freshly created read-only input directory.

The in-container harness gives the program read-only inputs in `/input/data`, writable artifacts in `/out`, and a small writable `/tmp`. It captures stdout/stderr with a bounded reader, runs optional unittest files, terminates the child process group, and rejects symlinks, hardlinks, nonregular files and overlarge artifact trees. The broker imposes an outer wall deadline and force-removes the container in cleanup. Labelled expiry times plus a five-second reaper clean expired containers after broker restarts. New executions fail if runtime/cleanup control is unavailable. A failed Docker/host control plane still requires independent host monitoring and remediation; no software service can guarantee cleanup during host failure.

Limits: 128 KiB program source, 64 input files, eight test files, 4 MiB combined input/test data, 1–60 seconds requested execution time, 64–512 MiB memory, 0.1–1 CPU, 8–64 processes, 256 KiB maximum captured output, 64 output artifacts and 4 MiB total returned artifact bytes. Default returned artifact budget is 1 MiB. Two jobs are admitted per broker process; excess concurrency receives a bounded rejection rather than unlimited queueing.

The client independently validates request binding, response size, unique normalized paths, decoded lengths, artifact hashes, expected image/runtime and success status. Artifacts are untrusted downloadable data: serve them as attachments; do not embed arbitrary HTML/scripts in privileged UI origins. A supplied script/test suite can lie, skip meaningful assertions, or exploit a runtime defect. Isolation and independent review remain necessary.

## Tool review and reproducible mutation

An AST canonical fingerprint strips line-number/formatting differences to deduplicate candidates. It does not certify program safety, semantic equivalence, generalization or correctness. Exact source bytes also have a separate SHA-256.

The tool lifecycle is execution → proposal → independent signed review → explicit run. A proposal requires a successful gVisor result with tests. `tool.approve` requires an Ed25519 manifest signed under an operator-provisioned `SKYLEE_TOOL_REVIEW_KEYS_JSON` registry. Each key entry binds `key_id` to `reviewer_id` and `public_key_base64`. Reviewer identity must differ from the source owner. The manifest includes candidate ID/digest, independent suite digest, independent run ID/digest, affirmative independent/security pass assertions, expiry (maximum 31 days), and key ID. Its signature covers:

```text
ASCII("skylee-tool-release-v1") || 0x00 || canonical_JSON(manifest_without_signature_base64)
```

Canonical JSON uses sorted keys, compact separators, UTF-8 and no nonfinite numbers, as implemented by `sandbox.canonical`. Build the signed object with `ToolRelease.model_dump(mode="json", exclude={"signature_base64"})` so timestamp normalization is unambiguous. The independently operated reviewer is responsible for producing and retaining the report identified by its digest; the signature is an authenticated review attestation, not an automatic proof of its contents. A changed source, runtime, image, expired approval or revoked lineage blocks tool use.

Mutation requests pin a Python snapshot by canonical SHA-256 and carry an exact-context unified diff, purpose, base revision and separate verification tests. The patch interpreter rejects path traversal, renames, incorrect contexts/counts, invalid Python ASTs and excess resource bounds. It writes nothing to the deployed checkout. It supports additions, deletions and no-final-newline markers. Up to 16 changed files are allowed; source snapshots are capped at 512 KiB and verification tests at 128 KiB.

With `run_validation=false`, the output explicitly says `not_executed` and stores complete reproducible sandbox request manifests. With `run_validation=true`, the unchanged verification suite runs against baseline and candidate snapshots in separate gVisor executions. Results retain request hashes, output, exit status and artifact digests. Caller-supplied tests are not an independent release qualification. There is no production activation endpoint for mutation candidates.

## Verification performed and remaining gates

Run the isolated tests:

```sh
PYTHONPATH=backend python -m unittest discover -s tests -p 'test_sovereign_execution.py' -v
```

The authoring environment ran 27 tests: **26 passed, one real gVisor smoke test skipped** because Docker/runsc were unavailable. Tests cover exact arithmetic, known feasible/infeasible models, random seeded multivariable witness/certificate checks, large intermediate rationals, capacity exhaustion, malformed DSL, uncertainty reporting, verified self-play negatives, path/encoding/digest tampering, missing-runtime fail-closed behavior, broker argv isolation, exact patch application and independent signature/expiry checks. Docker command substitution is confined to one contract test and is not a runtime fallback.

On a separately provisioned execution host, set `SKYLEE_RUN_SANDBOX_TESTS=1` and run the same suite with real runtime/image pins. The actual smoke verifies the network/input mount restrictions and retrieves a generated artifact. Before production, separately exercise fork bombs, memory exhaustion, file/output saturation, container crash, broker crash/restart, deadline cleanup, mTLS rejection, revoked identities, image/runtime mismatch and malicious artifact races. Add representative independent correctness and security suites before signing tool approvals. Latency, cost reduction and improved model accuracy have not been benchmarked by these unit tests.
