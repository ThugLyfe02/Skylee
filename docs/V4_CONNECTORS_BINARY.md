# V4: enrolled connectors and static file intelligence

V4 adds three connector operations, bounded ELF/PE/PCAP/PCAPNG/SQLite ingestion, explicit static inspection operations, and a separate optional path for Ghidra and tshark. No connector or deeper analyzer is enabled by default. There are no additional Python dependencies for the static readers or compiler.

The compiler reads an uploaded OpenAPI description as untrusted data. An independent operator policy supplies the actual destination, allowed operations, owner, expiry, approved specification digest and optional secret reference. A description's `servers`, security flows, examples and documentation cannot authorize network access. GET alone is not evidence of a side-effect-free operation; an operator must review and attest each selected operation. The implementation cannot prove that a remote server honors that attestation.

## Operations

| Operation | Input | Result and authority |
|---|---|---|
| `connector.compile` | `spec_file_id`, `connector_id` | Closed request/response contracts, deterministic `connector.ts` client source, specification/contract/policy fingerprints. Requires current owner-bound operator enrollment; no network or secret lookup. |
| `connector.validate` | `connector_record_id`, `operation_id`, `parameters` | Strict validation and request digest. No network or secret lookup. |
| `connector.execute` | Same as validate | One enrolled read-only GET, bounded validated JSON result. Requires `artifact_execution` consent and current owner-bound enrollment. |
| `binary.inspect` | `file_id`; optional `include_strings`, `max_strings`, `max_symbols` | Static ELF/PE headers, sections, imports, declared function metadata and optional bounded ASCII strings. Unknown byte formats get an opaque summary. |
| `pcap.inspect` | `file_id`; optional `max_packets` | PCAP/PCAPNG framing, packet counts, IP/transport protocol counts, destination-port histogram, truncation/coverage limits. |
| `sqlite.inspect` | `file_id`; optional `include_schema_sql`, `max_pages` | Database/header metadata, schema objects and bounded physical B-tree row counts. No SQL execution or data-row values. |
| `analysis.deep` | `file_id`, `analyzer`: `tshark` or `ghidra` | Fixed analyzer program through the separately enrolled mTLS gVisor broker. Requires `artifact_execution` consent; unavailable without exact image/program enrollment. |

All task inputs reject unrecognized fields. Connector inputs accept no URL, header, token, username, password, executable source or override credential. Parameters contain only `path` and `query` maps. Static operations use owned source file IDs, not arbitrary filesystem paths or file bytes embedded in a task.

Before reading/decrypting source bytes, the operation calls `Store.describe(..., kind="source.file")` and checks MIME, byte count and SHA-256. It then compares actual bytes with the admitted metadata. Source IDs become provenance parents of encrypted result records. Existing consent, task-generation, lease and source-liveness publication barriers remain in force. Deleted or withdrawn source files invalidate dependent artifacts through the existing lineage system. Raw source bytes and connector secrets are never submitted to an external language model.

## Connector enrollment

`settings.connector_policies` / `SKYLEE_CONNECTORS_JSON` contains a JSON list of `ConnectorPolicy` records. The default is `[]`. The configuration is trusted operator infrastructure; tenants and generated code must not modify it.

Each entry has these exact fields:

| Field | Meaning |
|---|---|
| `connector_id` | Unique identifier matching `[A-Za-z][A-Za-z0-9_]{0,63}`. |
| `tenant_id`, `owner_id` | Exact authorized tenant and owner UUIDs. Credentials are not a shared capability for all users. |
| `origin` | Exact lowercase public HTTPS origin, such as an independently reviewed API origin. No port, user information, path, query, fragment, IP literal or internal hostname. |
| `base_path` | Optional fixed normalized prefix, default empty. No parameters, encoded delimiters, traversal or trailing slash. |
| `spec_sha256` | SHA-256 of the exact uploaded JSON specification bytes. Whitespace changes require reapproval. |
| `approval_sha256` | Digest of independently retained approval evidence. This binds a record to evidence; it does not authenticate the evidence's issuer or prove the service is safe. |
| `expires` | Timezone-aware approval expiry. |
| `operations` | One to 32 exact `{operation_id, method: "GET", path, read_only_attested: true}` entries. `path` must match the OpenAPI path; the origin/base path always come from policy. |
| `auth_mode` | `none` by default, or `bearer` / `api_key`. |
| `secret_ref` | Required for authenticated modes; an environment reference matching `SKYLEE_CONNECTOR_SECRET_[A-Z0-9_]{1,64}`. It is a reference in operator configuration, never a task credential. |
| `auth_header` | For `api_key`, an explicitly enrolled safe header name. Bearer uses `Authorization`. Routing/framing/cookie/proxy headers are prohibited. |
| `max_response_bytes` | 1 KiB–1 MiB, default 256 KiB. |
| `timeout_seconds` | 1–30 seconds, default 15, further bounded by approval expiry. |

Use a deployment secret manager to supply the referenced value only to the connector worker. The service reads its current value for one attempt; it does not put that value in a task, contract, result, database record, receipt, client source or ordinary log. It never falls back to model-provider credentials. Rotation is observed on the next attempt. A dedicated reference is not a substitute for a short credential lifetime, narrow remote IAM permissions and operator-controlled process configuration.

An authenticated endpoint necessarily receives the credential selected for that exact enrolled origin. Response headers and error bodies are not returned or persisted. A response reflecting the known credential in its raw or decoded JSON representation is rejected before persistence. This check is not a general secret classifier and cannot recognize arbitrary transformations of a secret by a compromised approved service. Treat the approved service itself as a credential trust boundary.

Approval evidence should cover the precise account/identity, endpoint, specification revision, selected operations, read-only semantics, permitted parameter ranges, data disclosure, retention and geography. In particular, reject GET endpoints that perform mutations, execute arbitrary queries, accept credentials as parameters or act as unrestricted proxies. The code never infers safe behavior from an HTTP method or an operation's name.

### Compile and use the contract

Upload the reviewed specification as `application/json`, `application/openapi+json` or `text/plain`, then submit:

```json
{
  "operation": "connector.compile",
  "payload": {
    "spec_file_id": "<owned-upload-uuid>",
    "connector_id": "<enrolled-connector-id>"
  }
}
```

The angle-bracket values describe required operator/user identifiers; this example is not a deployment enrollment. Use the normal sovereign-task envelope, including its required idempotency key.

The result contains an encrypted `connector.contract` record and deterministic TypeScript source. Its `createConnector(recordId, transport)` function supplies typed operation inputs and outputs. The application supplies a transport that submits `connector.execute`, polls the owned task, and returns the validated result's `data` field. The generated artifact has no generic fetch, origin override, token argument or host execution hook. It is ordinary reviewable client code; this service does not evaluate it.

Both validation and execution reauthorize the contract record and specification, reread the admitted specification, recompile against the current policy, and compare contract fingerprints. Changing enrollment requires recompilation. Execution rechecks consent and the task/source publication fence before its attempt, then checks policy/consent again before publication. A check cannot retract a request already sent to a service; policy withdrawal prevents subsequent execution/publication when observed.

### Supported OpenAPI subset

The compiler accepts UTF-8 **JSON** OpenAPI 3.0.x and 3.1.x descriptions of up to one MiB. It resolves bounded acyclic local `#/components/...` references. It does not fetch remote references. Selected operations support nonnullable scalar path/query parameters with the standard scalar `simple` / `form` serialization. Parameter names that identify credentials are rejected. Header/cookie parameters, GET bodies, callbacks and arbitrary request fields are unsupported.

Successful responses require explicit numeric 2xx status codes and `application/json`; an explicitly empty 204 response is supported. The compiler enforces explicit JSON types, required fields, closed objects, arrays/items, enums, version-appropriate nullability, scalar `const` in 3.1, numeric bounds and bounded lengths. Implemented formats are UUID, ISO date, timezone-aware date-time, int32/int64, float and double. Integers are restricted to the JavaScript interoperable exact range of ±(2^53−1), including declared int64 values.

Object schemas are closed in the compiled contract: omitted `additionalProperties` becomes false, and explicit unrestricted/additional schemas are rejected. This intentionally narrows a permissive description. Defaults are not inserted or coerced. Unsupported validation keywords, including arbitrary regular expressions, combinators, recursive references and unevaluated-property semantics, fail explicitly instead of silently weakening validation. String/array/runtime structure bounds may be stricter than the source schema. Postman collections, GraphQL schemas/queries, YAML, multipart content, pagination links, automatic continuation and streaming APIs are not implemented.

The actual executor independently resolves the enrolled hostname and rejects the entire DNS answer set if any answer is nonpublic, reserved, loopback, link-local or a prohibited translation/tunnel address. It connects to one validated numeric IP while verifying TLS against the original hostname. It does not resolve the hostname again inside the connection. There are no redirects, proxy-environment settings, cookie jar, response-link following or automatic retries. It sends no request body. It rejects compressed responses, oversized or inconsistent lengths, unknown statuses and invalid/oversized JSON before persistence.

At most four connector workers can be occupied. Cancellation aborts the connection; a worker slot remains held until the underlying operation actually finishes. DNS resolution is not forcibly killable, so a stalled resolver can consume a bounded slot until it returns; the cancelled operation checks its cancellation/deadline before transmitting. Egress network policy and trusted DNS remain independent deployment controls.

## Static upload and inspection

`binary_intelligence.MIMES` exports the accepted set for upload/parser integration:

- ELF/PE/opaque: `application/octet-stream`, `application/x-elf`, `application/x-executable`, `application/x-dosexec`, `application/vnd.microsoft.portable-executable`.
- Captures: `application/vnd.tcpdump.pcap`, `application/pcap`, `application/x-pcapng`, `application/pcapng`.
- SQLite: `application/vnd.sqlite3`, `application/x-sqlite3`.

`ingestion_pages(data, mime)` returns a logical page containing bounded JSON metadata. It fits the existing upload → queued parse → encrypted page/index → ready workflow. Generic octet-stream inputs with a known capture or SQLite signature use the corresponding reader. Ingestion omits raw ASCII strings, SQL definitions, row values, packet payloads and decompilation. Explicit inspection operations can include bounded strings or schema SQL at the owner's request. These remain untrusted source text, even when a parser successfully read them.

Local inspection accepts at most 16 MiB. Fixed parsers check offsets/counts before slicing and bound traversal:

| Reader | Actual output | Limits and interpretation |
|---|---|---|
| ELF | 32/64-bit, both endiannesses; header, program/section tables, section permissions, stack flag, declared function/import symbols, dynamic `DT_NEEDED` names. | Up to 4,096 sections/segments; bounded symbol scan/output. Functions come from symbol tables; stripped or obfuscated functions are not recovered. No disassembly, load, relocation, signature verification or execution. |
| PE | PE32/PE32+, COFF/optional header metadata, section permissions, RVA mapping, named exports, import library/function/ordinal records, ASLR/NX flags. | Up to 96 sections and bounded descriptor/thunk/export tables. Entry/export metadata is not recovered control flow. Flags do not prove mitigation effectiveness; timestamps are unverified. Authenticode is not validated. |
| PCAP | Classic microsecond/nanosecond headers in either byte order and complete bounded packet records. | Packet length ≤ one MiB; reports truncated tails and unprocessed bytes rather than counting incomplete records. |
| PCAPNG | Section headers with per-section endianness, interface descriptions, timestamp resolution/offset, enhanced/simple/legacy packet blocks; bounded unknown-block accounting. | No more than 16 sections, 64 interfaces per section, 100,000 blocks and two MiB per block. Unsupported custom blocks are not interpreted. |
| Packet headers | Ethernet (including two VLAN tags), raw IP, Linux cooked v1/v2; IPv4/IPv6 and bounded extension headers; TCP/UDP/ICMP/ESP counts and destination ports. | No application dissectors, DNS lookups, address export, reassembly, decryption or packet payload text. Default 10,000 inspected packets; explicit maximum 50,000. Counts describe the inspected subset. |
| SQLite | Main-file header, text encoding, `sqlite_schema` table/index/view/trigger metadata, definition hashes, physical ordinary/WITHOUT ROWID B-tree row counts. | Fixed Python reader; no sqlite3 connection, SQL evaluation, virtual-table execution, extension loading or row-value sampling. Default shared 2,048-page budget, maximum 8,192; exhausted counts are labeled lower bounds. Schema limited to 256 objects and bounded overflow chains. |

SQLite inspection describes the supplied main-file snapshot. A missing WAL/rollback journal can affect transactional freshness; the report does not claim current-state recovery, SQL `integrity_check`, full corruption detection or view results. Views/triggers remain declarations. Unknown binary formats receive size/digest/entropy and explicitly optional string metadata; an opaque report is not successful executable recovery or a malware verdict. Truncated or budget-limited reports disclose their limits.

## Optional deeper analysis

The service contains a fixed `ANALYZER_PROGRAM` in `binary_intelligence.py`. It is sent only to the existing isolated broker; there is no worker/API subprocess or shell fallback. The program invokes fixed paths and arguments:

- tshark reads only `/input/data/subject.bin` using `-n -r`, inspects at most 2,000 frames and aggregates frame sizes/protocol names. It does not capture a live interface, resolve names, export addresses, output payloads or accept a user-supplied filter/argument.
- Ghidra imports the selected ELF/PE as data into a temporary project, uses bounded analysis and the supplied `BoundedFunctions.java` postscript, and deletes the project. The script reports up to 128 functions and attempts up to 16 one-second decompilations, each capped at 4,096 characters. A decompilation is a reconstruction, not recovered original source or proof of behavior. Analysis timeouts and truncation are reported.

`infra/analysis/Dockerfile.runtime` builds from an **operator-supplied, digest-pinned base image** that already contains `/usr/local/bin/python`, `/usr/bin/tshark`, a compatible JDK and `/opt/ghidra/support/analyzeHeadless`. It adds the fixed Java script. The build performs no downloads. Resolve, review and pin the actual tool/dependency versions, image digest, licenses and vulnerability evidence in the deployment environment. The ordinary sandbox Python image does not contain these tools.

Configure the existing mTLS broker, CA/client certificate/key, `SKYLEE_RUNSC_SHA256` and `SKYLEE_SANDBOX_IMAGE` as described in `V3_EXECUTION.md`. Add `settings.analysis_policies` / `SKYLEE_ANALYZERS_JSON` entries with `analyzer`, exact `tenant_id`/`owner_id`, digest-pinned `image`, `program_sha256` and timezone-aware `expires`. The image must match the broker's enrolled image; the program digest must equal the actual shipped fixed source:

```sh
PYTHONPATH=backend python - <<'PY'
import hashlib
from skylee.sovereign.binary_intelligence import ANALYZER_PROGRAM
print(hashlib.sha256(ANALYZER_PROGRAM.encode()).hexdigest())
PY
```

Deep input is capped at three MiB and first checked by a local signature/parser pass. Requested sandbox limits are 55 seconds, 512 MiB RAM, one CPU, 64 PIDs, 4 KiB captured output and one report of at most 256 KiB. Ghidra/JDK startup and realistic samples may not fit these limits; failures remain failures, with no host fallback or invented result. Qualify the exact analyzer image and resource envelope on actual gVisor before enrolling it. The sandbox has no network and no host credentials. Software identity/digest checks are not hardware attestation or a proof that an analyzer cannot be exploited.

The service accepts only a source-digest-bound `report.json` from a completed broker run. It validates the existing broker request/artifact digests, checks enrollment again and publishes an encrypted source-linked record. Analyzer output is still untrusted data for later synthesis. Raw stdout/stderr are not copied into the report.

## Verification and primary references

Run the focused suite:

```sh
PYTHONPATH=backend pytest -q tests/test_v4_connectors_binary.py
```

The authoring run passed 68 tests. Fixtures include valid generated ELF/PE structures, classic PCAP variants, PCAPNG section changes, real SQLite-created main files with interior pages/overflow/WITHOUT ROWID tables, compile/response rejection, exact source metadata/lineage checks, dedicated-secret reflection rejection, DNS pinning and cancellation-worker backpressure. Transport fixtures are test-only. There were no live connector service calls or actual tshark/Ghidra/gVisor executions in this focused run. The result is not a cloud/production certification or analyzer benchmark.

Primary specifications and tool references consulted during implementation:

- [OpenAPI 3.1.1](https://spec.openapis.org/oas/v3.1.1.html), including parameter serialization, local references and schema semantics. The supported feature subset is stated above; the implementation does not claim universal OpenAPI conformance.
- [ELF header](https://gabi.xinuos.com/elf/02-eheader.html) and [ELF symbol table](https://gabi.xinuos.com/elf/05-symtab.html).
- [Microsoft PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
- [PCAP capture format draft](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-06.html) and [PCAPNG draft](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.html). These are Internet-Draft references, not asserted final RFCs.
- [SQLite database file format](https://www.sqlite.org/fileformat.html), including main-file/WAL boundaries, B-tree pages, record encoding and schema storage.
- [tshark manual](https://www.wireshark.org/docs/man-pages/tshark.html).
- [Ghidra headless analyzer reference](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md).
