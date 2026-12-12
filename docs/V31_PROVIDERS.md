# V3.1: native, stateless cloud inference adapters

Skylee now has real streaming adapters for Azure OpenAI, AWS Bedrock and Google Vertex AI, integrated into the existing admission, routing, circuit-breaker and audit path. Local Ollama/vLLM, direct OpenAI and OpenRouter remain available. This change does not enroll an account, provision a resource, grant external-data permission, or certify a provider's retention behavior.

The supported interface is text messages with `system`, `user` and `assistant` roles. No request-level endpoint, credential, model override, provider file, URL retrieval, grounding, agent, tool, session, remote cache object, stored response, or automatic continuation token is forwarded. Private documents, history, memory, examples and assurance workflows remain subject to the stricter application-level external-routing gate in `main.py`.

## Request paths

| `kind` | Enrolled `base_url` | Operation and request controls |
|---|---|---|
| `local` | `http://ollama:11434/v1` or `http://vllm:8000/v1` | OpenAI-style Chat Completions, no external credentials |
| `openai` | `https://api.openai.com/v1` | Chat Completions with `store=false` |
| `openrouter` | `https://openrouter.ai/api/v1` | Chat Completions, `provider.zdr=true`, `data_collection=deny`, provider fallback disabled |
| `azure` | `https://{resource}.openai.azure.com/openai/v1` | v1 Chat Completions, deployment in `model`, `store=false`, `max_completion_tokens`, streaming usage |
| `bedrock` | `https://bedrock-runtime.{region}.amazonaws.com` | SigV4 `POST /model/{encoded_model_id}/converse-stream`, text `messages`/`system`, bounded `inferenceConfig.maxTokens` |
| `vertex` | `https://{region}-aiplatform.googleapis.com/v1` | Regional Google publisher `:streamGenerateContent?alt=sse`, `contents`, `systemInstruction`, one candidate and `maxOutputTokens` |

The braces in this table describe validated components, not arbitrary URL substitution. Configuration must exactly match the constructed HTTPS endpoint, without ports, query strings, user information, extra paths or redirects. Azure sovereign-domain variants, Google global endpoints, Bedrock China/GovCloud partitions and custom cloud proxy URLs are not enabled. Egress policy and trusted DNS must independently constrain the deployed workload.

Azure's v1 API supports a stable `/openai/v1` base without a dated `api-version`; its chat reference documents the storage and streaming token fields. [Azure v1 lifecycle](https://learn.microsoft.com/en-us/azure/foundry/openai/api-version-lifecycle), [Chat REST contract](https://learn.microsoft.com/en-us/rest/api/aifoundry/azureopenai/chat).

Bedrock uses the native [ConverseStream contract](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html). Google request and output shapes follow [streamGenerateContent](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/reference/rest/v1/projects.locations.publishers.models/streamGenerateContent) and [GenerateContentResponse](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/reference/rest/v1/GenerateContentResponse).

## Enrollment: fail closed, with an honest policy boundary

Each new cloud provider needs the existing `name`, `kind`, `base_url`, `model`, `tier`, `approval` and timezone-aware `expires`, plus:

| Field | Azure | Bedrock | Vertex |
|---|---|---|---|
| `account` | Canonical Microsoft Entra tenant UUID | Twelve-digit AWS account ID | Google Cloud project ID |
| `region` | Approved resource region | Commercial regional endpoint | Explicit regional endpoint; `global` rejected |
| `resource` | Azure resource DNS label | Omit | Omit |
| `auth_mode` | `workload_identity`, `managed_identity`, or `api_key` | `aws_chain` | `google_adc` |
| `client_id` | Canonical client UUID for identity modes; omit for API key | Omit | Omit |
| `aws_profile` | Omit | Optional dedicated SDK profile, required when ambient static AWS keys are present | Omit |
| `deployment_scope` | Must be `regional` | Omit | Omit |
| `key_env` | `AZURE_OPENAI_API_KEY` only in `api_key` mode; otherwise omit | Omit | Omit |
| `approval_sha256` | SHA-256 of independently maintained approval evidence | Same | Same |

The evidence should identify the account/project, resource, deployment/model and version, API surface, permitted geography, applicable retention controls, authorizer and validity period. `approval_sha256` binds the configured record to that evidence; it does not verify the evidence's issuer, truth, signature or continuing validity. Retain and review the evidence in the operator's governance system. All new fields participate in the existing provider fingerprint, so a configuration change invalidates a previous model qualification.

`authorized()` checks enrollment expiry and dedicated API-key availability. For workload identities, eligibility is followed by actual credential acquisition before any prompt is transmitted. Missing or expired credentials fail the attempt. Approval expiry is checked again after credential retrieval and on stream events. An in-progress request is bounded by the approval's expiry as well as the normal inference deadline.

Azure accepts an enrolled deployment name. The `regional` declaration is an operator attestation about deployment configuration, not information inferred from the resource hostname. Bedrock accepts direct foundation IDs from the compiled publisher set `ai21`, `amazon`, `anthropic`, `cohere`, `deepseek`, `meta`, `mistral`, `openai` and `qwen`; prompt ARNs, marketplace/provisioned ARNs and inference-profile prefixes are rejected. A model must actually support ConverseStream in the approved region. Vertex accepts Google Gemini publisher model IDs. A configured alias or a `revision` string alone is not proof of immutable remote weights. Qualify each deployed model and requalify after provider changes.

To validate an operator-prepared enrollment file and compute the digest of the actual evidence, run this in the backend environment. `PROVIDER_ENROLLMENT_JSON` names the real provider definition and `PROVIDER_APPROVAL_EVIDENCE` names the actual approved evidence file. The command prints the validated registry entry; it makes no network request or deployment change.

```sh
PYTHONPATH=backend python - <<'PY'
import hashlib
import json
import os
from pathlib import Path
from skylee.config import Provider

definition = json.loads(Path(os.environ['PROVIDER_ENROLLMENT_JSON']).read_text())
evidence = Path(os.environ['PROVIDER_APPROVAL_EVIDENCE']).read_bytes()
definition['approval_sha256'] = hashlib.sha256(evidence).hexdigest()
provider = Provider.model_validate(definition)
print(provider.model_dump_json(exclude_none=True, indent=2))
PY
```

Only then add the validated entry to the operator's `PROVIDERS_JSON`. The existing deployment flag `ALLOW_EXTERNAL_INFERENCE` and explicit request permission are still required. No cloud provider is enabled by default.

## Credentials and identity boundaries

### Azure

Prefer `workload_identity` for a workload with a projected federation token. Put the tenant and client UUID in the enrolled provider record and mount the token read-only at `AZURE_FEDERATED_TOKEN_FILE`. The adapter constructs `azure.identity.aio.WorkloadIdentityCredential` with these exact IDs and the public Microsoft authority. It does not fall back to a developer's CLI login, shared token cache, browser session or another provider's API key. The [WorkloadIdentityCredential reference](https://learn.microsoft.com/en-us/python/api/azure-identity/azure.identity.aio.workloadidentitycredential?view=azure-python) documents its tenant/client/token-file inputs.

For an Azure-hosted user-assigned identity, choose `managed_identity` and the explicit client UUID. The tenant/resource binding still depends on the independently reviewed IAM assignment and approval record. The adapter cannot attest that binding cryptographically.

Both identity modes request the documented Chat API scope `https://cognitiveservices.azure.com/.default`, use the asynchronous SDK, and reject tokens with less than thirty seconds remaining. The SDK performs token refresh. Developer credentials are not part of either selected mode. Identity HTTP transports disable ambient proxy settings; workload identity, metadata routes and credential configuration remain trusted operator infrastructure.

`api_key` is an explicit alternative. Mount only `AZURE_OPENAI_API_KEY`; it is sent in the Azure `api-key` header. `OPENAI_API_KEY` is never reused for Azure. The deployment and credential must belong to the resource enrolled in `base_url`.

### Bedrock

The AWS SDK credential chain supplies credentials; the adapter never accepts AWS keys from a user request. It freezes one refreshable credential snapshot, verifies the caller's AWS account using regional STS, and signs the exact inference URL/body with SigV4 for service `bedrock`. The same credential snapshot signs identity verification and inference. The account check is cached for at most five minutes and is invalidated when the access-key/session-token identity changes. Credential refresh is performed by the SDK before the snapshot is taken; expired or unavailable credentials fail closed.

**The default local stack uses `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` for MinIO. These must not be used for Bedrock.** When any ambient AWS static access-key/session-token variable is present, Bedrock rejects credential acquisition unless an explicit `aws_profile` is enrolled. Passing that profile to boto3 bypasses the environment credential provider. Mount a separate operator-controlled AWS config profile that obtains the approved Bedrock role through workload identity or an appropriate role credential source. The adapter also checks the selected profile's bounded source-profile chain and rejects `credential_source=Environment` before any assume-role request, preventing that mechanism from reintroducing MinIO keys. The separate STS account check still rejects a credential from another account.

A clean cloud workload without ambient static keys can use its web-identity, ECS or EC2 role through the standard SDK chain. Trusted SDK profile, federation and credential-process configuration remains part of the deployment's trusted computing base. Do not let generated code or tenants modify those files or the process environment.

STS is pinned to `https://sts.{region}.amazonaws.com`, has five-second connect/read timeouts and one total SDK attempt. Inference uses `httpx`, not a blocking boto3 response reader. Endpoint overrides such as `AWS_ENDPOINT_URL` do not change the inference destination; the identity client's explicit endpoint and `ignore_configured_endpoint_urls` also prevent that override. Only the native `bedrock:InvokeModelWithResponseStream` permission for the approved target, plus the identity-check access allowed by the deployment, is needed for this data path. Review current model/project IAM requirements when enrolling a model.

### Vertex

Use Google Application Default Credentials, preferably a workload identity federation configuration or the attached workload identity. Mount an operator-controlled `GOOGLE_APPLICATION_CREDENTIALS` file when federation requires it; do not put a service-account JSON private key in `PROVIDERS_JSON`. The adapter obtains the Cloud Platform scope and uses the enrolled project as the request/quota project. An identity from a different identity project can be valid if IAM explicitly authorizes the enrolled resource project; the adapter does not confuse the identity's home project with the target resource.

Credentials are loaded/refreshed in a bounded worker pool; expired credentials are refreshed before use, and a refresh that leaves less than thirty seconds of token lifetime is rejected. The refresh request transport disables ambient proxies and applies a five-second timeout per credential HTTP request. Google ADC can read operator-configured external account endpoints, so credential files and metadata services must be protected and independently allowlisted. [Google ADC reference](https://google-auth.readthedocs.io/en/latest/reference/google.auth.html).

### Environment and deployment additions

| Variable or mount | Purpose |
|---|---|
| `PROVIDERS_JSON` | Existing registry, with the additional fields above |
| `AZURE_OPENAI_API_KEY` | Azure API-key mode only |
| `AZURE_FEDERATED_TOKEN_FILE` | Read-only projected Azure workload token |
| `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` | Optional dedicated AWS SDK configuration; use workload role configuration where possible |
| `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE` | Standard clean-workload AWS federation configuration when the default chain is selected |
| `GOOGLE_APPLICATION_CREDENTIALS` | Read-only Google federation/ADC configuration when no attached identity is used |

Azure tenant/client, Bedrock account/profile, Google project, model and region come from the enrolled provider object, rather than from request input or generic endpoint environment variables. The current local Compose stack is intentionally not changed to mount cloud credentials automatically; add only the required identity/token/config mounts in an operator-controlled cloud overlay.

Runtime dependencies added to `backend/requirements.txt` are `azure-identity`, `aiohttp` and `google-auth[requests]`; boto3/botocore were already present. Cloud credential imports are lazy, so local inference does not contact cloud identity services. Generate the environment-specific dependency lock and SBOM in the release pipeline.

## Streaming, deadlines and failure behavior

Every adapter yields a common `ProviderEvent`: answer text, cumulative input/output token counts, normalized finish reason and provider's original finish reason. The router continues to yield plain text to the existing SSE and PII rehydration layer.

- Azure/OpenAI-style SSE is decoded incrementally with multi-line event support. Streaming refusal text is emitted as refusal text; internal reasoning fields are not surfaced.
- Bedrock's native AWS EventStream framing is decoded with botocore and validates both prelude and message CRCs. A malformed frame, truncated tail, error event or unsupported tool response fails the stream.
- Vertex candidate text is streamed immediately. Parts marked as thoughts are not emitted. `candidatesTokenCount + thoughtsTokenCount` is recorded as output usage; the API reports those as separate components. No continuation request is made if the provider returns a continuation token.
- `stop`, `length` and `content_filter` are the normalized terminal states. Unknown or malformed states fail instead of being reported as successful output. Provider token usage is left unknown when it is unavailable. Cost is the configured unit-price estimate when both counts are available; cache discounts, tiers, taxes and invoice reconciliation are outside this estimate.

The first-token deadline is the existing bounded 2.5-times-TTFT policy, initially 35 seconds for external models and 90 seconds locally. Heartbeats, metadata and reasoning chunks do not reset it. A 240-second total upstream deadline is shared across candidate failovers, with a 90-second maximum wait for an individual event after text begins. Credential retrieval is included in the first-event wait. Bounded Redis admission/cleanup work can add its own short timeout overhead; this is not an end-to-end latency SLO.

At most four blocking AWS/Google credential operations may occupy the credential executor. Cancelling the caller does not release its worker slot until the actual SDK operation finishes. This prevents timed-out refreshes from creating an unbounded thread queue. Native inference I/O is asynchronous and its response is closed on timeout, cancellation or client disconnect.

Inputs are limited to 256 text messages and four MiB of UTF-8 content. Individual SSE/AWS event frames are limited to one MiB; a provider response is limited to 32 MiB on the decoded transport and 250,000 emitted characters. The protocol decoders periodically yield during large buffered batches so the deadline remains cancellable.

A 429/5xx, credential-acquisition failure, HTTP 401 or transport failure **before the first answer text** can try the next enrolled, healthy, capacity-admitted provider. HTTP 400 and 403 abort immediately, because providers also use those statuses for validation, authorization and content-policy rejections; the router does not guess from a potentially sensitive error body. A model qualification pin still forbids switching providers. Once any answer text is emitted, every error raises `Interrupted`; an unrelated completion is never appended. Provider filtering without any answer aborts the request instead of trying to obtain an unfiltered response elsewhere. The existing application marks length/filter termination as interrupted. Structured repair remains bounded and local; cloud registration does not add remote tool execution or unrestricted remote repair.

## ZDR is an enrollment condition, not an adapter discovery result

Stateless API usage and `store=false` prevent the application from requesting certain forms of provider persistence. They do not verify contractual retention, safety retention, platform logging, model-specific policies, implicit caching, geographic processing or deletion of a provider's memory.

For Azure, independently verify the exact deployment's privacy and abuse-monitoring terms. Microsoft documents model-specific eligibility and changes to modified abuse monitoring; regional resource naming alone is insufficient to establish processing geography. [Azure abuse monitoring](https://learn.microsoft.com/azure/foundry/openai/concepts/abuse-monitoring), [Azure data privacy](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy).

For Bedrock, review the account/project and selected model's allowed retention modes and any model-specific exception. Also review invocation logging: supported calls can write request/response content when account logging is enabled. The adapter neither enables logging nor claims to disable it. [Bedrock data retention](https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html), [Invocation logging](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html).

For Vertex, review the project's abuse-monitoring approval, implicit/durable caching settings and current model-specific terms. Omitting `cachedContent` does not itself disable platform-managed implicit caching. Google documents separate actions for achieving its ZDR policy. [Google zero-data-retention guidance](https://docs.cloud.google.com/gemini-enterprise-agent-platform/resources/zero-data-retention).

If the operator cannot establish the required account/model/feature policy, do not enroll that provider. Local-only execution remains available. No hardware-attestation, external-memory-erasure, exact-region-processing or zero-byte-retention certificate is generated by this adapter.

## Verification scope

`tests/test_cloud_providers.py` exercises actual protocol encoders/decoders and the production Router through test-only HTTP/SDK transport fixtures. Cases cover enrollment/path restrictions, dedicated credentials, workload-token expiry/refresh, real botocore SigV4 signatures, STS account binding, explicit-profile isolation from MinIO variables, Google token refresh, usage/finish mapping, thoughts suppression, pre-output cross-cloud failover, post-output interruption, checksum and truncated-stream rejection, safety-filter refusal, first-token/total deadlines, small-chunk immediacy, response close and credential-executor backpressure.

Run:

```sh
PYTHONPATH=backend pytest -q tests/test_cloud_providers.py tests/test_core.py tests/test_intelligence.py
```

The fixtures contain deliberately synthetic accounts, keys and messages. They are not deployment enrollments. No actual Azure deployment, Bedrock model, Vertex model, cloud IAM role, regional availability, vendor retention configuration, GPU workload or cloud SLO was exercised during this build. Run an operator-authorized, non-sensitive staging qualification against each enrolled account/model before routing user content; preserve the exact provider fingerprint with the resulting evidence.
