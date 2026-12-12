"""Stateless text inference transports with cloud-specific credential isolation.

Only operator-enrolled destinations are constructed here. These adapters enforce
the request surface; they cannot verify a vendor's retention agreement. Network
deadlines, compute admission, circuit breaking and pre-output failover belong to
Router. SDK credentials may refresh, but inference is never retried in an SDK.
"""
from __future__ import annotations

import asyncio
import codecs
import hashlib
import json
import math
import os
import struct
import threading
import time
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import aclosing
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, TypeVar
from urllib.parse import quote

import httpx

from .config import Provider

MAX_EVENT_BYTES = 1024 * 1024
MAX_STREAM_BYTES = 32 * 1024 * 1024
MAX_INPUT_BYTES = 4 * 1024 * 1024
_T = TypeVar('_T')


class ProviderError(Exception):
    """A sanitized transport failure; upstream response bodies are never logged."""


class ProviderProtocolError(ProviderError):
    pass


class ProviderAuthError(ProviderError):
    pass


class ProviderPolicyError(ProviderError):
    pass


class ProviderBlocked(ProviderError):
    """A filtered response with no text must not trigger provider shopping."""


@dataclass(frozen=True)
class ProviderEvent:
    text: str = ''
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    finish_reason: str | None = None
    raw_finish_reason: str | None = None
    done: bool = False


def validate_messages(messages: list[dict], max_tokens: int) -> list[dict[str, str]]:
    if type(max_tokens) is not int or not 1 <= max_tokens <= 131072:
        raise ProviderPolicyError('Invalid output token limit')
    if not isinstance(messages, list) or not 1 <= len(messages) <= 256:
        raise ProviderPolicyError('Invalid message count')
    result: list[dict[str, str]] = []
    size = 0
    conversation_started = False
    for message in messages:
        if not isinstance(message, dict) or set(message) != {'role', 'content'}:
            raise ProviderPolicyError('Only role and text content are permitted')
        role, content = message['role'], message['content']
        if role not in ('system', 'user', 'assistant') or not isinstance(content, str):
            raise ProviderPolicyError('Only stateless text messages are permitted')
        if role == 'system' and conversation_started:
            raise ProviderPolicyError('System instructions must precede conversation messages')
        if role != 'system':
            conversation_started = True
        size += len(content.encode('utf-8'))
        if size > MAX_INPUT_BYTES:
            raise ProviderPolicyError('Input exceeds the adapter limit')
        result.append({'role': role, 'content': content})
    if not any(m['role'] == 'user' for m in result):
        raise ProviderPolicyError('A user message is required')
    return result


def compatible_payload(provider: Provider, messages: list[dict], max_tokens: int, stream: bool = True) -> dict:
    """OpenAI-style subset; no arbitrary request options are forwarded."""
    data: dict[str, Any] = {'model': provider.model, 'messages': messages, 'stream': stream}
    data['max_completion_tokens' if provider.kind == 'azure' else 'max_tokens'] = max_tokens
    if stream:
        data['stream_options'] = {'include_usage': True}
    if provider.kind in ('openai', 'azure'):
        data['store'] = False
    if provider.kind == 'openrouter':
        data['provider'] = {'zdr': True, 'data_collection': 'deny', 'allow_fallbacks': False}
    return data


def native_payload(provider: Provider, messages: list[dict[str, str]], max_tokens: int) -> dict:
    systems = [{'text': m['content']} for m in messages if m['role'] == 'system']
    turns: list[dict] = []
    vertex = provider.kind == 'vertex'
    for message in messages:
        if message['role'] == 'system':
            continue
        role = 'model' if vertex and message['role'] == 'assistant' else message['role']
        key = 'parts' if vertex else 'content'
        # Native providers may require alternating roles. Preserve every text part
        # in order instead of adding fabricated turns or dropping same-role input.
        if turns and turns[-1]['role'] == role:
            turns[-1][key].append({'text': message['content']})
        else:
            turns.append({'role': role, key: [{'text': message['content']}]})
    if vertex:
        payload = {'contents': turns, 'generationConfig': {'maxOutputTokens': max_tokens, 'candidateCount': 1}}
        if systems:
            payload['systemInstruction'] = {'parts': systems}
    else:
        payload = {'messages': turns, 'inferenceConfig': {'maxTokens': max_tokens}}
        if systems:
            payload['system'] = systems
    return payload


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ProviderProtocolError('Expected an upstream JSON object')
    return value


def _json_object(data: str | bytes) -> dict:
    try:
        return _object(json.loads(data))
    except (ValueError, RecursionError):
        raise ProviderProtocolError('Malformed upstream JSON') from None


def _stream_error(error: Any) -> None:
    """Classify typed error codes, never upstream prose or echoed prompts."""
    error = _object(error)
    codes = [error.get('code'), error.get('status'), error.get('type')]
    inner = error.get('innererror')
    if isinstance(inner, dict):
        codes.append(inner.get('code'))
    details = error.get('details')
    if isinstance(details, list):
        codes.extend(item.get('reason') for item in details[:8] if isinstance(item, dict))
    blocked = {'contentfilter', 'contentfiltered', 'contentpolicyviolation', 'responsibleaipolicyviolation',
               'safety', 'prohibitedcontent', 'modelarmor', 'blocklist', 'promptblocked', 'securitypolicyviolated'}
    for code in codes:
        if type(code) is int and code in (400, 403):
            raise ProviderPolicyError('Provider streaming policy rejected the request')
        if isinstance(code, str) and code.lower().replace('_', '').replace('-', '') in blocked:
            raise ProviderBlocked('Provider streaming policy rejected the request')
    raise ProviderError('Upstream streaming error')


def _tokens(usage: dict, key: str) -> int | None:
    value = usage.get(key)
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= 2**31 - 1:
        raise ProviderProtocolError('Invalid upstream token accounting')
    return value


async def sse_data(response: httpx.Response) -> AsyncIterator[str]:
    """Bound both partial lines and multi-line SSE events before JSON parsing."""
    decoder = codecs.getincrementaldecoder('utf-8')('strict')
    pending = ''
    fields: list[str] = []
    event_size = 0
    received = 0

    def line_value(line: str) -> str | None:
        nonlocal event_size, fields
        line = line.removesuffix('\r')
        if not line:
            data = '\n'.join(fields) if fields else None
            fields = []
            event_size = 0
            return data
        if line.startswith('data:'):
            value = line[5:]
            if value.startswith(' '):
                value = value[1:]
            event_size += len(value.encode('utf-8'))
            if event_size > MAX_EVENT_BYTES:
                raise ProviderProtocolError('Upstream SSE event exceeds the limit')
            fields.append(value)
        return None

    async for chunk in response.aiter_bytes():
        received += len(chunk)
        if received > MAX_STREAM_BYTES:
            raise ProviderProtocolError('Upstream stream exceeds the limit')
        pending += decoder.decode(chunk)
        lines = pending.split('\n')
        pending = lines.pop()
        for index, line in enumerate(lines):
            if index and index % 256 == 0:
                await asyncio.sleep(0)  # Keep deadlines cancellable on a large buffered chunk.
            if len(line.encode('utf-8')) > MAX_EVENT_BYTES:
                raise ProviderProtocolError('Upstream SSE line exceeds the limit')
            value = line_value(line)
            if value is not None:
                yield value
        if len(pending.encode('utf-8')) > MAX_EVENT_BYTES:
            raise ProviderProtocolError('Upstream SSE line exceeds the limit')
    pending += decoder.decode(b'', final=True)
    # A final unterminated line is not a committed SSE event. In particular, a
    # truncated JSON tail cannot be mistaken for successful stream completion.
    if pending.strip() or fields:
        raise ProviderProtocolError('Unterminated upstream SSE event')


async def compatible_events(response: httpx.Response) -> AsyncIterator[ProviderEvent]:
    stopped = False
    async for data in sse_data(response):
        if data == '[DONE]':
            yield ProviderEvent(done=True)
            return
        event = _json_object(data)
        if event.get('error'):
            _stream_error(event['error'])
        usage = _object(event.get('usage') or {})
        if usage:
            yield ProviderEvent(prompt_tokens=_tokens(usage, 'prompt_tokens'), completion_tokens=_tokens(usage, 'completion_tokens'))
        choices = event.get('choices') or []
        if not isinstance(choices, list) or len(choices) > 1:
            raise ProviderProtocolError('Unexpected completion candidates')
        if not choices:
            continue
        choice = _object(choices[0])
        if choice.get('index', 0) != 0:
            raise ProviderProtocolError('Unexpected completion index')
        delta = _object(choice.get('delta') or {})
        if delta.get('tool_calls') or delta.get('function_call'):
            raise ProviderPolicyError('Provider tools are disabled')
        content = delta.get('content') or delta.get('refusal') or ''
        if not isinstance(content, str):
            raise ProviderProtocolError('Unexpected non-text output')
        if content:
            if stopped:
                raise ProviderProtocolError('Text after completion stop')
            yield ProviderEvent(text=content)
        reason = choice.get('finish_reason')
        if reason is not None:
            if reason not in ('stop', 'length', 'content_filter'):
                raise ProviderProtocolError('Unsupported completion finish reason')
            stopped = True
            yield ProviderEvent(finish_reason=reason, raw_finish_reason=reason)


async def vertex_events(response: httpx.Response) -> AsyncIterator[ProviderEvent]:
    stopped = False
    reasons = {'STOP': 'stop', 'MAX_TOKENS': 'length', 'CONTINUATION': 'length',
               'SAFETY': 'content_filter', 'RECITATION': 'content_filter', 'BLOCKLIST': 'content_filter',
               'PROHIBITED_CONTENT': 'content_filter', 'SPII': 'content_filter', 'IMAGE_SAFETY': 'content_filter',
               'IMAGE_PROHIBITED_CONTENT': 'content_filter', 'IMAGE_RECITATION': 'content_filter', 'MODEL_ARMOR': 'content_filter'}
    async for data in sse_data(response):
        event = _json_object(data)
        if event.get('error'):
            _stream_error(event['error'])
        usage = _object(event.get('usageMetadata') or {})
        if usage:
            if _tokens(usage, 'toolUsePromptTokenCount'):
                raise ProviderPolicyError('Provider tools are disabled')
            output = _tokens(usage, 'candidatesTokenCount')
            thoughts = _tokens(usage, 'thoughtsTokenCount')
            # Gemini reports reasoning separately. Do not undercount billed output
            # while suppressing thought parts from the user-visible text stream.
            if output is not None:
                output += thoughts or 0
            yield ProviderEvent(prompt_tokens=_tokens(usage, 'promptTokenCount'), completion_tokens=output)
        feedback = _object(event.get('promptFeedback') or {})
        if feedback.get('blockReason'):
            raise ProviderBlocked('Vertex prompt was blocked')
        candidates = event.get('candidates') or []
        if not isinstance(candidates, list) or len(candidates) > 1:
            raise ProviderProtocolError('Unexpected Vertex candidate count')
        if not candidates:
            continue
        candidate = _object(candidates[0])
        if candidate.get('groundingMetadata') or candidate.get('urlContextMetadata'):
            raise ProviderPolicyError('Provider grounding and URL tools are disabled')
        if candidate.get('index', 0) != 0:
            raise ProviderProtocolError('Unexpected Vertex candidate index')
        content = _object(candidate.get('content') or {})
        parts = content.get('parts') or []
        if not isinstance(parts, list):
            raise ProviderProtocolError('Invalid Vertex content parts')
        for part in parts:
            part = _object(part)
            if any(k in part for k in ('functionCall', 'executableCode', 'codeExecutionResult', 'inlineData', 'fileData')):
                raise ProviderPolicyError('Provider tools and non-text output are disabled')
            if 'thought' in part and type(part['thought']) is not bool:
                raise ProviderProtocolError('Invalid Vertex thought marker')
            if part.get('thought') is True:
                continue
            text = part.get('text', '')
            if not isinstance(text, str):
                raise ProviderProtocolError('Invalid Vertex text')
            if text:
                if stopped:
                    raise ProviderProtocolError('Vertex text after completion stop')
                yield ProviderEvent(text=text)
        raw_reason = candidate.get('finishReason')
        if raw_reason:
            if not isinstance(raw_reason, str):
                raise ProviderProtocolError('Invalid Vertex finish reason')
            reason = raw_reason.removeprefix('FINISH_REASON_')
            if reason not in reasons:
                raise ProviderProtocolError('Unsupported Vertex finish reason')
            stopped = True
            yield ProviderEvent(finish_reason=reasons[reason], raw_finish_reason=raw_reason)


async def bedrock_events(response: httpx.Response) -> AsyncIterator[ProviderEvent]:
    from botocore.eventstream import EventStreamBuffer

    pending = bytearray()
    received = 0
    stopped = False
    reasons = {'end_turn': 'stop', 'stop_sequence': 'stop', 'max_tokens': 'length',
               'model_context_window_exceeded': 'length', 'guardrail_intervened': 'content_filter',
               'content_filtered': 'content_filter'}
    async for chunk in response.aiter_bytes():
        received += len(chunk)
        if received > MAX_STREAM_BYTES:
            raise ProviderProtocolError('Bedrock stream exceeds the limit')
        pending.extend(chunk)
        offset = 0
        frame_count = 0
        while len(pending) - offset >= 12:
            size, header_size = struct.unpack('!II', pending[offset:offset + 8])
            if not 16 <= size <= MAX_EVENT_BYTES or header_size > min(128 * 1024, size - 16):
                raise ProviderProtocolError('Invalid Bedrock event frame size')
            if len(pending) - offset < size:
                break
            frame = bytes(pending[offset:offset + size])
            offset += size
            frame_count += 1
            if frame_count % 256 == 0:
                await asyncio.sleep(0)
            decoder = EventStreamBuffer()
            decoder.add_data(frame)
            try:
                event = next(decoder)  # botocore verifies prelude and message CRCs.
            except Exception:
                raise ProviderProtocolError('Invalid Bedrock event frame') from None
            if event.headers.get(':message-type') != 'event':
                exception = event.headers.get(':exception-type') or event.headers.get(':event-type')
                if exception in ('validationException', 'accessDeniedException', 'ValidationException', 'AccessDeniedException'):
                    raise ProviderPolicyError('Bedrock rejected request validation or authorization')
                raise ProviderError('Bedrock stream reported an exception')
            name = event.headers.get(':event-type')
            data = _json_object(event.payload)
            if name == 'contentBlockStart':
                start = _object(data.get('start') or {})
                if 'toolUse' in start:
                    raise ProviderPolicyError('Provider tools are disabled')
            elif name == 'contentBlockDelta':
                delta = _object(data.get('delta') or {})
                if any(k not in ('text', 'reasoningContent') for k in delta):
                    raise ProviderPolicyError('Provider tools and non-text output are disabled')
                text = delta.get('text', '')
                if not isinstance(text, str):
                    raise ProviderProtocolError('Invalid Bedrock text')
                if text:
                    if stopped:
                        raise ProviderProtocolError('Bedrock text after completion stop')
                    yield ProviderEvent(text=text)
            elif name == 'messageStop':
                reason = data.get('stopReason')
                if not isinstance(reason, str) or reason not in reasons:
                    raise ProviderProtocolError('Unsupported Bedrock finish reason')
                stopped = True
                yield ProviderEvent(finish_reason=reasons[reason], raw_finish_reason=reason)
            elif name == 'metadata':
                usage = _object(data.get('usage') or {})
                yield ProviderEvent(prompt_tokens=_tokens(usage, 'inputTokens'), completion_tokens=_tokens(usage, 'outputTokens'))
            elif name not in ('messageStart', 'contentBlockStop'):
                raise ProviderProtocolError('Unknown Bedrock stream event')
        del pending[:offset]
    if pending:
        raise ProviderProtocolError('Truncated Bedrock event frame')


class _CredentialExecutor:
    """At most four blocking SDK credential operations, including cancelled calls.

    Cancelling an await cannot kill a Python thread. Hold the slot until its actual
    completion so slow credential endpoints never create an unbounded work queue.
    Inference response streams use native async HTTP and need no worker thread.
    """
    def __init__(self) -> None:
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='skylee-cloud-auth')
        self.slots = asyncio.Semaphore(4)
        self.closed = False

    async def call(self, function: Callable[[], _T]) -> _T:
        await self.slots.acquire()
        if self.closed:
            self.slots.release()
            raise ProviderAuthError('Credential executor is closed')
        try:
            future = asyncio.get_running_loop().run_in_executor(self.pool, function)
        except Exception:
            self.slots.release()
            raise
        def completed(result: asyncio.Future) -> None:
            self.slots.release()
            if not result.cancelled():
                result.exception()  # Retrieve errors even if the requester timed out.
        future.add_done_callback(completed)
        return await asyncio.shield(future)

    def close(self) -> None:
        self.closed = True
        self.pool.shutdown(wait=False, cancel_futures=True)


class CloudCredentials:
    def __init__(self) -> None:
        self._executor = _CredentialExecutor()
        self._aws_lock = threading.Lock()
        self._google_lock = threading.Lock()
        self._aws_sessions: dict[tuple[str, str | None], Any] = {}
        self._aws_verified: dict[tuple[str, str], tuple[str, float]] = {}
        self._google: dict[str, tuple[Any, Any, Any]] = {}
        self._azure: dict[str, Any] = {}

    @staticmethod
    def _token(value: Any) -> str:
        if not isinstance(value, str) or not 1 <= len(value) <= 16384 or any(x in value for x in ('\r', '\n')):
            raise ProviderAuthError('Invalid cloud access token')
        return value

    async def headers(self, provider: Provider, url: str, body: bytes) -> dict[str, str]:
        if not provider.authorized():
            raise ProviderPolicyError('Provider enrollment is expired or unavailable')
        try:
            if provider.key_env:
                token = self._token(os.environ.get(provider.key_env))
                return {'api-key': token} if provider.kind == 'azure' else {'Authorization': 'Bearer ' + token}
            if provider.kind == 'local':
                return {}
            if provider.kind == 'azure':
                return {'Authorization': 'Bearer ' + await self._azure_token(provider)}
            if provider.kind == 'vertex':
                token = await self._executor.call(lambda: self._google_token(provider))
                return {'Authorization': 'Bearer ' + token, 'x-goog-user-project': provider.account}
            if provider.kind == 'bedrock':
                return await self._executor.call(lambda: self._aws_headers(provider, url, body))
        except ProviderError:
            raise
        except Exception:
            raise ProviderAuthError('Cloud credentials unavailable, invalid or expired') from None
        raise ProviderPolicyError('Unsupported credential adapter')

    async def _azure_token(self, provider: Provider) -> str:
        credential = self._azure.get(provider.name)
        if credential is None:
            # Async identity clients refresh expiring tokens. No interactive, CLI,
            # shared-cache, OpenAI-key or another tenant fallback is enabled.
            if provider.auth_mode == 'workload_identity':
                from azure.identity.aio import WorkloadIdentityCredential
                credential = WorkloadIdentityCredential(tenant_id=provider.account, client_id=provider.client_id,
                    token_file_path=os.environ['AZURE_FEDERATED_TOKEN_FILE'], authority='https://login.microsoftonline.com',
                    connection_timeout=5, read_timeout=10, retry_total=0, use_env_settings=False)
            else:
                from azure.identity.aio import ManagedIdentityCredential
                credential = ManagedIdentityCredential(client_id=provider.client_id, connection_timeout=5, read_timeout=10, retry_total=0, use_env_settings=False)
            self._azure[provider.name] = credential
        token = await credential.get_token('https://cognitiveservices.azure.com/.default')
        if not isinstance(token.expires_on, (int, float)) or not math.isfinite(token.expires_on) or token.expires_on <= time.time() + 30:
            raise ProviderAuthError('Azure access token is expired or too close to expiry')
        return self._token(token.token)

    def _google_token(self, provider: Provider) -> str:
        import google.auth
        from google.auth.transport.requests import Request
        import requests

        with self._google_lock:
            item = self._google.get(provider.account)
            if item is None:
                session = requests.Session()
                session.trust_env = False
                request_impl = Request(session=session)
                def request(*args: Any, **kwargs: Any) -> Any:
                    kwargs['timeout'] = 5
                    return request_impl(*args, **kwargs)
                credentials, _ = google.auth.default(scopes=['https://www.googleapis.com/auth/cloud-platform'],
                    request=request, quota_project_id=provider.account)
                item = credentials, request, session
                self._google[provider.account] = item
            credentials, request, _ = item
            def expires_at() -> float:
                expiry = credentials.expiry
                if not isinstance(expiry, datetime):
                    return 0
                return (expiry if expiry.tzinfo else expiry.replace(tzinfo=timezone.utc)).timestamp()
            if not credentials.token or expires_at() <= time.time() + 30:
                credentials.refresh(request)
            if expires_at() <= time.time() + 30:
                raise ProviderAuthError('Google access token is expired or too close to expiry')
            return self._token(credentials.token)

    def _aws_headers(self, provider: Provider, url: str, body: bytes) -> dict[str, str]:
        import boto3
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.config import Config

        with self._aws_lock:
            if provider.aws_profile is None and any(os.getenv(k) for k in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN')):
                raise ProviderAuthError('An isolated Bedrock profile is required when ambient storage/access keys are present')
            session_key = provider.region, provider.aws_profile
            session = self._aws_sessions.get(session_key)
            if session is None:
                # Passing an explicit profile instructs botocore to bypass the
                # environment credential provider used by local MinIO storage.
                options = {'region_name': provider.region}
                if provider.aws_profile is not None:
                    options['profile_name'] = provider.aws_profile
                session = boto3.Session(**options)
                if provider.aws_profile is not None:
                    # An assume-role profile can explicitly re-enable environment
                    # credentials even though profile selection skips the normal
                    # env provider. Reject that path before any role/STS request.
                    profiles = session._session.full_config.get('profiles', {})
                    profile = provider.aws_profile
                    visited: set[str] = set()
                    while profile:
                        if profile in visited or len(visited) >= 16:
                            raise ProviderAuthError('Invalid AWS source-profile chain')
                        visited.add(profile)
                        config = profiles.get(profile, {})
                        if str(config.get('credential_source', '')).lower() == 'environment':
                            raise ProviderAuthError('Bedrock profiles cannot source ambient environment keys')
                        profile = config.get('source_profile')
                self._aws_sessions[session_key] = session
            credential = session.get_credentials()
            if credential is None:
                raise ProviderAuthError('AWS workload credentials unavailable')
            # This public SDK method refreshes refreshable credentials first. The
            # same frozen identity signs both STS verification and this inference.
            frozen = credential.get_frozen_credentials()
            identity = hashlib.sha256((frozen.access_key + '\0' + (frozen.token or '')).encode()).hexdigest()
            key = provider.account, provider.region
            verified = self._aws_verified.get(key)
            if verified is None or verified[0] != identity or verified[1] <= time.monotonic():
                config = Config(connect_timeout=5, read_timeout=5, retries={'total_max_attempts': 1}, proxies={},
                    ignore_configured_endpoint_urls=True, signature_version='v4')
                # Explicit commercial regional endpoint blocks AWS_ENDPOINT_URL /
                # shared config endpoint injection. STS carries no prompt content.
                client = session.client('sts', region_name=provider.region,
                    endpoint_url=f'https://sts.{provider.region}.amazonaws.com', config=config,
                    aws_access_key_id=frozen.access_key, aws_secret_access_key=frozen.secret_key,
                    aws_session_token=frozen.token)
                try:
                    account = client.get_caller_identity().get('Account')
                finally:
                    client.close()
                if account != provider.account:
                    raise ProviderAuthError('AWS credential account differs from enrollment')
                self._aws_verified[key] = identity, time.monotonic() + 300
            request = AWSRequest(method='POST', url=url, data=body,
                headers={'Content-Type': 'application/json', 'Accept': 'application/vnd.amazon.eventstream'})
            SigV4Auth(frozen, 'bedrock', provider.region).add_auth(request)
            return dict(request.headers.items())

    async def close(self) -> None:
        self._executor.close()
        for credential in self._azure.values():
            await credential.close()
        # Closing requests.Session while an SDK refresh owns it is unsafe. A
        # worker retains at most four bounded in-flight refreshes at shutdown;
        # those release their socket resources when their calls complete.
        if self._google_lock.acquire(blocking=False):
            try:
                for _, _, session in self._google.values():
                    session.close()
            finally:
                self._google_lock.release()


class ProviderAdapters:
    def __init__(self) -> None:
        self.credentials = CloudCredentials()

    async def close(self) -> None:
        await self.credentials.close()

    async def stream(self, http: httpx.AsyncClient, provider: Provider, messages: list[dict], max_tokens: int) -> AsyncIterator[ProviderEvent]:
        messages = validate_messages(messages, max_tokens)
        if provider.kind == 'bedrock':
            url = f'{provider.base_url}/model/{quote(provider.model, safe="")}/converse-stream'
            payload = native_payload(provider, messages, max_tokens)
            parser = bedrock_events
            accept = 'application/vnd.amazon.eventstream'
        elif provider.kind == 'vertex':
            url = f'{provider.base_url}/projects/{provider.account}/locations/{provider.region}/publishers/google/models/{provider.model}:streamGenerateContent?alt=sse'
            payload = native_payload(provider, messages, max_tokens)
            parser = vertex_events
            accept = 'text/event-stream'
        else:
            url = provider.base_url + '/chat/completions'
            payload = compatible_payload(provider, messages, max_tokens)
            parser = compatible_events
            accept = 'text/event-stream'
        body = json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        headers = {'Content-Type': 'application/json', 'Accept': accept}
        headers.update(await self.credentials.headers(provider, url, body))
        if not provider.authorized():
            raise ProviderPolicyError('Provider enrollment expired during credential retrieval')
        request = http.build_request('POST', url, content=body, headers=headers)
        response = await http.send(request, stream=True)
        try:
            # Providers can report content-policy rejection as HTTP 400/403,
            # before any SSE frame. Treat all such validation/authorization
            # rejections as terminal instead of shopping for another provider.
            # Do not parse or log a possibly prompt-bearing error body.
            if response.status_code in (400, 403):
                raise ProviderPolicyError('Provider rejected request validation or authorization')
            response.raise_for_status()
            # No redirects or stateful service continuation. Enforce the expected
            # native wire format; legacy compatible local servers may omit it.
            content_type = response.headers.get('content-type', '').split(';', 1)[0].lower()
            if provider.kind in ('azure', 'bedrock', 'vertex') and content_type != accept:
                raise ProviderProtocolError('Unexpected cloud response content type')
            async with aclosing(parser(response)) as upstream:
                async for event in upstream:
                    yield event
        finally:
            await response.aclose()
