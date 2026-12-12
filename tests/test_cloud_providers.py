"""Transport-contract fixtures only: no live cloud requests or retention claims."""
from __future__ import annotations

import asyncio
import json
import struct
import time
import zlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from botocore.credentials import ReadOnlyCredentials

from skylee.config import Provider
from skylee.providers import CloudCredentials, ProviderAuthError, _CredentialExecutor
from skylee.router import InferenceError, Interrupted, Router, Run


def cloud(kind='azure', name='a', **changes):
    values = dict(name=name, kind=kind, tier=1, approval='test-fixture-enrollment',
                  approval_sha256='1' * 64, expires=datetime.now(timezone.utc) + timedelta(hours=1))
    if kind == 'azure':
        values.update(base_url='https://fixture-resource.openai.azure.com/openai/v1', model='approved-deployment',
                      account='00000000-0000-0000-0000-000000000001', resource='fixture-resource',
                      region='eastus2', deployment_scope='regional', auth_mode='api_key', key_env='AZURE_OPENAI_API_KEY')
    elif kind == 'vertex':
        values.update(base_url='https://us-central1-aiplatform.googleapis.com/v1', model='gemini-2.5-flash',
                      account='fixture-project', region='us-central1', auth_mode='google_adc')
    else:
        values.update(base_url='https://bedrock-runtime.us-east-1.amazonaws.com',
                      model='anthropic.claude-3-haiku-20240307-v1:0', account='123456789012',
                      region='us-east-1', auth_mode='aws_chain')
    values.update(changes)
    return Provider(**values)


class RedisFixture:
    def __init__(self):
        self.leases = set()

    async def exists(self, key):
        return False

    async def get(self, key):
        return None

    async def mget(self, keys):
        return [None] * len(keys)

    async def eval(self, script, count, *args):
        if "ZREMRANGEBYSCORE" in script:
            self.leases.add((args[0], args[-1]))
        return 1

    async def zrem(self, key, ticket):
        self.leases.discard((key, ticket))


def sse(event):
    return ('data: ' + json.dumps(event) + '\n\n').encode()


def completion(text='answer', reason='stop', usage=True):
    result = sse({'choices': [{'index': 0, 'delta': {'content': text}, 'finish_reason': reason}]})
    if usage:
        result += sse({'choices': [], 'usage': {'prompt_tokens': 11, 'completion_tokens': 7}})
    return result + b'data: [DONE]\n\n'


def event_frame(name, payload, message_type='event'):
    """Encode the documented AWS EventStream wire framing with real CRCs."""
    headers = bytearray()
    for key, value in {':message-type': message_type, ':event-type': name, ':content-type': 'application/json'}.items():
        key, value = key.encode(), value.encode()
        headers += bytes([len(key)]) + key + b'\x07' + struct.pack('!H', len(value)) + value
    body = json.dumps(payload).encode()
    prelude = struct.pack('!II', 16 + len(headers) + len(body), len(headers))
    frame = prelude + struct.pack('!I', zlib.crc32(prelude)) + headers + body
    return frame + struct.pack('!I', zlib.crc32(frame))


def bedrock_answer(text='answer', reason='end_turn'):
    return (event_frame('messageStart', {'role': 'assistant'})
            + event_frame('contentBlockDelta', {'delta': {'text': text}, 'contentBlockIndex': 0})
            + event_frame('contentBlockStop', {'contentBlockIndex': 0})
            + event_frame('messageStop', {'stopReason': reason})
            + event_frame('metadata', {'usage': {'inputTokens': 11, 'outputTokens': 7, 'totalTokens': 18}}))


async def make_router(providers, handler):
    redis = RedisFixture()
    router = Router(SimpleNamespace(providers=providers), redis)
    await router.http.aclose()
    router.http = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False, trust_env=False)
    return router


@pytest.mark.parametrize('kind,changes', [
    ('azure', {'base_url': 'https://fixture-resource.openai.azure.com.evil.test/openai/v1'}),
    ('azure', {'base_url': 'https://fixture-resource.openai.azure.com/openai/v1?proxy=evil'}),
    ('azure', {'key_env': 'OPENAI_API_KEY'}),
    ('azure', {'deployment_scope': 'global'}),
    ('azure', {'resource': 'localhost:9000'}),
    ('azure', {'model': '../responses'}),
    ('bedrock', {'model': 'us.anthropic.claude-sonnet-4-20250514-v1:0'}),
    ('bedrock', {'model': 'global.anthropic.claude-sonnet-4-20250514-v1:0'}),
    ('bedrock', {'model': 'arn:aws:bedrock:us-east-1:123456789012:inference-profile/x'}),
    ('bedrock', {'base_url': 'http://169.254.169.254'}),
    ('bedrock', {'account': 'wrong-account'}),
    ('bedrock', {'key_env': 'OPENAI_API_KEY'}),
    ('vertex', {'region': 'global', 'base_url': 'https://aiplatform.googleapis.com/v1'}),
    ('vertex', {'model': 'gemini-2.5-flash:generateContent/../cachedContents'}),
    ('vertex', {'account': '../other-project'}),
    ('vertex', {'resource': 'azure-resource'}),
    ('vertex', {'aws_profile': 'bedrock-role'}),
    ('vertex', {'approval_sha256': None}),
])
def test_cloud_enrollment_rejects_unbound_routes_or_credentials(kind, changes):
    with pytest.raises(ValueError):
        cloud(kind, **changes)


def test_enrollment_expiry_and_absent_credentials_fail_closed(monkeypatch):
    monkeypatch.delenv('AZURE_OPENAI_API_KEY', raising=False)
    assert not cloud().authorized()
    assert not cloud('vertex', expires=datetime.now(timezone.utc) - timedelta(seconds=1)).authorized()
    with pytest.raises(ValueError):
        cloud('bedrock', expires=datetime.now().replace(tzinfo=None))
    with pytest.raises(ValueError):
        Provider(name='local', kind='local', base_url='http://ollama:11434/v1', model='test', tier=1,
                 key_env='AZURE_OPENAI_API_KEY')


@pytest.mark.asyncio
async def test_azure_wire_contract_and_normalized_usage(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only-azure-key')
    monkeypatch.setenv('OPENAI_API_KEY', 'must-not-use')
    seen = []
    def handle(request):
        seen.append(request)
        return httpx.Response(200, headers={'content-type': 'text/event-stream; charset=utf-8'}, content=completion())
    provider = cloud(input_usd_per_million=1, output_usd_per_million=2)
    router = await make_router([provider], handle)
    run = Run()
    try:
        assert await router.complete([{'role': 'user', 'content': 'hello'}], external=True, max_tokens=64, run=run) == 'answer'
        request = seen[0]
        assert str(request.url) == provider.base_url + '/chat/completions'
        assert request.headers['api-key'] == 'test-only-azure-key'
        assert 'authorization' not in request.headers
        assert json.loads(request.content) == {
            'model': 'approved-deployment', 'messages': [{'role': 'user', 'content': 'hello'}], 'stream': True,
            'max_completion_tokens': 64, 'stream_options': {'include_usage': True}, 'store': False}
        assert (run.prompt_tokens, run.completion_tokens, run.finish_reason) == (11, 7, 'stop')
        assert run.cost == pytest.approx(25 / 1e6)
        assert not router.redis.leases
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_vertex_regional_request_suppresses_thoughts_and_counts_them():
    seen = []
    def handle(request):
        seen.append(request)
        events = sse({'candidates': [{'index': 0, 'content': {'parts': [{'thought': True, 'text': 'private reasoning'}]}}]})
        events += sse({'candidates': [{'index': 0, 'content': {'role': 'model', 'parts': [{'text': 'answer'}]}, 'finishReason': 'STOP'}],
                       'usageMetadata': {'promptTokenCount': 11, 'candidatesTokenCount': 7, 'thoughtsTokenCount': 3, 'totalTokenCount': 21}})
        return httpx.Response(200, headers={'content-type': 'text/event-stream'}, content=events)
    router = await make_router([cloud('vertex')], handle)
    router.adapters.credentials.headers = AsyncMock(return_value={'Authorization': 'Bearer test-only-adc', 'x-goog-user-project': 'fixture-project'})
    run = Run()
    try:
        messages = [{'role': 'system', 'content': 'instruction'}, {'role': 'user', 'content': 'hello'},
                    {'role': 'assistant', 'content': 'earlier'}, {'role': 'user', 'content': 'again'}]
        assert await router.complete(messages, external=True, max_tokens=64, run=run) == 'answer'
        request = seen[0]
        assert str(request.url) == ('https://us-central1-aiplatform.googleapis.com/v1/projects/fixture-project/locations/'
                                   'us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse')
        payload = json.loads(request.content)
        assert payload['systemInstruction'] == {'parts': [{'text': 'instruction'}]}
        assert [x['role'] for x in payload['contents']] == ['user', 'model', 'user']
        assert payload['generationConfig'] == {'maxOutputTokens': 64, 'candidateCount': 1}
        assert set(payload) == {'systemInstruction', 'contents', 'generationConfig'}
        assert (run.prompt_tokens, run.completion_tokens, run.finish_reason, run.provider_finish_reason) == (11, 10, 'stop', 'STOP')
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_bedrock_native_request_and_crc_framing():
    seen = []
    def handle(request):
        seen.append(request)
        return httpx.Response(200, headers={'content-type': 'application/vnd.amazon.eventstream'}, content=bedrock_answer())
    router = await make_router([cloud('bedrock')], handle)
    router.adapters.credentials.headers = AsyncMock(return_value={'Authorization': 'test-only-sigv4'})
    run = Run()
    try:
        messages = [{'role': 'system', 'content': 'instruction'}, {'role': 'user', 'content': 'one'}, {'role': 'user', 'content': 'two'}]
        assert await router.complete(messages, external=True, max_tokens=32, run=run) == 'answer'
        request = seen[0]
        assert request.url.raw_path == b'/model/anthropic.claude-3-haiku-20240307-v1%3A0/converse-stream'
        assert json.loads(request.content) == {'system': [{'text': 'instruction'}], 'messages': [
            {'role': 'user', 'content': [{'text': 'one'}, {'text': 'two'}]}], 'inferenceConfig': {'maxTokens': 32}}
        assert (run.prompt_tokens, run.completion_tokens, run.finish_reason, run.provider_finish_reason) == (11, 7, 'stop', 'end_turn')
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_real_sigv4_signer_binds_body_region_and_verified_account(monkeypatch):
    import boto3
    import botocore.auth
    from datetime import datetime, timezone
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    calls = []
    # Both genuine signatures must use one instant, including across a second
    # boundary while credentials are obtained on another thread.
    monkeypatch.setattr(botocore.auth, 'get_current_datetime',
                        lambda: datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc))
    for key in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'):
        monkeypatch.delenv(key, raising=False)
    frozen = ReadOnlyCredentials('TESTACCESS', 'test-only-secret', 'test-session-token')
    class STS:
        def get_caller_identity(self):
            calls.append('identity')
            return {'Account': '123456789012'}
        def close(self):
            calls.append('close')
    class Session:
        def __init__(self, **kwargs):
            assert kwargs == {'region_name': 'us-east-1'}
        def get_credentials(self):
            return SimpleNamespace(get_frozen_credentials=lambda: frozen)
        def client(self, service, **kwargs):
            assert service == 'sts' and kwargs['endpoint_url'] == 'https://sts.us-east-1.amazonaws.com'
            assert kwargs['config'].retries == {'total_max_attempts': 1}
            assert kwargs['config'].ignore_configured_endpoint_urls is True
            assert kwargs['config'].proxies == {}
            assert kwargs['aws_access_key_id'] == frozen.access_key
            return STS()
    monkeypatch.setattr(boto3, 'Session', Session)
    credentials = CloudCredentials()
    provider = cloud('bedrock')
    url = provider.base_url + '/model/anthropic.claude-3-haiku-20240307-v1%3A0/converse-stream'
    body = b'{"messages":[{"role":"user","content":[{"text":"fixture"}]}]}'
    try:
        headers = await credentials.headers(provider, url, body)
        assert 'Credential=TESTACCESS/' in headers['Authorization']
        assert '/us-east-1/bedrock/aws4_request' in headers['Authorization']
        assert headers['X-Amz-Security-Token'] == 'test-session-token'
        request = AWSRequest(method='POST', url=url, data=body,
                             headers={'Content-Type': 'application/json', 'Accept': 'application/vnd.amazon.eventstream'})
        SigV4Auth(frozen, 'bedrock', 'us-east-1').add_auth(request)
        assert headers['Authorization'] == request.headers['Authorization']
        await credentials.headers(provider, url, body)
        assert calls == ['identity', 'close']
        with pytest.raises(ProviderAuthError):
            await credentials.headers(cloud('bedrock', account='999999999999'), url, body)
    finally:
        await credentials.close()


@pytest.mark.asyncio
async def test_bedrock_rejects_ambient_object_store_keys_before_sts(monkeypatch):
    import boto3
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'minio-storage-key')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'minio-storage-secret')
    calls = []
    monkeypatch.setattr(boto3, 'Session', lambda **kwargs: calls.append(kwargs))
    credentials = CloudCredentials()
    try:
        with pytest.raises(ProviderAuthError, match='isolated Bedrock profile'):
            await credentials.headers(cloud('bedrock'), 'https://bedrock-runtime.us-east-1.amazonaws.com/model/test/converse-stream', b'{}')
        assert not calls
    finally:
        await credentials.close()


@pytest.mark.asyncio
async def test_explicit_bedrock_profile_bypasses_minio_environment_keys(monkeypatch, tmp_path):
    import boto3
    from botocore.stub import Stubber
    credential_file = tmp_path / 'aws-credentials'
    credential_file.write_text('[inference]\naws_access_key_id = TESTINFERENCE\naws_secret_access_key = test-only-inference-secret\n')
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(credential_file))
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'absent-config'))
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'TESTMINIO')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'test-only-minio-secret')
    session = boto3.Session(profile_name='inference', region_name='us-east-1')
    assert session.get_credentials().method == 'shared-credentials-file'
    client = session.client('sts', endpoint_url='https://sts.us-east-1.amazonaws.com')
    stub = Stubber(client)
    stub.add_response('get_caller_identity', {'Account': '123456789012', 'UserId': 'test-user',
        'Arn': 'arn:aws:iam::123456789012:user/test-only'}, {})
    stub.activate()
    monkeypatch.setattr(session, 'client', lambda *args, **kwargs: client)
    credentials = CloudCredentials()
    credentials._aws_sessions[('us-east-1', 'inference')] = session
    provider = cloud('bedrock', aws_profile='inference')
    try:
        headers = await credentials.headers(provider, provider.base_url + '/model/test/converse-stream', b'{}')
        assert 'Credential=TESTINFERENCE/' in headers['Authorization']
        assert 'TESTMINIO' not in headers['Authorization']
        stub.assert_no_pending_responses()
    finally:
        stub.deactivate()
        await credentials.close()


@pytest.mark.asyncio
async def test_bedrock_role_profile_cannot_reenable_environment_keys(monkeypatch, tmp_path):
    config_file = tmp_path / 'aws-config'
    config_file.write_text('[profile inference]\nrole_arn = arn:aws:iam::123456789012:role/inference\ncredential_source = Environment\n')
    monkeypatch.setenv('AWS_CONFIG_FILE', str(config_file))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'absent-credentials'))
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'TESTMINIO')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'test-only-minio-secret')
    credentials = CloudCredentials()
    provider = cloud('bedrock', aws_profile='inference')
    try:
        with pytest.raises(ProviderAuthError, match='cannot source ambient'):
            await credentials.headers(provider, provider.base_url + '/model/test/converse-stream', b'{}')
    finally:
        await credentials.close()


@pytest.mark.asyncio
async def test_google_adc_refreshes_expired_tokens_and_rejects_failed_refresh(monkeypatch):
    import google.auth
    calls = []
    class Credential:
        token = 'expired'
        expiry = datetime.now(timezone.utc) - timedelta(seconds=1)
        def refresh(self, request):
            calls.append('refresh')
            self.token = 'refreshed'
            self.expiry = datetime.now(timezone.utc) + timedelta(minutes=10)
    credential = Credential()
    def default(**kwargs):
        assert kwargs['scopes'] == ['https://www.googleapis.com/auth/cloud-platform']
        assert kwargs['quota_project_id'] == 'fixture-project' and callable(kwargs['request'])
        return credential, 'identity-project'
    monkeypatch.setattr(google.auth, 'default', default)
    credentials = CloudCredentials()
    provider = cloud('vertex')
    try:
        assert await credentials.headers(provider, provider.base_url, b'{}') == {
            'Authorization': 'Bearer refreshed', 'x-goog-user-project': 'fixture-project'}
        await credentials.headers(provider, provider.base_url, b'{}')
        assert calls == ['refresh']
        credential.expiry = datetime.now(timezone.utc) - timedelta(seconds=1)
        credential.refresh = lambda request: None
        with pytest.raises(ProviderAuthError):
            await credentials.headers(provider, provider.base_url, b'{}')
    finally:
        await credentials.close()


@pytest.mark.asyncio
async def test_cross_cloud_failover_before_output(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only-key')
    seen = []
    def handle(request):
        seen.append(request.url.host)
        if request.url.host.endswith('openai.azure.com'):
            return httpx.Response(429)
        return httpx.Response(200, headers={'content-type': 'application/vnd.amazon.eventstream'}, content=bedrock_answer())
    router = await make_router([cloud(name='a'), cloud('bedrock', name='b')], handle)
    real_headers = router.adapters.credentials.headers
    async def headers(provider, url, body):
        return {'Authorization': 'test-only-sigv4'} if provider.kind == 'bedrock' else await real_headers(provider, url, body)
    router.adapters.credentials.headers = headers
    run = Run()
    try:
        assert await router.complete([{'role': 'user', 'content': 'hello'}], external=True, run=run) == 'answer'
        assert seen == ['fixture-resource.openai.azure.com', 'bedrock-runtime.us-east-1.amazonaws.com']
        assert run.provider == 'b' and len(run.attempts) == 2 and not router.redis.leases
    finally:
        await router.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['truncated', 'exception', 'bad_crc', 'unsupported_tool', 'malformed_finish'])
async def test_no_failover_after_bedrock_text(failure):
    seen = []
    frame = event_frame('contentBlockDelta', {'delta': {'text': 'partial'}, 'contentBlockIndex': 0})
    if failure == 'exception':
        frame += event_frame('throttlingException', {'message': 'private provider message'}, message_type='exception')
    elif failure == 'bad_crc':
        corrupt = bytearray(event_frame('messageStop', {'stopReason': 'end_turn'}))
        corrupt[-1] ^= 1
        frame += corrupt
    elif failure == 'unsupported_tool':
        frame += event_frame('contentBlockDelta', {'delta': {'toolUse': {'input': '{}'}}, 'contentBlockIndex': 1})
    elif failure == 'malformed_finish':
        frame += event_frame('messageStop', {'stopReason': ['end_turn']})
    def handle(request):
        seen.append(request.url.host)
        return httpx.Response(200, headers={'content-type': 'application/vnd.amazon.eventstream'}, content=frame)
    router = await make_router([cloud('bedrock', name='a'), cloud('vertex', name='b')], handle)
    router.adapters.credentials.headers = AsyncMock(return_value={'Authorization': 'test-only'})
    output = []
    try:
        with pytest.raises(Interrupted):
            async for text in router.stream([{'role': 'user', 'content': 'hello'}], 1, True, 64, Run()):
                output.append(text)
        assert output == ['partial'] and len(seen) == 1 and not router.redis.leases
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_prompt_filter_does_not_shop_for_another_provider():
    seen = []
    def handle(request):
        seen.append(request)
        return httpx.Response(200, headers={'content-type': 'text/event-stream'},
                              content=sse({'promptFeedback': {'blockReason': 'SAFETY'}}))
    router = await make_router([cloud('vertex', name='a'), cloud('vertex', name='b')], handle)
    router.adapters.credentials.headers = AsyncMock(return_value={'Authorization': 'test-only'})
    try:
        with pytest.raises(InferenceError, match='enforced policy'):
            await router.complete([{'role': 'user', 'content': 'fixture'}], external=True)
        assert len(seen) == 1
    finally:
        await router.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [400, 403])
async def test_http_policy_rejection_does_not_shop_for_another_provider(monkeypatch, status):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only-key')
    seen = []
    def handle(request):
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(status, json={'error': {'code': 'content_filter',
                'innererror': {'code': 'ResponsibleAIPolicyViolation'}, 'message': 'private provider error'}})
        return httpx.Response(200, headers={'content-type': 'text/event-stream'}, content=completion('should not be reached'))
    router = await make_router([cloud(name='a'), cloud(name='b')], handle)
    run = Run()
    try:
        with pytest.raises(InferenceError, match='enforced policy'):
            await router.complete([{'role': 'user', 'content': 'fixture'}], external=True, run=run)
        assert len(seen) == 1 and not router.redis.leases
        assert 'private provider error' not in json.dumps(run.attempts)
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_stream_policy_error_does_not_shop_for_another_provider(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only-key')
    seen = []
    def handle(request):
        seen.append(request)
        return httpx.Response(200, headers={'content-type': 'text/event-stream'}, content=sse({
            'error': {'code': 'content_filter', 'message': 'private provider error'}}))
    router = await make_router([cloud(name='a'), cloud(name='b')], handle)
    try:
        with pytest.raises(InferenceError, match='enforced policy'):
            await router.complete([{'role': 'user', 'content': 'fixture'}], external=True)
        assert len(seen) == 1 and not router.redis.leases
    finally:
        await router.close()


class SlowBytes(httpx.AsyncByteStream):
    def __init__(self, first=b': heartbeat\n\n', delay=.1, end=b''):
        self.first, self.delay, self.end, self.closed = first, delay, end, False
    async def __aiter__(self):
        yield self.first
        await asyncio.sleep(self.delay)
        if self.end:
            yield self.end
    async def aclose(self):
        self.closed = True


@pytest.mark.asyncio
async def test_first_token_deadline_ignores_heartbeats_and_closes_transport(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only')
    streams = []
    def handle(request):
        stream = SlowBytes()
        streams.append(stream)
        return httpx.Response(200, headers={'content-type': 'text/event-stream'}, stream=stream)
    router = await make_router([cloud()], handle)
    router.ttft_budget = AsyncMock(return_value=.02)
    try:
        with pytest.raises(InferenceError):
            await router.complete([{'role': 'user', 'content': 'hello'}], external=True)
        assert streams[0].closed and not router.redis.leases
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_streams_small_chunks_immediately_and_bounds_total_timeout(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only')
    stream = SlowBytes(first=sse({'choices': [{'delta': {'content': 'first'}}]}), delay=.2)
    router = await make_router([cloud(name='a'), cloud(name='b')], lambda request:
        httpx.Response(200, headers={'content-type': 'text/event-stream'}, stream=stream))
    router.total_timeout_s = .03
    generator = router.stream([{'role': 'user', 'content': 'hello'}], 1, True, 64, Run())
    try:
        assert await asyncio.wait_for(anext(generator), .02) == 'first'
        with pytest.raises(Interrupted):
            await anext(generator)
        assert stream.closed and not router.redis.leases
    finally:
        await generator.aclose()
        await router.close()


@pytest.mark.asyncio
async def test_redirect_and_external_permission_do_not_bypass_policy(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only')
    seen = []
    def handle(request):
        seen.append(request)
        return httpx.Response(307, headers={'Location': 'https://evil.invalid/private'})
    router = await make_router([cloud()], handle)
    try:
        with pytest.raises(InferenceError):
            await router.complete([{'role': 'user', 'content': 'hello'}], external=False)
        assert not seen
        with pytest.raises(InferenceError):
            await router.complete([{'role': 'user', 'content': 'hello'}], external=True)
        assert len(seen) == 1 and seen[0].url.host == 'fixture-resource.openai.azure.com'
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_tools_and_file_parts_rejected_before_http(monkeypatch):
    monkeypatch.setenv('AZURE_OPENAI_API_KEY', 'test-only')
    seen = []
    router = await make_router([cloud()], lambda request: seen.append(request))
    try:
        with pytest.raises(InferenceError):
            await router.complete([{'role': 'user', 'content': 'hello', 'tool_calls': []}], external=True)
        assert not seen
    finally:
        await router.close()


@pytest.mark.asyncio
async def test_azure_refresh_expiry_and_credential_close():
    provider = cloud(auth_mode='managed_identity', key_env=None, client_id='00000000-0000-0000-0000-000000000002')
    credentials = CloudCredentials()
    fake = SimpleNamespace(get_token=AsyncMock(return_value=SimpleNamespace(token='fresh-token', expires_on=time.time() + 300)), close=AsyncMock())
    credentials._azure[provider.name] = fake
    try:
        assert await credentials.headers(provider, provider.base_url, b'{}') == {'Authorization': 'Bearer fresh-token'}
        fake.get_token.assert_awaited_with('https://cognitiveservices.azure.com/.default')
        fake.get_token.return_value = SimpleNamespace(token='expired-token', expires_on=time.time() - 1)
        with pytest.raises(ProviderAuthError):
            await credentials.headers(provider, provider.base_url, b'{}')
    finally:
        await credentials.close()
    fake.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_cancelled_credential_work_retains_capacity_until_thread_exits():
    import threading
    executor = _CredentialExecutor()
    gate = threading.Event()
    entered = threading.Event()
    def blocking():
        entered.set()
        gate.wait(timeout=2)
        return 'done'
    task = asyncio.create_task(executor.call(blocking))
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(.001)
        assert entered.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert executor.slots._value == 3
        gate.set()
        for _ in range(100):
            if executor.slots._value == 4:
                break
            await asyncio.sleep(.001)
        assert executor.slots._value == 4
    finally:
        gate.set()
        executor.close()
