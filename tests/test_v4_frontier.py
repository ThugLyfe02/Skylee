"""Executable security/semantic regressions for the V4 root-owned features."""
import base64
import copy
import hashlib
import json
import os
from types import SimpleNamespace
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
import numpy as np
import pytest

from skylee.sovereign import canary, frontier_state, insights, multilingual, twin
from skylee.sovereign.frontier_common import Quote, Sources, bounded_file, pointer_value, sha
from skylee.sovereign.provenance import ReceiptSigner
from skylee.sovereign.store import RecordUnavailable


class Store:
    def __init__(self, records):
        self.records = records
        self.reads = []
        self.created = []
    async def describe(self, rid, kind=None):
        row = self.records.get(str(rid))
        if not row or row.get('withdrawn') or kind is not None and row['kind'] != kind:
            raise RecordUnavailable('Record unavailable')
        if row['kind'] == 'source.file':
            metadata = {'size_bytes': len(row['raw']), 'sha256': hashlib.sha256(row['raw']).hexdigest(),
                        'mime_type': row.get('mime_type', 'text/plain'), 'parsed_encrypted_bytes': len(json.dumps(row['payload']))}
        else:
            metadata = {'encrypted_bytes': row.get('size', len(json.dumps(row['payload']))+300)}
        return {'id': str(rid), 'kind': row['kind'], 'metadata': metadata, 'content_hash': sha(row['payload'])}
    async def get(self, rid, kind=None):
        await self.describe(rid, kind)
        self.reads.append(str(rid))
        row = self.records[str(rid)]
        return {'id': str(rid), 'kind': row['kind'], 'payload': copy.deepcopy(row['payload'])}
    async def create(self, kind, payload, parents=None, metadata=None):
        rid = uuid4()
        for parent in parents or []:
            await self.describe(parent)
        self.records[str(rid)] = {'kind': kind, 'payload': copy.deepcopy(payload)}
        self.created.append((rid, kind, payload, parents))
        return rid


def context(records=None):
    ctx = SimpleNamespace(owner=uuid4(), tenant=uuid4(), store=Store(records or {}),
                          read_sources=set(), consents=[],
                          settings=SimpleNamespace(mode='local', master=base64.urlsafe_b64encode(os.urandom(32)).decode()))
    async def consent(scope):
        ctx.consents.append(scope)
        return 1
    async def file_bytes(rid):
        ctx.store.reads.append(str(rid))
        return ctx.store.records[str(rid)]['raw']
    ctx.require_consent, ctx.file_bytes = consent, file_bytes
    return ctx


def binding(rid, value='A declared observation.'): 
    return Quote(source_id=rid, payload_sha256=sha({'text': value}), pointer='/text', start=0, text=value)


@pytest.mark.asyncio
async def test_exact_quote_bindings_detect_offset_digest_mutation_and_withdrawal():
    rid = uuid4()
    ctx = context({str(rid): {'kind': 'public_source', 'payload': {'text': 'A declared observation.'}}})
    reader = Sources(ctx)
    good = await reader.quote(binding(rid))
    assert good['exact_quote_verified'] and not good['claim_entailment_verified']
    with pytest.raises(ValueError):
        await reader.quote(binding(rid).model_copy(update={'start': 1}))
    with pytest.raises(ValueError):
        await reader.quote(binding(rid).model_copy(update={'payload_sha256': '0'*64}))
    ctx.store.records[str(rid)]['withdrawn'] = True
    with pytest.raises(RecordUnavailable):
        await reader.revalidate()


@pytest.mark.asyncio
@pytest.mark.parametrize('kind,size', [('threshold.package', 100), ('exchange.cohort', 100), ('public_source', 600000)])
async def test_opaque_or_oversized_sources_never_decrypt(kind, size):
    rid = uuid4()
    ctx = context({str(rid): {'kind': kind, 'payload': {'text': 'confidential'}, 'size': size}})
    with pytest.raises(ValueError):
        await Sources(ctx).get(rid)
    assert not ctx.store.reads


@pytest.mark.asyncio
async def test_oversized_file_rejected_before_object_download():
    rid = uuid4()
    ctx = context({str(rid): {'kind': 'source.file', 'payload': {'text': ''}, 'raw': b'a'*1025}})
    with pytest.raises(ValueError):
        await bounded_file(ctx, rid, maximum=1024)
    assert not ctx.store.reads


@pytest.mark.parametrize('pointer', ['/private_key', '/pii/value', '/compiled', '/items/01', '/bad~2'])
def test_source_pointers_reject_secrets_noncanonical_indices_and_bad_escapes(pointer):
    with pytest.raises(ValueError):
        pointer_value({'private_key': 'x', 'pii': {'value': 'x'}, 'compiled': 'x', 'items': ['x']}, pointer)


def test_js_kl_support_conflict_and_known_distribution_values():
    report = insights.divergence([1, 0], [0, 1])
    assert report['kl_is_infinite'] and report['kl_nats'] is None
    assert report['jensen_shannon_nats'] == pytest.approx(np.log(2))
    assert report['total_variation'] == 1
    identical = insights.divergence([.2, .8], [.2, .8])
    assert identical['kl_nats'] == identical['jensen_shannon_nats'] == 0
    with pytest.raises(ValueError):
        insights.divergence([.2, .9], [.2, .8])


def comparison():
    quotes = [binding(uuid4()) for _ in range(4)]
    return insights.Compare(question='Which scenario is supported?',
        outcomes=[insights.Outcome(name='ordinary', hypothesis='No disruption', baseline_probability=.99),
                  insights.Outcome(name='rare', hypothesis='Disruption occurs', baseline_probability=.01)],
        baseline_description='Explicit synthetic baseline for the test', baseline_evidence=[quotes[0]],
        observations=[insights.Observation(outcome='rare', independent_group=str(i), evidence=q, owner_verified=True)
                      for i, q in enumerate(quotes[1:])])


def test_private_evidence_shifts_prior_but_never_claims_truth_or_independence():
    request = comparison()
    report = insights.infer(request)
    assert report['outcomes'][0]['outcome'] == 'rare'
    assert report['outcomes'][0]['contrarian_candidate']
    assert report['outcomes'][0]['posterior_mean'] == pytest.approx(3.55/9)
    assert not report['factual_truth_verified']
    assert report == insights.infer(request)
    duplicate = request.model_copy(update={'observations': request.observations + [request.observations[0]]})
    doubled = insights.infer(duplicate)
    assert doubled['outcomes'] == report['outcomes'] and doubled['duplicate_group_rows_ignored'] == 1


def test_independence_cannot_be_manufactured_from_repeated_sources():
    request = comparison()
    rows = list(request.observations)
    rows[1] = rows[1].model_copy(update={'evidence': rows[0].evidence})
    with pytest.raises(ValueError, match='independent'):
        insights.infer(request.model_copy(update={'observations': rows}))


def test_real_utility_optimization_recovers_preference_and_rejects_reversed_holdout():
    train = [[1, -1]]*12
    good = twin.fit_choice(train, [[.5, -.5]]*8, 1)
    bad = twin.fit_choice(train, [[-.5, .5]]*8, 1)
    assert good['weights'][0] > 0 > good['weights'][1]
    assert good['validation']['gate_passed'] and good['validation']['choice_accuracy'] == 1
    assert not bad['validation']['gate_passed'] and bad['validation']['choice_accuracy'] == 0
    # The fitted regularized gradient must vanish; this is an optimality check.
    x, w = np.array(train), np.array(good['weights'])
    assert np.linalg.norm(x.T @ (twin.sigmoid(x@w)-1)+w, ord=np.inf) < 1e-7


def pref(index, source=None):
    return {'rubric': [{'name': 'brevity', 'description': 'Preference for brevity'}], 'domain': 'writing',
            'context': f'Decision {index}', 'decision_group': str(uuid4()), 'source_ids': [source] if source else [],
            'chosen': {'text': f'Chosen {index}', 'features': {'brevity': 1}},
            'rejected': {'text': f'Rejected {index}', 'features': {'brevity': -1}}}


def test_twin_split_detects_group_source_and_text_pair_leakage():
    training, validation = [pref(i) for i in range(12)], [pref(i) for i in range(12, 20)]
    assert len(twin.split_preferences(training, validation)[0]) == 12
    validation[0]['decision_group'] = training[0]['decision_group']
    with pytest.raises(ValueError):
        twin.split_preferences(training, validation)
    validation = [pref(i) for i in range(12, 20)]
    training[0]['source_ids'] = validation[0]['source_ids'] = [str(uuid4())]
    with pytest.raises(ValueError, match='source-disjoint'):
        twin.split_preferences(training, validation)


def test_translation_preserves_exact_literals_and_rejects_numeric_hallucination():
    original = '金額は12.50%、参照 https://example.org/2026 と [Record:abc:0]。'
    protected, values = multilingual.protect(original)
    assert multilingual.restore(protected, values) == original
    with pytest.raises(ValueError):
        multilingual.restore(protected + ' 99', values)
    with pytest.raises(ValueError):
        multilingual.restore(protected.replace('⟪SKYKEEP_0⟫', ''), values)
    with pytest.raises(ValueError):
        multilingual.restore(protected + '⟪SKYKEEP_0⟫', values)
    with pytest.raises(ValueError):
        multilingual.protect('Injected ⟪SKYKEEP_4⟫')


def test_cross_language_lexical_retrieval_keeps_source_language_and_exact_passage():
    candidates = [{'text': '半導体供給の遅延が価格に影響する。', 'language': 'ja', 'citation': 'j'},
                  {'text': 'Semiconductor supply delay affects prices.', 'language': 'en', 'citation': 'e'},
                  {'text': 'Unrelated restaurant menu.', 'language': 'en', 'citation': 'u'}]
    rows = multilingual.reciprocal_rank(candidates, {'ja': '半導体供給の遅延', 'en': 'semiconductor supply delay'}, 4)
    assert {r['citation'] for r in rows} == {'j', 'e'}
    assert rows[0]['text'] in [x['text'] for x in candidates]


def test_recipient_signature_authenticates_variant_without_mutating_numbers(monkeypatch):
    monkeypatch.delenv('RECEIPT_SIGNING_KEY', raising=False)
    signer = ReceiptSigner(context().settings)
    original = b'Indemnity limit: 1250000.00001 USD. No omissions.\n'
    token, manifest = canary.token_for(signer, hashlib.sha256(original).hexdigest(), 'recipient-A', uuid4())
    stamped, ext, mime = canary.apply_canary(original, 'text/plain', token)
    assert stamped.startswith(original) and ext == '.txt'
    assert canary.check_token(token, signer.public) == manifest['claims']
    assert 'recipient-A' not in token
    with pytest.raises(InvalidSignature):
        canary.check_token(token, ReceiptSigner(context().settings).public)


def test_actual_pdf_appends_readable_canary_without_changing_original_page(monkeypatch):
    import pymupdf
    monkeypatch.delenv('RECEIPT_SIGNING_KEY', raising=False)
    with pymupdf.open() as pdf:
        page = pdf.new_page()
        page.insert_text((50, 70), 'Liability is exactly 1250.00001 USD.')
        original = pdf.tobytes()
    signer = ReceiptSigner(context().settings)
    token, _ = canary.token_for(signer, hashlib.sha256(original).hexdigest(), 'recipient-A', uuid4())
    stamped, _, _ = canary.apply_canary(original, 'application/pdf', token)
    with pymupdf.open(stream=stamped, filetype='pdf') as pdf:
        assert len(pdf) == 2
        assert '1250.00001' in pdf[0].get_text()
    text = canary.candidate_text(stamped, 'application/pdf')
    assert token in ''.join(text.split())


@pytest.mark.asyncio
async def test_issue_and_inspection_only_compare_selected_owner_variants(monkeypatch):
    monkeypatch.delenv('RECEIPT_SIGNING_KEY', raising=False)
    rid = uuid4()
    ctx = context({str(rid): {'kind': 'source.file', 'payload': {'text': 'Budget 100.'}, 'raw': b'Budget 100.'}})
    output = await canary.perform(ctx, 'canary.issue', {'file_id': str(rid), 'file_sha256': hashlib.sha256(b'Budget 100.').hexdigest(),
        'recipients': [{'reference': 'approved-recipient'}], 'owner_authorized': True})
    raw = base64.b64decode(output['artifacts'][0]['content_base64'])
    candidate = uuid4()
    ctx.store.records[str(candidate)] = {'kind': 'source.file', 'payload': {'text': raw.decode()}, 'raw': raw}
    match = await canary.perform(ctx, 'canary.inspect', {'candidate_file_id': str(candidate), 'issuance_ids': [output['record_id']]})
    assert match['matches'][0]['exact_issued_artifact']
    assert not match['matches'][0]['recipient_caused_disclosure_proven']
    assert not match['cross_owner_search_performed']


def vault_row(**updates):
    return {'revision': 1, 'state': 'armed', 'not_before': 200, 'expires_at': 300, 'heartbeat_seconds': 60, **updates}


def test_threshold_boundary_state_machine_and_revision_fencing():
    assert frontier_state.next_state(vault_row(), 1, 'heartbeat', 190) == ('armed', 250)
    assert frontier_state.next_state(vault_row(), 1, 'release', 200) == ('released', 200)
    assert frontier_state.next_state(vault_row(), 1, 'release', 300) == ('expired', 200)
    assert frontier_state.next_state(vault_row(), 1, 'cancel', 100) == ('cancelled', 200)
    for args in [(vault_row(), 2, 'release', 220), (vault_row(), 1, 'release', 199),
                 (vault_row(), 1, 'heartbeat', 200), (vault_row(state='released'), 1, 'heartbeat', 100)]:
        with pytest.raises(ValueError):
            frontier_state.next_state(*args)


def test_heartbeat_never_shrinks_window_or_creates_empty_interval():
    assert frontier_state.next_state(vault_row(), 1, 'heartbeat', 100)[1] == 200
    assert frontier_state.next_state(vault_row(not_before=290), 1, 'heartbeat', 280)[1] == 299
