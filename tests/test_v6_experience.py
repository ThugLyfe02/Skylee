"""Real finite control, posterior, selection, layout and voice-chain checks.

Storage/identity and local ASR I/O use clearly marked test fixtures. Numerical
oracles, WAV framing, exact source checking and the standalone JS runtime run.
This suite does not claim microphone/browser, GPU or speech-model validation.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import itertools
import json
import math
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from uuid import UUID, uuid4
import wave
from xml.etree import ElementTree

import pytest
from pydantic import ValidationError
from scipy.stats import beta

from skylee.sovereign import adaptive as a, consolidation as c, governor as g, spatial as s, voice as v
from skylee.sovereign.documents import canonical
from skylee.sovereign.store import RecordUnavailable
from test_v5_geometry_memory import context, quote, ASSUMPTIONS


def future(hours=1):
    return datetime.now(timezone.utc) + timedelta(hours=hours)


def governor(ctx=None, **kw):
    return g.Plan.model_validate({"observed": {"detail": .8, "challenge": .1},
        "target": {"detail": .3, "challenge": .7}, "observation": quote(ctx),
        "assumptions": ASSUMPTIONS, "owner_declared_observations": True, **kw})


def preferences(ctx=None, **kw):
    return a.Fit.model_validate({"observations": [{"event_id": uuid4(), "dimension": "detail", "preferred_high": True,
        "observed_at": datetime(2026, 1, 1, tzinfo=timezone.utc), "evidence": quote(ctx, "I prefer the detailed version.")}],
        "owner_confirmed_choices": True, "assumptions": ASSUMPTIONS, **kw})


def memory(ctx=None, texts=None, **kw):
    texts = texts or ["Reliability requires bounded retries.", "Use independent approval before production deployment."]
    return c.Propose.model_validate({"items": [{"key": f"item_{i}", "evidence": quote(ctx, text),
        "observed_at": datetime(2026, 1, 1, tzinfo=timezone.utc), "importance": .1 + .8*i/max(1, len(texts)-1)}
        for i, text in enumerate(texts)], "reference_time": datetime(2026, 2, 1, tzinfo=timezone.utc),
        "owner_confirmed_signals": True, "assumptions": ASSUMPTIONS, **kw})


def graph(ctx=None, **kw):
    binding = quote(ctx)
    return s.Compile.model_validate({"title": "Declared dependency map", "owner_approved": True,
        "nodes": [{"key": name, "label": name, "evidence": binding, "declared_risk": risk}
                  for name, risk in [("api", .1), ("db", .8), ("queue", .4), ("archive", .1)]],
        "edges": [{"source": left, "target": right, "relation": "depends_on", "evidence": binding}
                  for left, right in [("api", "db"), ("api", "queue")]],
        "assumptions": ASSUMPTIONS, **kw})


def pcm_wav(frames=1600, rate=16000, channels=1, width=2):
    out = io.BytesIO()
    with wave.open(out, "wb") as stream:
        stream.setnchannels(channels); stream.setsampwidth(width); stream.setframerate(rate)
        stream.writeframes(b"\0" * frames * channels * width)
    return out.getvalue()


async def opened(ctx):
    return await v.perform(ctx, "voice.open", {"purpose": "Explicit synthetic transcript test",
        "participant_notice": quote(ctx, "All participants authorized this visible local recording.").model_dump(mode="json"),
        "recording_visible": True, "participants_authorized": True, "expires_at": future().isoformat()})


def append(ctx, parent, *, sequence=1, utterance=1, start=0, end=1000, final=True, text="The margin is 20 percent."):
    return {"parent_id": parent["record_id"], "parent_sha256": parent["payload_sha256"], "sequence": sequence,
        "utterance_index": utterance, "speaker_alias": "participant", "start_ms": start, "end_ms": end,
        "is_final": final, "segment": {"mode": "transcript", "evidence": quote(ctx, text).model_dump(mode="json"),
        "owner_confirmed_transcription": True}}


def test_scalar_lqr_matches_independent_one_step_quadratic_minimizer():
    request = governor(horizon=1, max_adjustment=.5, observed={"detail": .3, "challenge": .2},
                       target={"detail": .5, "challenge": .5})
    result = g.solve(request)
    for name in g.AXES:
        x = getattr(request.observed, name)-getattr(request.target, name)
        aa, bb, qq = getattr(request.persistence, name), getattr(request.control_effect, name), getattr(request.state_weights, name)
        oracle = -qq*aa*bb*x/(request.action_penalty + qq*bb*bb)
        assert result["path"][0]["actions"][name] == pytest.approx(oracle)
    assert result["quadratic_model_cost"] == pytest.approx(result["unconstrained_cost_lower_bound"])
    assert result["optimal_for_declared_model"]


def test_governor_saturation_is_reported_and_bounds_predictions():
    request = governor(max_adjustment=.01)
    result = g.solve(request)
    assert result["projected_actions"] and not result["optimal_for_declared_model"]
    assert result["quadratic_model_cost"] >= result["unconstrained_cost_lower_bound"]
    for step in result["path"]:
        assert max(abs(x) for x in step["actions"].values()) <= .01
        assert all(0 <= x <= 1 for x in step["predicted"].values())
    assert not result["human_state_inferred"]


def test_governor_zero_error_has_zero_action_cost():
    request = governor(observed={"detail": .3, "challenge": .7})
    result = g.solve(request)
    assert result["quadratic_model_cost"] == 0
    assert all(set(row["actions"].values()) == {0.} for row in result["path"])


@pytest.mark.parametrize("changes", [{"owner_declared_observations": False}, {"horizon": 21},
    {"control_effect": {"detail": 0, "challenge": .5}}, {"state_weights": {"detail": 0, "challenge": 1}},
    {"observed": {"detail": math.nan, "challenge": 1}}, {"max_adjustment": 0}])
def test_governor_rejects_unapproved_or_unbounded_model(changes):
    with pytest.raises(ValidationError):
        governor(**changes)


@pytest.mark.asyncio
async def test_reviewed_governor_replays_owner_override_and_rejects_tamper():
    ctx = context()
    planned = await g.perform(ctx, "governor.plan", governor(ctx).model_dump(mode="json"))
    reviewed = await g.perform(ctx, "governor.review", {"plan_id": planned["record_id"],
        "plan_sha256": planned["payload_sha256"], "selected": {"detail": .2, "challenge": .9},
        "owner_approved": True, "note": "I choose my own presentation settings.", "expires_at": future().isoformat()})
    summary = await g.analysis_context(ctx, reviewed["record_id"])
    assert summary["result"]["detail"] == .2 and summary["result"]["challenge"] == .9
    assert not summary["result"]["automatic_chat_override"]
    ctx.store.records[UUID(planned["record_id"])]["payload"]["result"]["quadratic_model_cost"] = 0
    with pytest.raises(ValueError):
        await g.analysis_context(ctx, reviewed["record_id"])


@pytest.mark.parametrize("aa,bb", [(1, 1), (2, 5), (60, 1), (1, 70), (155, 144)])
def test_beta_distribution_matches_independent_scipy_oracle(aa, bb):
    for x in (.001, .01, .1, .5, .9, .99, .999):
        assert a.beta_cdf(x, aa, bb) == pytest.approx(beta.cdf(x, aa, bb), abs=3e-13)
    for quantile in (.005, .025, .5, .975, .995):
        assert a.beta_quantile(quantile, aa, bb) == pytest.approx(beta.ppf(quantile, aa, bb), abs=2e-12)


def test_preference_posterior_updates_only_explicit_dimension():
    result = a.fit(preferences())
    detail = result["dimensions"]["detail"]
    assert detail["posterior_mean"] == pytest.approx(2/3)
    assert detail["alpha"] == 2 and detail["beta"] == 1
    assert all(result["dimensions"][d]["posterior_mean"] == .5 for d in ("challenge", "visuals", "pace"))
    assert not result["mental_health_or_personality_inferred"]


@pytest.mark.parametrize("duplicate_event", [True, False])
def test_preference_duplicate_event_or_same_source_span_cannot_inflate_evidence(duplicate_event):
    request = preferences().model_dump(mode="json")
    second = deepcopy(request["observations"][0])
    if not duplicate_event:
        second["event_id"] = str(uuid4())
    request["observations"].append(second)
    with pytest.raises(ValidationError):
        a.Fit.model_validate(request)


@pytest.mark.asyncio
async def test_adaptive_review_requires_all_dimensions_and_current_owner_source():
    ctx = context()
    fitted = await a.perform(ctx, "adaptive.fit", preferences(ctx).model_dump(mode="json"))
    data = {"fit_id": fitted["record_id"], "fit_sha256": fitted["payload_sha256"],
            "selected": {"detail": 0., "challenge": 1., "visuals": 1., "pace": .8},
            "owner_approved": True, "expires_at": future().isoformat(), "note": "Use the settings I explicitly selected."}
    reviewed = await a.perform(ctx, "adaptive.review", data)
    summary = await a.analysis_context(ctx, reviewed["record_id"])
    assert summary["result"]["selected"] == data["selected"]
    assert summary["result"]["suggested_word_budget"] == 80
    assert summary["result"]["offer_visual_summary"]
    del data["selected"]["pace"]
    with pytest.raises(ValidationError):
        await a.perform(ctx, "adaptive.review", data)
    ctx.store.withdrawn.add(UUID(fitted["request"]["observations"][0]["evidence"]["source_id"]))
    with pytest.raises(RecordUnavailable):
        await a.analysis_context(ctx, reviewed["record_id"])


def test_consolidation_budget_selection_matches_exhaustive_subset_oracle():
    request = memory(texts=[f"Unique memory {i} " + "evidence " * (i + 1) for i in range(7)], byte_budget=800)
    result = c.select(request)
    rows = result["scores"]
    values = []
    for selected in itertools.product((False, True), repeat=len(rows)):
        chosen = [row for keep, row in zip(selected, rows) if keep]
        cost = sum(row["units"]*32 for row in chosen)
        if cost <= request.byte_budget:
            values.append((sum(row["utility_micro"] for row in chosen), tuple(row["key"] for row in chosen)))
    best_score = max(row[0] for row in values)
    best_keys = min(keys for score, keys in values if score == best_score)
    assert result["total_utility_micro"] == best_score
    assert result["selected_keys"] == list(best_keys)
    assert result["total_accounted_bytes"] <= request.byte_budget


def test_consolidation_duplicate_uses_highest_declared_utility_and_preserves_originals():
    request = memory(texts=["Same exact source memory."]*2)
    result = c.select(request)
    assert result["duplicate_of"] == {"item_0": "item_1"}
    assert result["selected_keys"] == ["item_1"]
    assert not result["discarded_originals"]


def test_consolidation_half_life_and_pinned_principles_are_explicit():
    data = memory().model_dump(mode="json")
    data["reference_time"] = "2026-04-01T00:00:00Z"
    data["half_life_days"] = 90
    data["items"][1]["foundational"] = True
    result = c.select(c.Propose.model_validate(data))
    assert result["scores"][0]["decay"] == pytest.approx(.5)
    assert result["scores"][1]["decay"] == 1


@pytest.mark.asyncio
async def test_consolidation_review_then_recall_exact_sources_and_removes_on_source_revoke():
    ctx = context()
    proposal = await c.perform(ctx, "consolidation.propose", memory(ctx).model_dump(mode="json"))
    reviewed = await c.perform(ctx, "consolidation.review", {"proposal_id": proposal["record_id"],
        "proposal_sha256": proposal["payload_sha256"], "selected_keys": proposal["result"]["selected_keys"],
        "owner_approved": True, "expires_at": future().isoformat(), "note": "Retain these precise source spans."})
    recalled = await c.perform(ctx, "consolidation.recall", {"memory_id": reviewed["record_id"],
        "memory_sha256": reviewed["payload_sha256"], "query": "reliability retries"})
    summary = await c.analysis_context(ctx, recalled["record_id"])
    assert summary["result"]["matches"][0]["text"] == "Reliability requires bounded retries."
    assert len(summary["result"]["matches"]) == 1
    ctx.store.withdrawn.add(UUID(proposal["request"]["items"][0]["evidence"]["source_id"]))
    with pytest.raises(RecordUnavailable):
        await c.analysis_context(ctx, reviewed["record_id"])


@pytest.mark.asyncio
async def test_consolidation_unreviewed_proposal_cannot_enter_analysis():
    ctx = context()
    proposal = await c.perform(ctx, "consolidation.propose", memory(ctx).model_dump(mode="json"))
    with pytest.raises(ValueError):
        await c.analysis_context(ctx, proposal["record_id"])


def test_spatial_real_layout_is_finite_deterministic_and_preserves_components():
    request = graph()
    result = s.layout(request)
    assert result == s.layout(request)
    assert result["connected_components"] == [["api", "db", "queue"], ["archive"]]
    assert all(math.isfinite(node[dim]) and abs(node[dim]) <= .900000001 for node in result["nodes"] for dim in ("x", "y"))
    assert {n["key"]: n["degree"] for n in result["nodes"]} == {"api": 2, "db": 1, "queue": 1, "archive": 0}
    assert not result["risk_inferred"] and not result["geometry_is_semantic_distance"]


@pytest.mark.parametrize("bad_edge", [{"source": "api", "target": "api"}, {"source": "api", "target": "missing"}])
def test_spatial_unknown_and_self_edges_fail_before_computation(bad_edge):
    with pytest.raises(ValidationError):
        graph(edges=[{**bad_edge, "relation": "declared", "evidence": quote()}])


@pytest.mark.asyncio
async def test_spatial_exports_untrusted_labels_as_data_and_verify_artifact_hashes():
    ctx = context(); ctx.allowed.add("artifact_execution")
    request = graph(ctx).model_dump(mode="json")
    request["nodes"][0]["label"] = '</script><script>fetch("https://leak.invalid")</script>'
    request["title"] = '<img src="https://leak.invalid">'
    compiled = await s.perform(ctx, "spatial.compile", request)
    exported = await s.perform(ctx, "spatial.export", {"graph_id": compiled["record_id"],
        "graph_sha256": compiled["payload_sha256"], "formats": ["html", "svg", "json"]})
    for artifact in exported["artifacts"]:
        data = base64.b64decode(artifact["content_base64"])
        assert hashlib.sha256(data).hexdigest() == artifact["sha256"]
        assert len(data) == artifact["bytes"]
        if artifact["path"].endswith("html"):
            text = data.decode()
            assert len(re.findall(r"<script(?:\s|>)", text)) == 1
            assert request["nodes"][0]["label"] not in text
            assert "connect-src &#x27;none&#x27;" in text
            assert "sha256-"+s.runtime_hash() in text
        if artifact["path"].endswith("svg"):
            root = ElementTree.fromstring(data)
            assert all(n.tag.rsplit("}", 1)[-1] not in ("script", "image", "foreignObject") for n in root.iter())
    replay = await s.analysis_context(ctx, compiled["record_id"])
    assert replay["result"]["node_count"] == 4


def test_spatial_fixed_javascript_runtime_really_handles_selection_without_network(tmp_path):
    request = graph()
    value = {"request": request.model_dump(mode="json"), "result": s.layout(request), "source_bindings": []}
    data = {"title": request.title, "assumptions": request.assumptions, "result": value["result"],
            "node_bindings": {"api": {"text": "Untrusted </script> source", "citation": "exact-source"}}}
    packed = base64.b64encode(canonical(data)).decode()
    runner = r'''
const vm=require('node:vm'),fs=require('node:fs');const events={},elements={};let painted=0;
const context={clearRect(){},beginPath(){},moveTo(){},lineTo(){},stroke(){},arc(){},fill(){},fillText(){painted++},setTransform(){}};
function element(id){return elements[id]??=( {id,value:'',style:{},dataset:{},clientWidth:900,textContent:'',children:[],
 addEventListener(event,fn){events[id+':'+event]=fn},append(x){this.children.push(x)},getContext(){return context},getBoundingClientRect(){return {left:0,top:0,width:900,height:585}}});}
element('view').dataset.spec=process.argv[3];const sandbox={document:{getElementById:element,createElement:()=>element('opt'+Math.random())},
 window:{devicePixelRatio:1},ResizeObserver:class{constructor(fn){this.fn=fn}observe(){this.fn()}},TextDecoder,Uint8Array,atob:x=>Buffer.from(x,'base64').toString('binary')};
vm.runInNewContext(fs.readFileSync(process.argv[2],'utf8'),sandbox,{timeout:1000});
element('node-picker').value='api';events['node-picker:change']();
if(!element('detail').textContent.includes('Untrusted </script> source')||painted===0)throw Error('Selection or paint failed');
element('filter').value='missing';events['filter:input']();events['reset:click']();
if(element('filter').value!=='')throw Error('Reset failed');console.log(JSON.stringify({painted,nodes:element('node-picker').children.length}));
'''
    runtime, script = tmp_path / "runtime.js", tmp_path / "runner.js"
    runtime.write_text(s.RUNTIME); script.write_text(runner)
    result = subprocess.run(["node", str(script), str(runtime), packed], check=True, capture_output=True, text=True, timeout=10)
    assert json.loads(result.stdout)["nodes"] == 4


def test_browser_pcm_encoder_produces_real_wav_and_enforces_sample_budget(tmp_path):
    root = Path(__file__).resolve().parents[1]
    runner = r'''
const fs=require('node:fs'),vm=require('node:vm'),ts=require(process.argv[2]);
const source=fs.readFileSync(process.argv[3],'utf8'),output=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const api={};vm.runInNewContext(output,{exports:api,Float32Array,ArrayBuffer,DataView,Number,Math,Error},{timeout:1000});
const values=new Float32Array([0,1,-1,.5,-.5,2,-2]);const wav=api.encodePcm16Wav(values);
for(const invalid of [new Float32Array(),new Float32Array(192001),new Float32Array([NaN])]){let refused=false;try{api.encodePcm16Wav(invalid)}catch{refused=true}if(!refused)throw Error('Invalid input accepted');}
let refused=false;try{api.assembleMono([new Float32Array(4097)],16000)}catch{refused=true}if(!refused)throw Error('Frame bound failed');
api.captureToWav([values],16000).then(value=>{if(value.samples!==7||value.duration_ms!==7/16)throw Error('Duration mismatch');console.log(Buffer.from(wav).toString('base64'));});
'''
    script = tmp_path / "pcm.cjs"; script.write_text(runner)
    result = subprocess.run(["node", str(script), str(root / "frontend/node_modules/typescript"),
        str(root / "frontend/src/voicePcm.ts")], check=True, capture_output=True, text=True, timeout=10)
    raw = base64.b64decode(result.stdout.strip())
    with wave.open(io.BytesIO(raw)) as stream:
        assert stream.getnchannels() == 1 and stream.getframerate() == 16000 and stream.getsampwidth() == 2
        assert stream.getnframes() == 7
        import struct
        assert list(struct.unpack("<7h", stream.readframes(7))) == [0,32767,-32768,16384,-16384,32767,-32768]


def test_actual_audio_worklet_downmixes_caps_duration_and_stops_once(tmp_path):
    root = Path(__file__).resolve().parents[1]
    runner = r'''
const fs=require('node:fs'),vm=require('node:vm');let Processor;
class Base{constructor(){this.port={messages:[],postMessage(value){this.messages.push(value)}};}}
vm.runInNewContext(fs.readFileSync(process.argv[2],'utf8'),{AudioWorkletProcessor:Base,Float32Array,Math,sampleRate:16000,registerProcessor(name,type){if(name!=='skylee-voice-capture')throw Error('Name mismatch');Processor=type;}},{timeout:1000});
const instance=new Processor(),left=new Float32Array(128).fill(.5),right=new Float32Array(128).fill(-.5),out=new Float32Array(128).fill(1);
let live=true;for(let i=0;i<2000&&live;i++)live=instance.process([[left,right]],[[out]]);
if(live||out.some(x=>x!==0))throw Error('Processor failed to stop or muted output leaked');
const frames=instance.port.messages.filter(x=>x.type==='samples'),done=instance.port.messages.filter(x=>x.type==='done');
if(done.length!==1||done[0].total!==192000||frames.reduce((n,x)=>n+x.samples.length,0)!==192000||frames.some((x,i)=>x.sequence!==i||x.samples.some(n=>n!==0)))throw Error('Framing or downmix mismatch');
instance.port.onmessage({data:{type:'stop'}});if(instance.port.messages.filter(x=>x.type==='done').length!==1)throw Error('Repeated stop duplicated terminal event');
const short=new Processor();short.process([[left]],[[out]]);short.port.onmessage({data:{type:'stop'}});if(short.port.messages.at(-1).total!==128||short.process([[left]],[[out]])!==false)throw Error('Explicit stop failed');
console.log(JSON.stringify({samples:done[0].total,frames:frames.length}));
'''
    script = tmp_path / "worklet.cjs"; script.write_text(runner)
    result = subprocess.run(["node", str(script), str(root / "frontend/public/voice-capture-processor.js")],
                            check=True, capture_output=True, text=True, timeout=10)
    assert json.loads(result.stdout) == {"samples": 192000, "frames": 47}


@pytest.mark.parametrize("frames,rate,channels,width", [(192001,16000,1,2), (100,8000,1,2), (100,16000,2,2), (100,16000,1,1)])
def test_voice_pcm_rate_channels_width_and_duration_are_enforced(frames, rate, channels, width):
    with pytest.raises(ValueError):
        v.wav_details(pcm_wav(frames, rate, channels, width))


def test_voice_pcm_valid_duration_and_truncation():
    data = pcm_wav()
    assert v.wav_details(data)["duration_ms"] == 100
    with pytest.raises(ValueError):
        v.wav_details(data[:-1])


def test_voice_asr_fails_closed_without_operator_revision(monkeypatch):
    monkeypatch.delenv("SKYLEE_VOICE_ASR_SHA256", raising=False)
    with pytest.raises(ValueError, match="approved"):
        v.transcribe(pcm_wav(), "en")


@pytest.mark.parametrize("mime", ["audio/wav", "audio/mpeg"])
def test_generic_audio_ingestion_cannot_load_model_without_approved_revision(monkeypatch, tmp_path, mime):
    """The real ingestion branch must enforce enrollment before ASR construction.

    PyAV duration and the model constructor are isolated I/O fixtures here; no
    speech-model accuracy is claimed by this regression.
    """
    from skylee.parser import parse

    class Audio:
        duration = 100_000
        def __enter__(self): return self
        def __exit__(self, *_): return False

    constructed = []
    def forbidden_model(*args, **kwargs):
        constructed.append((args, kwargs))
        raise AssertionError("Model construction bypassed operator enrollment")

    monkeypatch.setitem(sys.modules, "av", SimpleNamespace(open=lambda _: Audio()))
    monkeypatch.setitem(sys.modules, "faster_whisper", SimpleNamespace(WhisperModel=forbidden_model))
    monkeypatch.setenv("ASR_MODEL", str(tmp_path))
    monkeypatch.delenv("SKYLEE_VOICE_ASR_SHA256", raising=False)
    with pytest.raises(ValueError, match="approved"):
        parse(pcm_wav(), mime, 1)
    assert constructed == []


def test_generic_audio_ingestion_checks_digest_and_consumes_model_iterator_under_lock(monkeypatch, tmp_path):
    from skylee.parser import parse

    for name in ("model.bin", "config.json", "tokenizer.json"):
        (tmp_path/name).write_bytes(name.encode())
    revision = v.model_revision(tmp_path)
    calls = []

    class Audio:
        duration = 100_000
        def __enter__(self): return self
        def __exit__(self, *_): return False

    class Model:
        def __init__(self, path, **options):
            assert v.MODEL_LOCK.locked()
            assert path == str(tmp_path.resolve())
            assert options == {"device": "cpu", "compute_type": "int8", "local_files_only": True}
            calls.append("construct")
        def transcribe(self, data, **options):
            assert v.MODEL_LOCK.locked()
            assert data.read() == pcm_wav()
            assert options == {"vad_filter": True}
            def segments():
                assert v.MODEL_LOCK.locked()
                calls.append("consume")
                yield SimpleNamespace(start=0., end=.1, text="Pinned local transcript")
            return segments(), SimpleNamespace(language="en")

    monkeypatch.setitem(sys.modules, "av", SimpleNamespace(open=lambda _: Audio()))
    monkeypatch.setitem(sys.modules, "faster_whisper", SimpleNamespace(WhisperModel=Model))
    monkeypatch.setenv("ASR_MODEL", str(tmp_path))
    monkeypatch.setenv("SKYLEE_VOICE_ASR_SHA256", "0" * 64)
    v._model.cache_clear()
    try:
        with pytest.raises(ValueError, match="approved digest"):
            parse(pcm_wav(), "audio/wav", 1)
        assert calls == []
        monkeypatch.setenv("SKYLEE_VOICE_ASR_SHA256", revision)
        assert parse(pcm_wav(), "audio/wav", 1) == [
            (1, "[0.0s–0.1s] Pinned local transcript", "local-whisper:" + revision)]
        assert calls == ["construct", "consume"]
        assert not v.MODEL_LOCK.locked()
    finally:
        v._model.cache_clear()


def test_voice_model_digest_binds_all_runtime_artifacts_and_rejects_symlinks(tmp_path):
    for name in ("model.bin", "config.json", "tokenizer.json"):
        (tmp_path/name).write_bytes(name.encode())
    first = v.model_revision(tmp_path)
    (tmp_path/"config.json").write_bytes(b"changed")
    assert first != v.model_revision(tmp_path)
    (tmp_path/"vocabulary.json").symlink_to(tmp_path/"config.json")
    with pytest.raises(ValueError):
        v.model_revision(tmp_path)


@pytest.mark.parametrize("mutation", ["text", "duration", "timestamp"])
def test_voice_asr_result_checks_text_and_pcm_timing_consistency(mutation):
    value = {"text": "Source transcript", "segments": [{"start_ms": 0, "end_ms": 100, "text": "Source transcript"}],
        "language": "en", "model_revision": "a"*64, "audio": v.wav_details(pcm_wav()),
        "transcription_verified": False, "method": "local_faster_whisper_cpu_int8_silero_vad"}
    if mutation == "text":
        value["text"] = "Substituted transcript"
    elif mutation == "duration":
        value["audio"]["duration_ms"] = 1000
    else:
        value["segments"][0]["end_ms"] = 2000
    with pytest.raises(ValidationError):
        v.ASRResult.model_validate(value)


@pytest.mark.asyncio
async def test_voice_partial_revision_chain_finalization_and_exact_source_assistance():
    ctx = context()
    session = await opened(ctx)
    partial = await v.perform(ctx, "voice.append", append(ctx, session, final=False, text="The margin"))
    final = await v.perform(ctx, "voice.append", append(ctx, partial, sequence=2, end=2000))
    done = await v.perform(ctx, "voice.finalize", {"parent_id": final["record_id"],
        "parent_sha256": final["payload_sha256"], "expected_events": 2, "owner_confirmed_stop": True})
    transcript = await v.analysis_context(ctx, done["record_id"])
    assert len(transcript["result"]["transcript"]) == 1
    assert transcript["result"]["transcript"][0]["text"] == "The margin is 20 percent."
    assisted = await v.perform(ctx, "voice.assist", {"snapshot_id": done["record_id"],
        "snapshot_sha256": done["payload_sha256"], "source_quotes": [quote(ctx, "The margin is 10 percent.").model_dump(mode="json")]})
    replay = await v.analysis_context(ctx, assisted["record_id"])
    hit = replay["result"]["matches"][0]
    assert hit["numeric_review_suggested"] and not hit["contradiction_verified"]
    assert replay["event_chain_replayed"] and not replay["audio_semantics_independently_verified"]
    with pytest.raises(ValueError, match="finalized"):
        await v.perform(ctx, "voice.append", append(ctx, done, sequence=3, utterance=2, start=2000, end=3000))


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"sequence": 2}, {"utterance_index": 2}, {"parent_sha256": "0"*64}])
async def test_voice_rejects_noncontiguous_or_substituted_parent(change):
    ctx = context(); session = await opened(ctx)
    with pytest.raises(ValueError):
        await v.perform(ctx, "voice.append", {**append(ctx, session), **change})


@pytest.mark.asyncio
async def test_voice_cannot_replace_final_utterance_or_close_partial():
    ctx = context(); session = await opened(ctx)
    partial = await v.perform(ctx, "voice.append", append(ctx, session, final=False))
    with pytest.raises(ValueError, match="finalized"):
        await v.perform(ctx, "voice.finalize", {"parent_id": partial["record_id"],
            "parent_sha256": partial["payload_sha256"], "expected_events": 1, "owner_confirmed_stop": True})
    final = await v.perform(ctx, "voice.append", append(ctx, partial, sequence=2))
    with pytest.raises(ValueError, match="immutable"):
        await v.perform(ctx, "voice.append", append(ctx, final, sequence=3))


@pytest.mark.asyncio
async def test_voice_chain_detects_source_withdrawal_and_record_substitution():
    ctx = context(); session = await opened(ctx)
    segment = await v.perform(ctx, "voice.append", append(ctx, session))
    ctx.store.records[UUID(session["record_id"])]["payload"]["request"]["purpose"] = "Altered purpose after source enrollment."
    with pytest.raises(ValueError, match="digest"):
        await v.perform(ctx, "voice.finalize", {"parent_id": segment["record_id"],
            "parent_sha256": segment["payload_sha256"], "expected_events": 1, "owner_confirmed_stop": True})


@pytest.mark.asyncio
async def test_voice_finalized_memory_survives_capture_expiry_but_open_branch_cannot_append():
    ctx = context(); session = await opened(ctx)
    segment = await v.perform(ctx, "voice.append", append(ctx, session))
    final = await v.perform(ctx, "voice.finalize", {"parent_id": segment["record_id"],
        "parent_sha256": segment["payload_sha256"], "expected_events": 1, "owner_confirmed_stop": True})
    def expired(_):
        raise ValueError("Simulated elapsed live session expiry")
    ctx.require_valid_until = expired
    assert (await v.analysis_context(ctx, final["record_id"]))["event_chain_replayed"]
    with pytest.raises(ValueError, match="elapsed"):
        await v.perform(ctx, "voice.append", append(ctx, segment, sequence=2, utterance=2, start=1000, end=2000))


@pytest.mark.asyncio
async def test_voice_audio_calls_local_asr_only_after_file_and_duration_checks(monkeypatch):
    ctx = context(); session = await opened(ctx); data = pcm_wav()
    rid = ctx.store.add("source.file", {"text": "Uploaded audio"}, metadata={"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)})
    async def file_bytes(file_id):
        assert str(file_id) == str(rid)
        return data
    ctx.file_bytes = file_bytes
    calls = []
    def local_asr_fixture(raw, language):
        calls.append((raw, language))
        return {"text": "Local source", "segments": [{"start_ms": 0, "end_ms": 100, "text": "Local source"}],
            "language": "en", "model_revision": "a"*64, "audio": v.wav_details(raw),
            "transcription_verified": False, "method": "local_faster_whisper_cpu_int8_silero_vad"}
    monkeypatch.setattr(v, "transcribe", local_asr_fixture)
    request = append(ctx, session, end=100)
    request["segment"] = {"mode": "wav", "file_id": str(rid), "file_sha256": hashlib.sha256(data).hexdigest(), "language": "en"}
    result = await v.perform(ctx, "voice.append", request)
    assert calls == [(data, "en")]
    assert result["result"]["method"].startswith("local_")
    assert not result["external_inference"]
    calls.clear(); request["end_ms"] = 1010
    with pytest.raises(ValueError, match="duration"):
        await v.perform(ctx, "voice.append", request)
    assert not calls


@pytest.mark.asyncio
@pytest.mark.parametrize("module,operation,make_request", [(g, "governor.plan", governor), (a, "adaptive.fit", preferences),
    (c, "consolidation.propose", memory), (s, "spatial.compile", graph)])
async def test_each_family_blocks_foreign_and_withdrawn_source_before_publication(module, operation, make_request):
    ctx = context(); ctx.allowed.add("artifact_execution")
    data = make_request(ctx).model_dump(mode="json")
    first = next(iter(ctx.store.records))
    ctx.store.records[first]["owner"] = uuid4()
    with pytest.raises(RecordUnavailable):
        await module.perform(ctx, operation, data)
    assert not ctx.store.writes


@pytest.mark.asyncio
@pytest.mark.parametrize("module,operation,make_request", [(g, "governor.plan", governor), (a, "adaptive.fit", preferences),
    (c, "consolidation.propose", memory), (s, "spatial.compile", graph)])
async def test_each_family_requires_current_consent(module, operation, make_request):
    ctx = context(); data = make_request(ctx).model_dump(mode="json"); ctx.allowed.clear()
    with pytest.raises(PermissionError):
        await module.perform(ctx, operation, data)
    assert not ctx.store.writes
