"""Visible, consented, local audio chunks and immutable transcript branches.

This service accepts bounded WAV chunks or owner-confirmed source transcripts.
It does not record a microphone, join calls, collect system audio, or certify a
transcription. A caller serializes its exact parent snapshot and event sequence;
concurrent writers create explicitly distinct branches rather than overwrites.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import math
import os
import re
import threading
import wave
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, bounded_file, save_replay_record, sha

VERSION = "consented-local-voice-branches-v1"
NAME = r"^[A-Za-z][A-Za-z0-9_]{0,47}$"
MAX_EVENTS = 48
MAX_SEGMENTS = 32
MAX_WAV_BYTES = 512_000
MODEL_LOCK = threading.Lock()


class Open(Request):
    purpose: str = Field(min_length=10, max_length=1000)
    participant_notice: Quote
    recording_visible: StrictBool
    participants_authorized: StrictBool
    local_processing_only: Literal[True] = True
    expires_at: datetime

    @model_validator(mode="after")
    def explicit(self):
        if not self.recording_visible or not self.participants_authorized or self.expires_at.tzinfo is None:
            raise ValueError("Visible recording, participant authorization and dated expiry are required")
        return self


class Transcript(Request):
    mode: Literal["transcript"]
    evidence: Quote
    owner_confirmed_transcription: StrictBool

    @model_validator(mode="after")
    def explicit(self):
        if not self.owner_confirmed_transcription:
            raise ValueError("The owner must confirm the supplied transcript")
        return self


class Audio(Request):
    mode: Literal["wav"]
    file_id: UUID
    file_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    language: str = Field(default="en", pattern=r"^[a-z]{2}$")


class Append(Request):
    parent_id: UUID
    parent_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    sequence: int = Field(ge=1, le=MAX_EVENTS)
    utterance_index: int = Field(ge=1, le=MAX_SEGMENTS)
    speaker_alias: str = Field(pattern=NAME)
    start_ms: int = Field(ge=0, le=1_800_000)
    end_ms: int = Field(gt=0, le=1_800_000)
    is_final: StrictBool
    segment: Annotated[Transcript | Audio, Field(discriminator="mode")]

    @model_validator(mode="after")
    def duration(self):
        if not 0 < self.end_ms-self.start_ms <= 120_000:
            raise ValueError("Transcript segments must span at most two minutes")
        if isinstance(self.segment, Audio) and self.end_ms-self.start_ms > 12_000:
            raise ValueError("Audio chunks are limited to twelve seconds")
        return self


class Finalize(Request):
    parent_id: UUID
    parent_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_events: int = Field(ge=1, le=MAX_EVENTS)
    owner_confirmed_stop: StrictBool

    @model_validator(mode="after")
    def stopped(self):
        if not self.owner_confirmed_stop:
            raise ValueError("The owner must confirm that capture has stopped")
        return self


class Assist(Request):
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_quotes: list[Quote] = Field(min_length=1, max_length=24)
    limit: int = Field(default=5, ge=1, le=8)


class ASRSpan(Request):
    start_ms: int = Field(ge=0, le=12100)
    end_ms: int = Field(ge=0, le=12100)
    text: str = Field(max_length=8000)


class AudioDetails(Request):
    samples: int = Field(ge=1, le=192000)
    sample_rate: Literal[16000]
    channels: Literal[1]
    duration_ms: float = Field(gt=0, le=12000)


class ASRResult(Request):
    text: str = Field(max_length=8000)
    segments: list[ASRSpan] = Field(max_length=48)
    language: str = Field(pattern=r"^[a-z]{2}$")
    model_revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    audio: AudioDetails
    transcription_verified: Literal[False]
    method: Literal["local_faster_whisper_cpu_int8_silero_vad"]

    @model_validator(mode="after")
    def framed(self):
        if abs(self.audio.duration_ms-self.audio.samples/16) > 1e-9:
            raise ValueError("ASR metadata duration does not match its PCM sample count")
        previous = 0
        for span in self.segments:
            if not previous <= span.start_ms <= span.end_ms <= self.audio.duration_ms + 100:
                raise ValueError("ASR transcript segment timestamps are inconsistent")
            previous = span.end_ms
        if " ".join(span.text.strip() for span in self.segments).strip() != self.text:
            raise ValueError("ASR transcript differs from its recorded segment text")
        return self


OPERATIONS = {"voice.open": Open, "voice.append": Append, "voice.finalize": Finalize, "voice.assist": Assist}
CONSENTS = {name: "memory" for name in OPERATIONS}


def wav_details(data):
    if not 44 <= len(data) <= MAX_WAV_BYTES or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("Only a bounded RIFF/WAVE audio chunk is accepted")
    try:
        with wave.open(io.BytesIO(data), "rb") as stream:
            channels, width, rate, frames = stream.getnchannels(), stream.getsampwidth(), stream.getframerate(), stream.getnframes()
            if channels != 1 or width != 2 or rate != 16000 or stream.getcomptype() != "NONE" or not 1 <= frames <= 192000:
                raise ValueError("Audio requires mono PCM16 at 16 kHz, at most twelve seconds")
            samples = stream.readframes(frames + 1)
            if len(samples) != frames * 2:
                raise ValueError("Audio sample framing is truncated or inconsistent")
    except (wave.Error, EOFError) as exc:
        raise ValueError("Invalid PCM WAV framing") from exc
    return {"samples": frames, "sample_rate": rate, "channels": channels, "duration_ms": frames/16}


def model_revision(path):
    root = Path(path)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("ASR_MODEL must name an existing local model directory")
    files = sorted(p for p in root.iterdir() if not p.name.startswith(".") and p.suffix in (".json", ".txt", ".bin"))
    names = {p.name for p in files}
    if not {"model.bin", "config.json", "tokenizer.json"} <= names or len(files) > 24:
        raise ValueError("ASR model artifacts are incomplete or exceed policy")
    total, hashes = 0, []
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError("ASR artifacts must be regular local files")
        size = path.stat().st_size
        total += size
        if total > 3_000_000_000:
            raise ValueError("ASR model artifacts exceed three gigabytes")
        digest = hashlib.sha256()
        with path.open("rb") as source:
            while chunk := source.read(1024*1024):
                digest.update(chunk)
        hashes.append([path.name, size, digest.hexdigest()])
    return sha(hashes)


@lru_cache(maxsize=1)
def _model(path, expected_revision, stamps):
    # Only an operator-provisioned immutable model directory is allowed. No hub
    # lookup, remote code, user path, or download fallback can occur here.
    if model_revision(path) != expected_revision:
        raise ValueError("Local ASR artifacts differ from the operator-approved digest")
    from faster_whisper import WhisperModel
    return WhisperModel(path, device="cpu", compute_type="int8", local_files_only=True)


def approved_model():
    """Return (local_model, revision); caller must hold MODEL_LOCK while using it.

    Shared by bounded voice chunks and generic ingestion so uploading a file
    cannot bypass the same operator enrollment. No model is constructed until
    both the local artifact bundle and its configured digest pass validation.
    """
    path, expected = os.environ.get("ASR_MODEL", ""), os.environ.get("SKYLEE_VOICE_ASR_SHA256", "")
    if not path or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("Local voice ASR requires ASR_MODEL and its approved SKYLEE_VOICE_ASR_SHA256")
    root = Path(path)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("ASR_MODEL must be an operator-provisioned local directory")
    artifacts = sorted(p for p in root.iterdir() if not p.name.startswith(".") and p.suffix in (".json", ".txt", ".bin"))
    if len(artifacts) > 24 or any(p.is_symlink() or not p.is_file() for p in artifacts):
        raise ValueError("Invalid ASR artifact directory")
    stamps = tuple((p.name, p.stat().st_size, p.stat().st_mtime_ns, p.stat().st_ino) for p in artifacts)
    return _model(str(root.resolve()), expected, stamps), expected


def transcribe(data, language):
    details = wav_details(data)
    with MODEL_LOCK:
        model, expected = approved_model()
        segments, info = model.transcribe(io.BytesIO(data), language=language, vad_filter=True,
            beam_size=1, condition_on_previous_text=False, temperature=0., max_new_tokens=256)
        output = []
        for segment in segments:
            if len(output) >= 48 or not 0 <= segment.start <= segment.end <= details["duration_ms"]/1000 + .1:
                raise ValueError("ASR segment bounds exceeded")
            output.append({"start_ms": round(segment.start*1000), "end_ms": round(segment.end*1000), "text": segment.text})
        text = " ".join(segment["text"].strip() for segment in output).strip()
        if len(text) > 8000:
            raise ValueError("ASR transcript exceeds the chunk text bound")
    return {"text": text, "segments": output, "language": info.language,
            "model_revision": expected, "audio": details, "transcription_verified": False,
            "method": "local_faster_whisper_cpu_int8_silero_vad"}


def merge_segment(current, request, result, identifier):
    if request.sequence != len(current["events"]) + 1:
        raise ValueError("Voice events must be exactly contiguous on the selected branch")
    segments = [dict(item) for item in current["segments"]]
    row = {"utterance_index": request.utterance_index, "speaker_alias": request.speaker_alias,
           "start_ms": request.start_ms, "end_ms": request.end_ms, "is_final": request.is_final,
           "text": result["text"], "record_id": str(identifier), "citation": f"[Record:{identifier}:0]",
           "transcription_verified": result["transcription_verified"]}
    if segments and not segments[-1]["is_final"]:
        previous = segments[-1]
        if (request.utterance_index != previous["utterance_index"] or request.speaker_alias != previous["speaker_alias"]
                or request.start_ms != previous["start_ms"] or request.end_ms < previous["end_ms"]):
            raise ValueError("A partial utterance must be revised in place with its speaker and start preserved")
        segments[-1] = row
    else:
        if request.utterance_index != len(segments) + 1 or (segments and request.start_ms < segments[-1]["end_ms"]):
            raise ValueError("Final utterances are immutable; append a consecutive nonoverlapping utterance")
        segments.append(row)
    return segments


async def _checked_open(sources, value):
    request = Open.model_validate(value["request"])
    binding = await sources.quote(request.participant_notice)
    expected = {"version": VERSION, "request": request.model_dump(mode="json"),
                "source_bindings": [binding], "sequence": 0, "state": "open"}
    if canonical(value) != canonical(expected):
        raise ValueError("Voice session declaration differs from its committed notice")
    return request


async def _checked_segment(ctx, sources, value):
    request = Append.model_validate(value["request"])
    result = value["result"]
    if isinstance(request.segment, Transcript):
        binding = await sources.quote(request.segment.evidence)
        expected_result = {"text": request.segment.evidence.text, "transcription_verified": False,
                           "method": "owner_confirmed_source_transcript", "owner_confirmed": True}
        if result != expected_result:
            raise ValueError("Stored transcript differs from its exact source")
    else:
        meta = (await ctx.store.describe(request.segment.file_id, "source.file"))["metadata"]
        if meta.get("sha256") != request.segment.file_sha256 or not 44 <= meta.get("size_bytes", 0) <= MAX_WAV_BYTES:
            raise ValueError("ASR audio source changed or exceeds bounds")
        checked = ASRResult.model_validate(result)
        if (abs(checked.audio.duration_ms-(request.end_ms-request.start_ms)) > 1
                or checked.language != request.segment.language):
            raise ValueError("ASR transcription metadata differs from the declared chunk")
        binding = {"source_id": str(request.segment.file_id), "file_sha256": request.segment.file_sha256,
                   "citation": f"[Record:{request.segment.file_id}:0]", "source_kind": "source.file",
                   "exact_quote_verified": False, "claim_entailment_verified": False}
    expected = {"version": VERSION, "request": request.model_dump(mode="json"),
                "source_bindings": [binding], "result": result, "state": "segment"}
    if canonical(expected) != canonical(value):
        raise ValueError("Voice segment structure differs from its committed source")
    return request


async def load_chain(ctx, sources, identifier, digest, allow_final=True):
    # Iteration, not recursion, keeps the event and source budgets explicit.
    pending, current_id, expected_hash, final_record = [], identifier, digest, None
    for _ in range(MAX_EVENTS + 2):
        record = await sources.get(current_id)
        value = record["payload"]
        if sha(value) != expected_hash:
            raise ValueError("Voice branch digest mismatch")
        if record["kind"] == "voice.final":
            if not allow_final or pending or final_record is not None:
                raise ValueError("A finalized voice branch cannot be appended or finalized again")
            request = Finalize.model_validate(value["request"])
            final_record = (value, request)
            current_id, expected_hash = request.parent_id, request.parent_sha256
            continue
        if record["kind"] == "voice.session":
            opening = await _checked_open(sources, value)
            # A finalized transcript is retained owner memory. Session expiry
            # stops capture and live assistance; it does not erase a previously
            # committed final transcript. Retention/consent/source fences remain.
            if final_record is None:
                ctx.require_valid_until(opening.expires_at)
            state = {"session_id": str(current_id), "session_sha256": sha(value), "events": [],
                     "segments": [], "source_bindings": list(value["source_bindings"]),
                     "state": "open", "expires_at": opening.expires_at.isoformat()}
            break
        if record["kind"] != "voice.segment" or len(pending) >= MAX_EVENTS:
            raise ValueError("Voice branch has an invalid record kind or too many events")
        request = await _checked_segment(ctx, sources, value)
        pending.append((current_id, value, request))
        current_id, expected_hash = request.parent_id, request.parent_sha256
    else:
        raise ValueError("Voice branch does not terminate at its authorized session")
    for rid, value, request in reversed(pending):
        state["segments"] = merge_segment(state, request, value["result"], rid)
        state["events"].append({"record_id": str(rid), "sha256": sha(value), "sequence": request.sequence})
        state["source_bindings"].extend(value["source_bindings"])
    if final_record is not None:
        value, request = final_record
        if request.expected_events != len(state["events"]) or any(not row["is_final"] for row in state["segments"]):
            raise ValueError("Finalization contains incomplete or mismatched transcript events")
        expected = finalize_value(request, state)
        if canonical(value) != canonical(expected):
            raise ValueError("Final voice transcript replay mismatch")
        state["state"] = "final"
    return state


def finalize_value(request, state):
    if not state["segments"] or request.expected_events != len(state["events"]) or any(not row["is_final"] for row in state["segments"]):
        raise ValueError("A nonempty branch with every utterance finalized is required")
    return {"version": VERSION, "request": request.model_dump(mode="json"), "state": "final",
            "session_id": state["session_id"], "events_sha256": sha(state["events"]),
            "segments_sha256": sha(state["segments"]), "utterances": len(state["segments"]),
            "source_bindings": state["source_bindings"], "transcription_verified": False}


def lexical_assist(state, bindings, limit):
    if not state["segments"]:
        raise ValueError("Voice assistance requires a transcript segment")
    latest = state["segments"][-1]
    def words(text):
        return set(re.findall(r"[^\W_]{2,}", text.casefold(), re.UNICODE))
    def numbers(text):
        return sorted(set(re.findall(r"(?<!\w)(?:[$€£])?\d+(?:[.,]\d+)*(?:\s*%)?", text)))
    tokens, spoken_numbers = words(latest["text"]), numbers(latest["text"])
    candidates = []
    for binding in bindings:
        terms = words(binding["text"])
        intersection = tokens & terms
        if not intersection:
            continue
        reference_numbers = numbers(binding["text"])
        candidates.append({"text": binding["text"], "citation": binding["citation"],
            "score": len(intersection)/math.sqrt(max(1, len(tokens)*len(terms))),
            "matching_terms": sorted(intersection),
            "spoken_numeric_mentions": spoken_numbers, "reference_numeric_mentions": reference_numbers,
            "numeric_review_suggested": bool(spoken_numbers and reference_numbers and spoken_numbers != reference_numbers),
            "contradiction_verified": False})
    candidates.sort(key=lambda x: (-x["score"], x["citation"]))
    return {"utterance": latest, "matches": candidates[:limit], "method": "exact_source_bounded_lexical_overlap",
            "source_truth_verified": False, "transcription_verified": False,
            "meaning": "Candidate source reminders; different numeric mentions do not establish a contradiction."}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown voice operation")
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Open):
        if request.expires_at > datetime.now(timezone.utc) + timedelta(hours=2):
            raise ValueError("A live voice session may last at most two hours")
        ctx.require_valid_until(request.expires_at)
        binding = await sources.quote(request.participant_notice)
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
                 "source_bindings": [binding], "sequence": 0, "state": "open"}
        parents, kind = [request.participant_notice.source_id], "voice.session"
    elif isinstance(request, Append):
        current = await load_chain(ctx, sources, request.parent_id, request.parent_sha256, allow_final=False)
        if request.sequence != len(current["events"]) + 1:
            raise ValueError("Voice sequence does not immediately follow its parent snapshot")
        if isinstance(request.segment, Transcript):
            binding = await sources.quote(request.segment.evidence)
            result = {"text": request.segment.evidence.text, "transcription_verified": False,
                      "method": "owner_confirmed_source_transcript", "owner_confirmed": True}
            parent = request.segment.evidence.source_id
        else:
            data, _ = await bounded_file(ctx, request.segment.file_id, request.segment.file_sha256, MAX_WAV_BYTES)
            details = wav_details(data)
            if abs(details["duration_ms"]-(request.end_ms-request.start_ms)) > 1:
                raise ValueError("WAV duration differs from the declared segment interval")
            result = ASRResult.model_validate(await asyncio.to_thread(transcribe, data, request.segment.language)).model_dump(mode="json")
            if result["language"] != request.segment.language:
                raise ValueError("ASR returned a different language from the explicitly selected language")
            parent = request.segment.file_id
            binding = {"source_id": str(parent), "file_sha256": request.segment.file_sha256,
                       "citation": f"[Record:{parent}:0]", "source_kind": "source.file",
                       "exact_quote_verified": False, "claim_entailment_verified": False}
        # Validate the transition before publishing; this temporary identifier
        # never becomes a citation in stored output.
        merge_segment(current, request, result, request.parent_id)
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
                 "source_bindings": [binding], "result": result, "state": "segment"}
        parents, kind = [request.parent_id, parent], "voice.segment"
    elif isinstance(request, Finalize):
        current = await load_chain(ctx, sources, request.parent_id, request.parent_sha256, allow_final=False)
        value = finalize_value(request, current)
        parents, kind = [request.parent_id], "voice.final"
    else:
        current = await load_chain(ctx, sources, request.snapshot_id, request.snapshot_sha256)
        bindings = [await sources.quote(q) for q in request.source_quotes]
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
                 "source_bindings": bindings, "result": lexical_assist(current, bindings, request.limit),
                 "branch_events_sha256": sha(current["events"])}
        parents, kind = [request.snapshot_id, *sorted({q.source_id for q in request.source_quotes}, key=str)], "voice.assistance"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "kind": kind, "payload_sha256": sha(value), **value,
            "capture_started_by_backend": False, "external_inference": False}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(identifier)
    value = record["payload"]
    if record["kind"] == "voice.assistance":
        request = Assist.model_validate(value["request"])
        state = await load_chain(ctx, sources, request.snapshot_id, request.snapshot_sha256)
        bindings = [await sources.quote(q) for q in request.source_quotes]
        result = lexical_assist(state, bindings, request.limit)
        expected = {"version": VERSION, "request": request.model_dump(mode="json"),
                    "source_bindings": bindings, "result": result, "branch_events_sha256": sha(state["events"])}
        if canonical(expected) != canonical(value):
            raise ValueError("Voice assistance replay mismatch")
    elif record["kind"] == "voice.final":
        state = await load_chain(ctx, sources, identifier, sha(value))
        bindings, result = state["source_bindings"], {"transcript": state["segments"], "session_id": state["session_id"]}
    else:
        raise ValueError("Select finalized voice evidence or an explicit assistance result")
    await sources.revalidate()
    return {"kind": "consented_transcript_and_source_reminders", "result": result,
            "source_bindings": bindings, "citations": [row["citation"] for row in state["segments"]],
            "event_chain_replayed": True, "audio_semantics_independently_verified": False,
            "meaning": "A local transcript is fallible. Source reminders are candidates, not proven contradictions."}
