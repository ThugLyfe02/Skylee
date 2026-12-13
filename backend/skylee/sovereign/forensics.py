"""Bounded source diagnostics: anomalies are evidence, never an intent verdict."""
from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation, localcontext
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import sys
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .connectors import strict_json
from .assurance_state import selected_file
from .documents import Request, _page_diagnostic
from .frontier_common import Quote, Sources, pointer_value, sha

NUMBER = re.compile(r"[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?")
HEDGES = ("may", "might", "perhaps", "possibly", "apparently", "approximately", "suggests", "seems", "appears")
FUNCTION_WORDS = ("the", "a", "an", "and", "but", "or", "of", "to", "for", "with", "is", "was", "by", "from", "as", "that")
_PDF_SLOTS=asyncio.Semaphore(2)


def number(value) -> Decimal:
    if type(value) not in (str, int, float):
        raise ValueError("Expected a finite decimal value")
    text = str(value)
    if len(text) > 80 or not NUMBER.fullmatch(text):
        raise ValueError("Numeric formatting is ambiguous or excessive")
    try:
        result = Decimal(text)
    except InvalidOperation:
        raise ValueError("Invalid decimal value") from None
    if not result.is_finite() or result and not -100 <= result.adjusted() <= 100:
        raise ValueError("Numeric magnitude exceeds the diagnostic bound")
    return result


class Benford(Request):
    file_id: UUID
    pointer: str = Field(default="/values", pattern=r"^/", max_length=256)
    measurement_kind: Literal["measured_quantity", "assigned_identifier", "bounded_score", "fixed_price", "constructed_sample"]
    generative_basis: str = Field(min_length=20, max_length=1000)
    naturally_spans_magnitudes: StrictBool
    owner_reviewed_eligibility: StrictBool
    negatives: Literal["exclude", "absolute"] = "exclude"


class StyleCompare(Request):
    before: list[Quote] = Field(min_length=1, max_length=6)
    after: list[Quote] = Field(min_length=1, max_length=6)
    language: Literal["en"] = "en"


class PDFStructure(Request):
    file_id: UUID


class NumericStatement(Request):
    metric: str = Field(min_length=1, max_length=100)
    period: str = Field(min_length=1, max_length=100)
    unit: str = Field(min_length=1, max_length=80)
    evidence: Quote
    literal: str = Field(min_length=1, max_length=80)
    offset: int = Field(ge=0, le=8000)

    @model_validator(mode="after")
    def exact(self):
        if self.evidence.text[self.offset:self.offset + len(self.literal)] != self.literal:
            raise ValueError("Numeric literal must occupy its exact declared quote span")
        # A substring of a larger number must not silently become another value.
        if not any(m.span() == (self.offset, self.offset + len(self.literal)) for m in NUMBER.finditer(self.evidence.text)):
            raise ValueError("Select a complete numeric literal")
        left=self.evidence.text[:self.offset]
        right=self.evidence.text[self.offset+len(self.literal):]
        if re.search(r"[0-9][,\u00a0 ]$",left) or re.match(r"[,\u00a0 ][0-9]",right):
            raise ValueError("Grouped numeric formatting needs an unambiguous reviewed decimal source")
        number(self.literal)
        return self


class NumericDrift(Request):
    statements: list[NumericStatement] = Field(min_length=2, max_length=48)
    absolute_tolerance: str = Field(default="0", max_length=80)
    relative_tolerance: float = Field(default=0, ge=0, le=1)

    @model_validator(mode="after")
    def bounds(self):
        if number(self.absolute_tolerance) < 0:
            raise ValueError("Absolute tolerance cannot be negative")
        if len({x.evidence.source_id for x in self.statements}) > 24:
            raise ValueError("Too many selected sources")
        return self


class Criterion(Request):
    key: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
    description: str = Field(min_length=3, max_length=500)
    any_phrases: list[str] = Field(min_length=1, max_length=12)
    required: StrictBool = True

    @model_validator(mode="after")
    def bounded(self):
        if any(not x.strip() or len(x) > 160 for x in self.any_phrases):
            raise ValueError("Rubric phrases must be nonempty and bounded")
        return self


class Completeness(Request):
    evidence: list[Quote] = Field(min_length=1, max_length=12)
    rubric_name: str = Field(min_length=3, max_length=200)
    criteria: list[Criterion] = Field(min_length=1, max_length=48)

    @model_validator(mode="after")
    def unique(self):
        if len({x.key for x in self.criteria}) != len(self.criteria):
            raise ValueError("Rubric criterion identifiers must be distinct")
        return self


OPERATIONS = {"forensics.benford": Benford, "forensics.style_compare": StyleCompare,
              "forensics.pdf_structure": PDFStructure, "forensics.numeric_drift": NumericDrift,
              "forensics.completeness": Completeness}
CONSENTS = {}


def benford(values, request: Benford):
    if not isinstance(values, list) or not 1 <= len(values) <= 10000:
        raise ValueError("A numeric series must contain 1..10000 values")
    decoded = [number(x) for x in values]
    positives = [abs(x) if request.negatives == "absolute" else x for x in decoded
                 if x != 0 and (x > 0 or request.negatives == "absolute")]
    counts = Counter(int(x.as_tuple().digits[0]) for x in positives)
    n = len(positives)
    span = float(max(positives).log10() - min(positives).log10()) if positives else 0.
    reasons = []
    if request.measurement_kind != "measured_quantity": reasons.append("Declared values are not unassigned measured quantities.")
    if not request.owner_reviewed_eligibility or not request.naturally_spans_magnitudes:
        reasons.append("Owner has not attested a magnitude-spanning generative basis.")
    if n < 200: reasons.append("This diagnostic requires at least 200 eligible observations.")
    if span < 2: reasons.append("Observed values span fewer than two orders of magnitude.")
    expected = [math.log10(1 + 1/d) for d in range(1, 10)]
    statistic = sum((counts[d] - n*p)**2/(n*p) for d, p in zip(range(1, 10), expected)) if n else None
    # Chi-square survival for df=8: the regularized upper gamma has integer shape 4.
    half = statistic/2 if statistic is not None else None
    probability = (math.exp(-half)*sum(half**i/math.factorial(i) for i in range(4)) if half is not None and half < 700 else 0.)
    return {"method": "first-significant-digit-pearson-df8", "eligible_for_this_diagnostic": not reasons,
            "eligibility_reasons": reasons, "eligibility_is_proven": False,
            "sample_count": n, "excluded_zero_count": sum(x == 0 for x in decoded),
            "excluded_negative_count": sum(x < 0 for x in decoded) if request.negatives == "exclude" else 0,
            "orders_of_magnitude": span, "digits": [{"digit": d, "count": counts[d], "expected_fraction": expected[d-1]} for d in range(1, 10)],
            "pearson_statistic": statistic if not reasons else None,
            "null_model_tail_probability": probability if not reasons else None,
            "mean_absolute_digit_deviation": sum(abs(counts[d]/n-expected[d-1]) for d in range(1, 10))/9 if n else None,
            "generative_basis": request.generative_basis,
            "limitations": ["Eligibility gates are a conservative product rule, not a theorem that a dataset follows Benford's law.",
                "The tail probability assumes the selected sample and first-digit null model; selection, dependence and multiple testing affect interpretation.",
                "Deviation is not proof of fabrication, fraud, deception or a person's intent."]}


def style_features(text):
    tokens = re.findall(r"[A-Za-z]+(?:'[A-Za-z]+)?", text.lower())
    if len(tokens) < 80:
        raise ValueError("Each style sample needs at least 80 English word tokens")
    counts, n = Counter(tokens), len(tokens)
    sentences = [x for x in re.split(r"[.!?]+(?:\s|$)", text) if x.strip()]
    return {"words": n, "mean_word_length": sum(map(len, tokens))/n,
            "type_token_ratio": len(counts)/n, "words_per_sentence": n/max(1, len(sentences)),
            "hedges_per_1000_words": 1000*sum(counts[x] for x in HEDGES)/n,
            "hedge_counts": {x: counts[x] for x in HEDGES},
            "punctuation_per_1000_words": 1000*len(re.findall(r"[,;:!?]", text))/n,
            "function_word_counts": [counts[x] for x in FUNCTION_WORDS]}


def style_change(before, after):
    a, b = style_features(before), style_features(after)
    distributions = [[(x+1)/(sum(row["function_word_counts"])+len(FUNCTION_WORDS)) for x in row["function_word_counts"]] for row in (a, b)]
    p, q = distributions
    m = [(x+y)/2 for x, y in zip(p, q)]
    js = .5*sum(x*math.log(x/z)+y*math.log(y/z) for x,y,z in zip(p,q,m))
    return {"before": a, "after": b, "changes": {key: b[key]-a[key] for key in (
        "mean_word_length", "type_token_ratio", "words_per_sentence", "hedges_per_1000_words", "punctuation_per_1000_words")},
        "function_word_jensen_shannon_nats": js, "language": "en",
        "markers": list(HEDGES), "author_identification_performed": False,
        "limitations": ["Lexical hedges are context-dependent markers, not a calibrated measure of honesty or certainty.",
            "Topic, genre, editing and sample length can change every reported feature; type/token ratio is length-sensitive."]}


def pdf_structure(raw):
    if not raw.startswith(b"%PDF-") or len(raw) > 4*1024*1024:
        raise ValueError("Expected a PDF of at most four MiB")
    import pymupdf
    with pymupdf.open(stream=raw, filetype="pdf") as doc:
        if doc.is_encrypted or not 1 <= len(doc) <= 40 or doc.xref_length() > 20000:
            raise ValueError("PDF page, encryption or object budget exceeded")
        prev_type, prev = doc.xref_get_key(-1, "Prev")
        previous = int(prev) if prev_type == "int" and re.fullmatch(r"[0-9]{1,10}", prev) else None
        if previous is not None and previous >= len(raw):
            raise ValueError("PDF previous-xref offset is out of bounds")
        metadata = {k: (doc.metadata.get(k) or "")[:256] for k in ("format", "creator", "producer", "creationDate", "modDate")}
        return {"file_sha256": hashlib.sha256(raw).hexdigest(), "pages": len(doc), "xref_entries": doc.xref_length(),
            "parser_repaired_file": bool(doc.is_repaired), "previous_xref_offset": previous,
            "incremental_update_indicator": previous is not None,
            "startxref_marker_count": len(re.findall(rb"(?m)^startxref\s*$", raw)),
            "current_page_diagnostics": [_page_diagnostic(page) for page in doc], "metadata": metadata,
            "metadata_is_untrusted": True, "historical_objects_extracted": False, "hidden_text_returned": False,
            "limitations": ["Metadata and update markers can be edited or benign; they do not authenticate authorship or intent.",
                "Only current page diagnostics and bounded structural metadata are inspected; no prior revision or redacted content is recovered."]}


async def pdf_worker(raw):
    """Resource-limited fixed parser process. This is not a security sandbox."""
    if os.name!="posix" or not 0<len(raw)<=4*1024*1024:
        raise ValueError("Bounded PDF analysis requires POSIX resource limits and an admitted source")
    async with _PDF_SLOTS:
        process=await asyncio.create_subprocess_exec(sys.executable,"-m",__name__,"--pdf-metadata",
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,
            env={"PATH":os.defpath,"PYTHONPATH":str(Path(__file__).resolve().parents[2]),"PYTHONNOUSERSITE":"1",
                 "OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1"},start_new_session=True)
        async def send():
            process.stdin.write(raw);await process.stdin.drain();process.stdin.close()
        async def receive():
            output=bytearray()
            while chunk:=await process.stdout.read(16384):
                output.extend(chunk)
                if len(output)>262144:raise ValueError("PDF structural report exceeds its bound")
            return bytes(output)
        tasks=[asyncio.create_task(send()),asyncio.create_task(receive()),asyncio.create_task(process.wait())]
        try:
            values=await asyncio.wait_for(asyncio.gather(*tasks),30)
            if values[2]!=0:raise ValueError("Isolated PDF resource worker rejected the source")
            result=strict_json(values[1],262144)
            if not isinstance(result,dict) or result.get("file_sha256")!=hashlib.sha256(raw).hexdigest():
                raise ValueError("PDF resource worker returned an unbound result")
            return result
        except BaseException:
            if process.returncode is None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            await process.wait()
            for task in tasks:task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            raise


def numeric_drift(request: NumericDrift, bindings):
    groups = defaultdict(list)
    for entry, binding in zip(request.statements, bindings):
        groups[(entry.metric, entry.period, entry.unit)].append((entry, binding, number(entry.literal)))
    rows = []
    for (metric, period, unit), values in sorted(groups.items()):
        distinct = len({x[0].evidence.source_id for x in values})
        lo, hi = min(x[2] for x in values), max(x[2] for x in values)
        with localcontext() as context:
            context.prec=320
            tolerance = max(number(request.absolute_tolerance), Decimal(str(request.relative_tolerance))*max(abs(lo), abs(hi)))
            difference=hi-lo
        rows.append({"metric": metric, "period": period, "unit": unit, "distinct_sources": distinct,
            "minimum": str(lo), "maximum": str(hi), "absolute_difference": str(difference), "tolerance": str(tolerance),
            "cross_source_difference_above_tolerance": distinct >= 2 and difference > tolerance,
            "evidence": [binding for _, binding, _ in values]})
    return {"groups": rows, "automatic_unit_conversion": False, "metric_period_unit_matching": "owner_declared_exact_labels",
            "limitations": ["A changed definition, time period, currency, rounding rule or source revision may explain a difference.",
                "No conflicting source is automatically selected as true and no intent is inferred."]}


def completeness(request: Completeness, bindings):
    rows = []
    for item in request.criteria:
        hits = []
        for i, evidence in enumerate(request.evidence):
            for phrase in item.any_phrases:
                match = re.search(re.escape(phrase), evidence.text, re.IGNORECASE)
                if match:
                    hits.append({"evidence_index": i, "start": match.start(), "text": match.group(), "citation": bindings[i]["citation"]})
                    break
        rows.append({"key": item.key, "description": item.description, "required": item.required,
                     "status": "literal_present" if hits else "not_found_in_selected_spans", "matches": hits})
    return {"rubric_name": request.rubric_name, "criteria": rows,
            "required_criteria": sum(x.required for x in request.criteria),
            "required_literal_matches": sum(x["required"] and bool(x["matches"]) for x in rows),
            "scope": "Only supplied exact source spans and this explicit literal rubric.",
            "semantic_completeness_proven": False, "intentional_omission_inferred": False}


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    sources, parents = Sources(ctx), []
    if isinstance(request, Benford):
        raw, meta = await selected_file(ctx, request.file_id, {"application/json","text/plain"},2*1024*1024)
        values = pointer_value(strict_json(raw, 2*1024*1024), request.pointer)
        result = benford(values, request)
        parents = [request.file_id]
    elif isinstance(request, PDFStructure):
        raw, meta = await selected_file(ctx, request.file_id, {"application/pdf"},4*1024*1024)
        result = await pdf_worker(raw)
        parents = [request.file_id]
    else:
        evidence = request.before + request.after if isinstance(request, StyleCompare) else (
            [x.evidence for x in request.statements] if isinstance(request, NumericDrift) else request.evidence)
        bindings = [await sources.quote(x) for x in evidence]
        parents = list(dict.fromkeys(x.source_id for x in evidence))
        if isinstance(request, StyleCompare):
            result = style_change("\n".join(x.text for x in request.before), "\n".join(x.text for x in request.after))
            result["evidence"] = bindings
        elif isinstance(request, NumericDrift): result = numeric_drift(request, bindings)
        else: result = completeness(request, bindings)
    result.update(version="source-diagnostics-v5", deception_or_intent_verdict=False, external_inference=False)
    await sources.revalidate()
    rid = await ctx.store.create(operation, result, parents=parents)
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}


if __name__=="__main__":
    if sys.argv[1:]!=["--pdf-metadata"]:raise SystemExit(2)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU,(20,20))
        resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        raw=sys.stdin.buffer.read(4*1024*1024+1)
        report=pdf_structure(raw)
        report.update(parser_resource_limits={"memory_bytes":1024**3,"cpu_seconds":20,"wall_seconds":30},
                      security_sandbox=False)
        encoded=json.dumps(report,separators=(",",":"),allow_nan=False).encode()
        if len(encoded)>262144:raise ValueError("Report exceeds limit")
        sys.stdout.buffer.write(encoded)
    except Exception:raise SystemExit(2)
