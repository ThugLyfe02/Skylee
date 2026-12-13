"""Compile reviewed numeric models into offline, network-free interactive apps."""
from __future__ import annotations

import base64
import hashlib
import html
import io
import json
from pathlib import Path
from typing import Literal
from uuid import UUID
from zipfile import ZipFile, ZIP_DEFLATED

from pydantic import Field, StrictBool, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, sha, save_replay_record
from .numeric_dsl import VERSION as LANGUAGE, compile_expression, evaluate, interval, number

NAME = r"^[A-Za-z][A-Za-z0-9_]{0,31}$"
VERSION = "offline-declarative-artifact-v1"
RUNTIME = Path(__file__).with_name("artifact_runtime.js")


def xml_text(value):
    text = str(value)
    if any(not (ord(c) in (9,10,13) or 32 <= ord(c) <= 0xd7ff or 0xe000 <= ord(c) <= 0xfffd or 0x10000 <= ord(c) <= 0x10ffff) for c in text):
        raise ValueError("Artifact text contains characters forbidden by the Office XML format")
    return text


class Input(Request):
    name: str = Field(pattern=NAME)
    label: str = Field(min_length=1, max_length=100)
    unit: str = Field(default="", max_length=30)
    minimum: float = Field(ge=-1e9, le=1e9)
    maximum: float = Field(ge=-1e9, le=1e9)
    initial: float = Field(ge=-1e9, le=1e9)
    distribution: Literal["fixed", "uniform", "clipped_normal"] = "fixed"
    standard_deviation: float = Field(default=0.0, ge=0, le=1e9)
    assumption: str = Field(min_length=10, max_length=1000)

    @model_validator(mode="after")
    def domain(self):
        if not self.minimum < self.maximum or not self.minimum <= self.initial <= self.maximum:
            raise ValueError("Each input needs a nonempty interval and an initial value inside it")
        if self.distribution == "clipped_normal" and self.standard_deviation <= 0:
            raise ValueError("Clipped-normal sampling requires a positive standard deviation")
        if self.distribution != "clipped_normal" and self.standard_deviation != 0:
            raise ValueError("Standard deviation only applies to clipped-normal inputs")
        return self


class Output(Request):
    name: str = Field(pattern=NAME)
    label: str = Field(min_length=1, max_length=100)
    expression: str = Field(min_length=1, max_length=500)
    unit: str = Field(default="", max_length=30)


class Compile(Request):
    title: str = Field(min_length=1, max_length=120)
    inputs: list[Input] = Field(min_length=1, max_length=12)
    outputs: list[Output] = Field(min_length=1, max_length=16)
    assumptions: list[str] = Field(min_length=1, max_length=20)
    source_quotes: list[Quote] = Field(min_length=1, max_length=16)
    owner_approved: StrictBool
    simulation_samples: int = Field(default=1000, ge=100, le=5000)
    random_seed: int = Field(default=271828, ge=1, le=4294967295)

    @model_validator(mode="after")
    def approved(self):
        names = [x.name for x in [*self.inputs, *self.outputs]]
        if not self.owner_approved or len(names) != len(set(names)):
            raise ValueError("Explicit approval and unique input/output names are required")
        if any(not 10 <= len(x) <= 1000 for x in self.assumptions):
            raise ValueError("Assumptions require 10–1000 characters each")
        for value in [self.title,*self.assumptions,*[v for x in self.inputs for v in (x.label,x.unit,x.assumption)],*[v for x in self.outputs for v in (x.label,x.unit,x.expression)]]:
            xml_text(value)
        build_spec(self)
        return self


class Run(Request):
    artifact_id: UUID
    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    values: dict[str, float] = Field(default_factory=dict, max_length=12)


class Export(Run):
    formats: list[Literal["html", "python", "xlsx", "docx", "json", "csv"]] = Field(default_factory=lambda: ["html", "python", "xlsx", "docx"], min_length=1, max_length=6)

    @model_validator(mode="after")
    def unique(self):
        if len(self.formats) != len(set(self.formats)):
            raise ValueError("Export formats must be unique")
        return self


OPERATIONS = {"artifact.compile": Compile, "artifact.evaluate": Run, "artifact.export": Export}
CONSENTS = {name: "artifact_execution" for name in OPERATIONS}


def build_spec(request: Compile):
    bounds = {x.name: (x.minimum, x.maximum) for x in request.inputs}
    outputs = []
    for output in request.outputs:
        tree = compile_expression(output.expression, set(bounds))
        limits = interval(tree, bounds)
        bounds[output.name] = limits
        outputs.append({**output.model_dump(), "tree": tree, "admission_interval": list(limits)})
    return {"protocol": VERSION, "language": LANGUAGE, "title": request.title,
            "inputs": [x.model_dump() for x in request.inputs], "outputs": outputs,
            "assumptions": request.assumptions, "simulation_samples": request.simulation_samples,
            "random_seed": request.random_seed,
            "interpretation": "Independent declared input distributions; numerical sensitivity, not calibrated forecasts."}


def run(spec, supplied):
    names = {x["name"] for x in spec["inputs"]}
    if not set(supplied) <= names:
        raise ValueError("Unknown input name")
    values = {}
    for item in spec["inputs"]:
        value = number(supplied.get(item["name"], item["initial"]))
        if not item["minimum"] <= value <= item["maximum"]:
            raise ValueError("Input is outside its approved interval")
        values[item["name"]] = value
    inputs = dict(values)
    for output in spec["outputs"]:
        values[output["name"]] = evaluate(output["tree"], values)
    return {"inputs": inputs, "outputs": {x["name"]: values[x["name"]] for x in spec["outputs"]}}


def runtime_hash():
    return base64.b64encode(hashlib.sha256(RUNTIME.read_bytes()).digest()).decode()


STYLE = """html{color-scheme:dark;font:15px system-ui;background:#0a1018;color:#dce7f3}body{max-width:1100px;margin:auto;padding:30px}h1{font-size:32px;letter-spacing:-1px}h2{font-size:18px}small,.muted{color:#9bb0c6}main{display:grid;grid-template-columns:1fr 1fr;gap:22px}.panel{background:#111d2a;border:1px solid #26384b;border-radius:14px;padding:22px}label{display:block;margin:18px 0 8px}input[type=range]{width:100%;accent-color:#63dbc4}input[type=number]{width:135px;background:#0b1420;color:#e4edf8;border:1px solid #3d536a;padding:8px;border-radius:6px}button{background:#193448;border:1px solid #426077;color:#dce7f3;border-radius:7px;padding:9px 13px;margin:5px;cursor:pointer}output{display:block;font:26px ui-monospace;margin:4px 0 15px}svg{width:100%;height:150px;background:#0a141e;border-radius:8px}ul{padding-left:20px;line-height:1.6}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}#error{color:#ffb8a7}footer{margin-top:24px;font-size:12px;color:#9bb0c6}@media(max-width:700px){main{grid-template-columns:1fr}body{padding:16px}}"""


def html_app(spec, values):
    config = {**spec, "initial_values": values}
    encoded = json.dumps(config, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    policy = f"default-src 'none'; script-src 'sha256-{runtime_hash()}'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
    return (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="{html.escape(policy, quote=True)}"><title>{html.escape(spec["title"])}</title><style>{STYLE}</style>'
            '<body><header><small>SKYLEE / LOCAL ARTIFACT RUNTIME</small><h1 id="title"></h1><p class="muted">Adjust the declared model. Calculations and exports stay in this browser.</p></header><p id="error" role="alert"></p><main><section class="panel"><h2>Scenario inputs</h2><div id="inputs"></div><button id="simulate">Run sensitivity simulation</button><p id="simulation-note" class="muted"></p></section><section class="panel"><h2>Computed outputs</h2><div id="outputs"></div></section></main><section class="panel"><h2>Model assumptions</h2><ul id="assumptions"></ul><details><summary>Approved formulas and sources</summary><pre id="model"></pre></details></section><section><h2>Export this scenario</h2><div id="exports"></div></section><footer>Arithmetic is checked against the declared model. Source truth, units, independence and scenario likelihood require review. No external scripts, telemetry or network calls.</footer>'
            f'<script type="application/json" id="skylee-spec">{encoded}</script><script>{RUNTIME.read_text()}</script></body></html>').encode()


def rows(spec, result):
    return [["Kind", "Name", "Value", "Unit", "Formula / assumption"],
            *[["Input", x["label"], result["inputs"][x["name"]], x["unit"], x["assumption"]] for x in spec["inputs"]],
            *[["Output", x["label"], result["outputs"][x["name"]], x["unit"], x["expression"]] for x in spec["outputs"]],
            *[["Assumption", x, "", "", ""] for x in spec["assumptions"]]]


def xml(value):
    return html.escape(xml_text(value), quote=True)


def office_archive(kind, data, title):
    output = io.BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        if kind == "xlsx":
            archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
            archive.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
            archive.writestr("xl/workbook.xml", '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Scenario" sheetId="1" r:id="rId1"/></sheets></workbook>')
            archive.writestr("xl/_rels/workbook.xml.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
            table = ''.join('<row r="'+str(i+1)+'">'+''.join(f'<c r="{chr(65+j)}{i+1}"'+('><v>'+repr(v)+'</v></c>' if type(v) in (int,float) else ' t="inlineStr"><is><t xml:space="preserve">'+xml(v)+'</t></is></c>') for j,v in enumerate(row))+'</row>' for i,row in enumerate(data))
            archive.writestr("xl/worksheets/sheet1.xml", '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'+table+'</sheetData></worksheet>')
        else:
            archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
            archive.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
            paragraphs = [title, *[" | ".join(map(str,row)) for row in data], "Conditional on the declared model and assumptions; not a certificate of real-world truth."]
            archive.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'+''.join('<w:p><w:r><w:t xml:space="preserve">'+xml(p)+'</w:t></w:r></w:p>' for p in paragraphs)+'<w:sectPr/></w:body></w:document>')
    return output.getvalue()


def python_script(spec, values):
    import inspect
    from . import numeric_dsl
    packed = base64.b64encode(json.dumps({"spec": spec, "values": values}).encode()).decode()
    return ('"""Skylee offline arithmetic replay. Optional argument: a JSON input-values file."""\nimport base64, json, math, sys\nLIMIT=1e15\n'+inspect.getsource(numeric_dsl.number)+'\n'+inspect.getsource(numeric_dsl.evaluate)+'\n'+inspect.getsource(run)+f'\nDATA=json.loads(base64.b64decode("{packed}"))\nif __name__ == "__main__":\n    values=json.load(open(sys.argv[1],encoding="utf-8")) if len(sys.argv)>1 else DATA["values"]\n    print(json.dumps(run(DATA["spec"],values),indent=2,allow_nan=False))\n').encode()


def exports(spec, values, formats):
    import csv
    result = run(spec, values); data = rows(spec, result); artifacts = []
    for kind in formats:
        extension = "py" if kind == "python" else kind
        if kind == "html": content = html_app(spec, result["inputs"])
        elif kind == "python": content = python_script(spec, result["inputs"])
        elif kind in ("xlsx", "docx"): content = office_archive(kind, data, spec["title"])
        elif kind == "json": content = json.dumps({"spec": spec, "scenario": result}, ensure_ascii=True, indent=2, allow_nan=False).encode()
        else:
            buffer = io.StringIO(newline=""); writer = csv.writer(buffer)
            writer.writerows([["'"+v if isinstance(v,str) and v.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else v for v in row] for row in data]); content = buffer.getvalue().encode()
        artifacts.append({"path": "skylee-scenario."+extension, "content_base64": base64.b64encode(content).decode(),
                          "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)})
    return artifacts


async def load(sources, identifier, expected):
    record = await sources.get(identifier, "artifact.model")
    value = record["payload"]; request = Compile.model_validate(value["definition"])
    bindings = [await sources.quote(q) for q in request.source_quotes]
    spec = build_spec(request)
    spec["source_bindings"] = bindings
    if sha(spec) != expected or sha(spec) != value["artifact_sha256"] or spec != value["spec"]:
        raise ValueError("Artifact model or source binding mismatch")
    return spec


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("artifact_execution"); sources = Sources(ctx)
    if isinstance(request, Compile):
        spec = build_spec(request); spec["source_bindings"] = [await sources.quote(q) for q in request.source_quotes]
        value = {"definition": request.model_dump(mode="json"), "spec": spec, "artifact_sha256": sha(spec)}
        parents = list({q.source_id for q in request.source_quotes}); kind = "artifact.model"
        artifacts = exports(spec, {}, ["html"]); result = run(spec, {})
    else:
        spec = await load(sources, request.artifact_id, request.artifact_sha256)
        result = run(spec, request.values)
        value = {"request": request.model_dump(mode="json"), "result": result, "artifact_sha256": sha(spec)}
        parents = [request.artifact_id]; kind = "artifact.export" if isinstance(request, Export) else "artifact.result"
        artifacts = exports(spec, request.values, request.formats) if isinstance(request, Export) else []
    await sources.revalidate()
    rid = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(rid), "kind": kind, "payload_sha256": sha(value), "artifact_sha256": sha(spec),
            "result": result, "artifacts": artifacts, "runtime_script_sha256_base64": runtime_hash(),
            "execution_scope": "bounded_arithmetic_browser_local", "source_truth_verified": False}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("artifact_execution")
    sources = Sources(ctx); record = await sources.get(identifier)
    if record["kind"] not in ("artifact.result", "artifact.export"):
        raise ValueError("Choose an evaluated artifact result")
    value = record["payload"]; request = Run.model_validate({k: v for k,v in value["request"].items() if k != "formats"})
    spec = await load(sources, request.artifact_id, request.artifact_sha256)
    result = run(spec, request.values)
    if result != value["result"]: raise ValueError("Artifact evaluation replay mismatch")
    await sources.revalidate()
    return {"kind": "declared_numeric_model", "citation": f"[Record:{identifier}:artifact]", "result": result,
            "model": spec, "request": request.model_dump(mode="json"), "source_bindings": spec["source_bindings"],
            "assumptions": spec["assumptions"], "arithmetic_replayed": True, "source_truth_verified": False}
