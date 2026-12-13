"""Source-bound, offline graph explorer with a fixed non-networked runtime."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import math
import random
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "bounded-source-spatial-view-v1"
NAME = r"^[A-Za-z][A-Za-z0-9_]{0,47}$"


class Node(Request):
    key: str = Field(pattern=NAME)
    label: str = Field(min_length=1, max_length=160)
    group: str = Field(default="default", min_length=1, max_length=48)
    declared_risk: float = Field(default=0, ge=0, le=1)
    evidence: Quote


class Edge(Request):
    source: str = Field(pattern=NAME)
    target: str = Field(pattern=NAME)
    relation: str = Field(min_length=1, max_length=80)
    weight: float = Field(default=1, ge=.01, le=10)
    evidence: Quote


class Compile(Request):
    title: str = Field(min_length=1, max_length=160)
    nodes: list[Node] = Field(min_length=1, max_length=256)
    edges: list[Edge] = Field(default_factory=list, max_length=512)
    iterations: int = Field(default=80, ge=1, le=160)
    seed: int = Field(default=11, ge=0, le=2**32-1)
    owner_approved: StrictBool
    assumptions: str = Field(min_length=20, max_length=2000)

    @model_validator(mode="after")
    def finite_graph(self):
        keys = {n.key for n in self.nodes}
        if not self.owner_approved or len(keys) != len(self.nodes):
            raise ValueError("A unique node set and explicit graph approval are required")
        seen = set()
        for edge in self.edges:
            identity = (edge.source, edge.target, edge.relation)
            if edge.source not in keys or edge.target not in keys or edge.source == edge.target or identity in seen:
                raise ValueError("Edges require distinct known nodes and a unique directed relation")
            seen.add(identity)
        return self


class Export(Request):
    graph_id: UUID
    graph_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    formats: list[Literal["html", "svg", "json"]] = Field(default_factory=lambda: ["html"], min_length=1, max_length=3)

    @model_validator(mode="after")
    def distinct(self):
        if len(set(self.formats)) != len(self.formats):
            raise ValueError("Export formats must be unique")
        return self


OPERATIONS = {"spatial.compile": Compile, "spatial.export": Export}
CONSENTS = {name: "artifact_execution" for name in OPERATIONS}


def layout(request):
    import numpy as np
    nodes = sorted(request.nodes, key=lambda n: n.key)
    indexes = {n.key: i for i, n in enumerate(nodes)}
    n, rng = len(nodes), random.Random(request.seed)
    points = np.asarray([[math.cos(2*math.pi*i/n) + .05*rng.uniform(-1, 1),
                          math.sin(2*math.pi*i/n) + .05*rng.uniform(-1, 1)] for i in range(n)], dtype=float)
    if n == 1:
        points[:] = 0
    degree = [0] * n
    adjacency = [set() for _ in nodes]
    for edge in request.edges:
        i, j = indexes[edge.source], indexes[edge.target]
        degree[i] += 1; degree[j] += 1
        adjacency[i].add(j); adjacency[j].add(i)
    for step in range(request.iterations):
        delta = points[:, None, :] - points[None, :, :]
        squared = np.sum(delta * delta, axis=2) + .001
        force = np.sum(delta/squared[:, :, None], axis=1) * (.35/max(n, 1)) - .02*points
        for edge in request.edges:
            i, j = indexes[edge.source], indexes[edge.target]
            vector = points[j]-points[i]
            distance = max(float(np.linalg.norm(vector)), .001)
            spring = edge.weight * .12 * (distance-.3) * vector/distance
            force[i] += spring; force[j] -= spring
        length = np.linalg.norm(force, axis=1)
        temperature = .001 + .08*(1-step/request.iterations)
        points += force * np.minimum(1., temperature/(length + 1e-12))[:, None]
        points -= np.mean(points, axis=0)
        points = np.clip(points, -4, 4)
    extent = max(1e-9, float(np.max(np.abs(points))))
    points = points * (.9/extent)
    components, visited = [], set()
    for start in range(n):
        if start in visited:
            continue
        todo, members = [start], []
        visited.add(start)
        while todo:
            current = todo.pop()
            members.append(nodes[current].key)
            for neighbor in sorted(adjacency[current]):
                if neighbor not in visited:
                    visited.add(neighbor); todo.append(neighbor)
        components.append(sorted(members))
    return {"nodes": [{"key": node.key, "label": node.label, "group": node.group,
                        "declared_risk": node.declared_risk, "degree": degree[i],
                        "x": round(float(points[i, 0]), 9), "y": round(float(points[i, 1]), 9)} for i, node in enumerate(nodes)],
            "edges": [{"source": e.source, "target": e.target, "relation": e.relation, "weight": e.weight}
                      for e in sorted(request.edges, key=lambda e: (e.source, e.target, e.relation))],
            "connected_components": components, "method": "bounded_deterministic_force_layout",
            "directed_graph": True, "geometry_is_semantic_distance": False,
            "risk_inferred": False, "telemetry_captured": False}


RUNTIME = r'''"use strict";
(() => {
const host=document.getElementById("view"), canvas=document.getElementById("graph"), ctx=canvas.getContext("2d");
const data=JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(host.dataset.spec),c=>c.charCodeAt(0))));
const spec=data.result, index=new Map(spec.nodes.map(n=>[n.key,n])), detail=document.getElementById("detail"), filter=document.getElementById("filter");
let selected=null, width=900, height=600, scale=1, sound=false, audio=null;
document.getElementById("title").textContent=data.title;
document.getElementById("assumptions").textContent=data.assumptions;
document.getElementById("summary").textContent=`${spec.nodes.length} nodes / ${spec.edges.length} declared links / ${spec.connected_components.length} connected components`;
function location(n){return [width/2+n.x*Math.min(width,height)*.43*scale,height/2+n.y*Math.min(width,height)*.43*scale];}
function draw(){
ctx.clearRect(0,0,width,height);const query=filter.value.toLocaleLowerCase();
ctx.lineWidth=1;
for(const edge of spec.edges){const a=location(index.get(edge.source)),b=location(index.get(edge.target));
ctx.strokeStyle=selected&&(edge.source===selected.key||edge.target===selected.key)?"#77e3cb":"#243c52";
ctx.beginPath();ctx.moveTo(...a);ctx.lineTo(...b);ctx.stroke();const angle=Math.atan2(b[1]-a[1],b[0]-a[0]),tip=[b[0]-8*Math.cos(angle),b[1]-8*Math.sin(angle)];
ctx.beginPath();ctx.moveTo(...tip);ctx.lineTo(tip[0]-6*Math.cos(angle-.5),tip[1]-6*Math.sin(angle-.5));ctx.moveTo(...tip);ctx.lineTo(tip[0]-6*Math.cos(angle+.5),tip[1]-6*Math.sin(angle+.5));ctx.stroke();}
for(const node of spec.nodes){const p=location(node),match=!query||`${node.label} ${node.group}`.toLocaleLowerCase().includes(query);
ctx.globalAlpha=match?1:.2;ctx.fillStyle=node.declared_risk>=.7?"#fb9474":node.declared_risk>=.3?"#e4c570":"#6dddb9";
ctx.beginPath();ctx.arc(p[0],p[1],selected?.key===node.key?8:5,0,Math.PI*2);ctx.fill();
if(spec.nodes.length<=36||selected?.key===node.key||query&&match){ctx.fillStyle="#d3e3ec";ctx.font="12px system-ui";ctx.fillText(node.label.slice(0,45),p[0]+10,p[1]+4);}ctx.globalAlpha=1;}}
function resize(){width=Math.max(240,Math.min(1600,host.clientWidth));height=Math.min(760,Math.max(360,width*.65));const ratio=Math.min(2,window.devicePixelRatio||1);canvas.width=width*ratio;canvas.height=height*ratio;canvas.style.width=width+"px";canvas.style.height=height+"px";ctx.setTransform(ratio,0,0,ratio,0,0);draw();}
function select(node){selected=node;if(!node){detail.textContent="Select a node to inspect its declared links and exact source quotation.";draw();return;}
const binding=data.node_bindings[node.key],links=spec.edges.filter(e=>e.source===node.key||e.target===node.key);
detail.textContent=JSON.stringify({node,links,source:binding,interpretation:"Risk values and links are owner-declared. Spatial proximity is a layout choice, not proof of causation."},null,2);draw();
if(sound&&audio){const osc=audio.createOscillator(),gain=audio.createGain();osc.type="sine";osc.frequency.value=180+700*node.declared_risk;gain.gain.setValueAtTime(.03,audio.currentTime);gain.gain.exponentialRampToValueAtTime(.001,audio.currentTime+.15);osc.connect(gain);gain.connect(audio.destination);osc.start();osc.stop(audio.currentTime+.16);}}
canvas.addEventListener("click",event=>{const r=canvas.getBoundingClientRect(),x=(event.clientX-r.left)*width/r.width,y=(event.clientY-r.top)*height/r.height;let nearest=null,d=225;for(const node of spec.nodes){const p=location(node),distance=(p[0]-x)**2+(p[1]-y)**2;if(distance<d){d=distance;nearest=node;}}select(nearest);});
canvas.addEventListener("wheel",event=>{event.preventDefault();scale=Math.max(.4,Math.min(3,scale*Math.exp(-Math.sign(event.deltaY)*.1)));draw();},{passive:false});
filter.addEventListener("input",draw);document.getElementById("reset").addEventListener("click",()=>{scale=1;filter.value="";select(null);});
document.getElementById("sound").addEventListener("click",async event=>{try{if(!audio)audio=new(window.AudioContext||window.webkitAudioContext)();await audio.resume();sound=!sound;event.currentTarget.textContent=sound?"Sound on (click nodes)":"Enable node sounds";}catch{detail.textContent="This browser does not support local audio synthesis.";}});
const picker=document.getElementById("node-picker");for(const node of spec.nodes){const option=document.createElement("option");option.value=node.key;option.textContent=node.label;picker.append(option);}picker.addEventListener("change",()=>select(index.get(picker.value)||null));
new ResizeObserver(resize).observe(host);resize();select(null);
})();'''

STYLE = "body{margin:0;background:#07111e;color:#d7e5ef;font:15px system-ui}header,main,footer{max-width:1200px;margin:auto;padding:22px}h1{font-size:26px}small{color:#75dec6;letter-spacing:.16em}button,input,select{background:#132537;color:#d7e5ef;border:1px solid #38516b;padding:10px;border-radius:6px;margin:4px}input{min-width:220px}canvas{background:#0b1827;border:1px solid #24405a;border-radius:10px;display:block}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#101f30;padding:18px;border-radius:10px}#summary,footer{color:#95adc2}button{cursor:pointer}"


def runtime_hash():
    return base64.b64encode(hashlib.sha256(RUNTIME.encode()).digest()).decode()


def html_app(value):
    request = value["request"]
    nodes = {row["key"]: binding for row, binding in zip(request["nodes"], value["source_bindings"])}
    spec = {"title": request["title"], "assumptions": request["assumptions"],
            "result": value["result"], "node_bindings": nodes}
    encoded = base64.b64encode(canonical(spec)).decode()
    style_hash = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
    csp = f"default-src 'none'; script-src 'sha256-{runtime_hash()}'; style-src 'sha256-{style_hash}'; connect-src 'none'; img-src 'none'; media-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="{html.escape(csp, quote=True)}"><title>{html.escape(request["title"])}</title><style>{STYLE}</style></head>'
            '<body><header><small>SKYLEE / SOURCE CONSTELLATION</small><h1 id="title"></h1><p id="summary"></p><p>Inspect the declared graph. Select nodes, filter labels or scroll to zoom. This file stays offline.</p></header>'
            f'<main id="view" data-spec="{encoded}"><label>Find nodes <input id="filter" type="search" maxlength="160"></label><button id="reset">Reset view</button><button id="sound">Enable node sounds</button><label>Inspect <select id="node-picker"><option value="">Choose a node</option></select></label><canvas id="graph" aria-label="Declared source relationship graph"></canvas><pre id="detail" aria-live="polite"></pre><h2>Model assumptions</h2><p id="assumptions"></p></main>'
            '<footer>Spatial distance is a layout choice. The graph does not establish influence, intent, causation or hidden facts. No tracking, network requests or external scripts.</footer>'
            f'<script>{RUNTIME}</script></body></html>').encode()


def svg_app(value):
    result = value["result"]
    nodes = {n["key"]: n for n in result["nodes"]}
    def point(node):
        return (500 + 440 * node["x"], 350 + 300 * node["y"])
    output = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 700" role="img">',
              '<title>'+html.escape(value["request"]["title"] )+'</title><rect width="1000" height="700" fill="#07111e"/>']
    for edge in result["edges"]:
        x, y = point(nodes[edge["source"]]); xx, yy = point(nodes[edge["target"]])
        output.append(f'<line x1="{x}" y1="{y}" x2="{xx}" y2="{yy}" stroke="#38516b"><title>{html.escape(edge["relation"])}</title></line>')
    for node in result["nodes"]:
        x, y = point(node)
        color = "#fb9474" if node["declared_risk"] >= .7 else "#6dddb9"
        output.append(f'<g><circle cx="{x}" cy="{y}" r="6" fill="{color}"><title>{html.escape(node["label"])}</title></circle><text x="{x+9}" y="{y+4}" fill="#d7e5ef" font-size="12">{html.escape(node["label"][:50])}</text></g>')
    return ("".join(output) + '</svg>').encode()


async def _compile(sources, request):
    bindings = [await sources.quote(row.evidence) for row in [*request.nodes, *request.edges]]
    return {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
            "result": await asyncio.to_thread(layout, request)}


async def load(sources, identifier, digest):
    value = (await sources.get(identifier, "spatial.graph"))["payload"]
    if sha(value) != digest:
        raise ValueError("Spatial graph digest mismatch")
    expected = await _compile(sources, Compile.model_validate(value["request"]))
    if canonical(expected) != canonical(value):
        raise ValueError("Spatial graph replay mismatch")
    return value


def exports(value, formats):
    outputs = []
    for format_name in formats:
        content = html_app(value) if format_name == "html" else svg_app(value) if format_name == "svg" else json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False).encode()
        outputs.append({"path": "skylee-spatial."+format_name, "content_base64": base64.b64encode(content).decode(),
                        "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)})
    return outputs


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown spatial operation")
    await ctx.require_consent("artifact_execution")
    sources = Sources(ctx)
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Compile):
        value = await _compile(sources, request)
        parents = sorted({row.evidence.source_id for row in [*request.nodes, *request.edges]}, key=str)
        kind, files = "spatial.graph", exports(value, ["html"])
        result = value["result"]
    else:
        graph = await load(sources, request.graph_id, request.graph_sha256)
        files = exports(graph, request.formats)
        result = graph["result"]
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
                 "graph_sha256": sha(graph), "exports": [{k:v for k,v in row.items() if k != "content_base64"} for row in files]}
        parents, kind = [request.graph_id], "spatial.export"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "kind": kind, "payload_sha256": sha(value), "result": result,
            "artifacts": files, "runtime_script_sha256_base64": runtime_hash(), "source_truth_verified": False}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("artifact_execution")
    sources = Sources(ctx)
    record = await sources.get(identifier, "spatial.graph")
    value = await load(sources, identifier, sha(record["payload"]))
    await sources.revalidate()
    return {"kind": "declared_source_graph", "result": {
                "node_count": len(value["result"]["nodes"]), "edge_count": len(value["result"]["edges"]),
                "component_count": len(value["result"]["connected_components"]),
                "highest_owner_declared_risks": sorted(value["result"]["nodes"], key=lambda x: (-x["declared_risk"], x["key"]))[:12]},
            "source_bindings": value["source_bindings"], "assumptions": value["request"]["assumptions"],
            "computation_replayed": True, "risk_or_influence_inferred": False,
            "meaning": "Source-bound owner-declared graph. Position and size are visualization choices, not evidence of power or intent."}
