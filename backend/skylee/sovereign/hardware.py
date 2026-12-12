"""Bounded BOM, KiCad XML and STL inspection with explicit physical units.

No CAD kernels, embedded scripts, XML entities, external references or supplier
APIs are executed. Supply facts are dated owner assertions, not live market data.
"""
from __future__ import annotations

import asyncio
from collections import Counter
import csv
from datetime import date
from fractions import Fraction
import hashlib
import io
import math
import re
import struct
from typing import Literal
from uuid import UUID
from xml.etree import ElementTree

from pydantic import Field, StrictBool, StrictInt, model_validator

from .belief_design import SHA, exact, number
from .documents import Request
from .frontier_common import Quote, Sources, bounded_file, save_replay_record, sha

VERSION = "bounded-hardware-parsing-v1"
MIMES = {"model/stl": "stl", "application/vnd.skylee.kicad+xml": "kicad_xml"}
IDENT = r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,79}$"
SCOPE = {"electrical_or_manufacturing_correctness_proven": False,
         "supplier_or_country_facts_independently_verified": False,
         "current_tariff_or_export_control_determination": False,
         "purchasing_or_external_calls": False}


class Parse(Request):
    file_id: UUID
    file_sha256: str = Field(pattern=SHA)
    format: Literal["bom_csv", "kicad_xml", "stl"]
    length_unit: Literal["mm", "m", "inch"] = "mm"
    cost_unit: str = Field(default="declared currency units", min_length=1, max_length=80)


class Supply(Request):
    component: str = Field(pattern=IDENT)
    supplier: str = Field(min_length=1, max_length=120)
    country: str = Field(pattern=r"^[A-Z]{2}$")
    lead_days: StrictInt = Field(ge=0, le=3650)
    unit_cost: str = Field(max_length=80)
    valid_from: date
    valid_until: date
    evidence: Quote
    owner_reviewed: StrictBool

    @model_validator(mode="after")
    def valid(self):
        number(self.unit_cost, nonnegative=True)
        if not self.owner_reviewed or self.valid_until < self.valid_from or not self.supplier.strip():
            raise ValueError("Supplier facts require explicit review and ordered validity dates")
        return self


class Analyze(Request):
    parsing_id: UUID
    parsing_sha256: str = Field(pattern=SHA)
    as_of: date
    supplies: list[Supply] = Field(default_factory=list, max_length=96)
    blocked_suppliers: list[str] = Field(default_factory=list, max_length=32)
    blocked_countries: list[str] = Field(default_factory=list, max_length=16)
    use_undated_csv_supply_assertions: StrictBool = False
    owner_approved: StrictBool
    assumptions: str = Field(min_length=12, max_length=2000)

    @model_validator(mode="after")
    def valid(self):
        if not self.owner_approved or not self.assumptions.strip():
            raise ValueError("Hardware analysis requires reviewed modeling assumptions")
        if len(set(self.blocked_suppliers)) != len(self.blocked_suppliers) or any(not v.strip() or len(v) > 120 for v in self.blocked_suppliers):
            raise ValueError("Blocked suppliers must be distinct bounded labels")
        if len(set(self.blocked_countries)) != len(self.blocked_countries) or any(not re.fullmatch(r"[A-Z]{2}", v) for v in self.blocked_countries):
            raise ValueError("Blocked countries must be distinct two-letter labels")
        if len({(s.component, s.supplier) for s in self.supplies}) != len(self.supplies):
            raise ValueError("Only one dated quote per component/supplier is permitted")
        return self


OPERATIONS = {"hardware.parse": Parse, "hardware.analyze": Analyze}
CONSENTS = {name: "memory" for name in OPERATIONS}


def label(value, maximum=120):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValueError("Hardware label is empty, oversized or contains controls")
    return value


def integer(value, maximum):
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,8}", value) or int(value) > maximum:
        raise ValueError("Expected a bounded nonnegative integer in BOM")
    return int(value)


def parse_bom(data: bytes):
    text = data.decode("utf-8-sig", errors="strict")
    if "\x00" in text:
        raise ValueError("BOM contains NUL")
    reader = csv.DictReader(io.StringIO(text), strict=True)
    expected = ["part", "quantity", "supplier", "country", "lead_days", "unit_cost", "depends_on"]
    if reader.fieldnames != expected:
        raise ValueError("BOM columns must be part,quantity,supplier,country,lead_days,unit_cost,depends_on")
    parts, supplies = {}, []
    try:
        for index, row in enumerate(reader):
            if index >= 512 or set(row) != set(expected) or any(v is None or len(v) > 4096 for v in row.values()):
                raise ValueError("BOM row/column/field budget exceeded")
            if not re.fullmatch(IDENT, row["part"]):
                raise ValueError("Invalid component identifier")
            quantity = integer(row["quantity"], 1_000_000)
            if quantity == 0:
                raise ValueError("BOM quantity must be positive")
            deps = row["depends_on"].split(";") if row["depends_on"] else []
            if len(deps) > 32 or len(set(deps)) != len(deps) or any(not re.fullmatch(IDENT, v) for v in deps):
                raise ValueError("Invalid component dependencies")
            item = {"id": row["part"], "quantity": quantity, "depends_on": sorted(deps)}
            if row["part"] in parts and parts[row["part"]] != item:
                raise ValueError("Rows for a component disagree on quantity or dependencies")
            parts[row["part"]] = item
            if not re.fullmatch(r"[A-Z]{2}", row["country"]):
                raise ValueError("Country must be a two-letter uppercase label")
            supplies.append({"component": row["part"], "supplier": label(row["supplier"]),
                             "country": row["country"], "lead_days": integer(row["lead_days"], 3650),
                             "unit_cost": exact(number(row["unit_cost"], nonnegative=True)),
                             "validity_dates_supplied": False})
    except csv.Error as error:
        raise ValueError("Malformed BOM CSV") from error
    if not 1 <= len(parts) <= 200 or len({(r["component"], r["supplier"]) for r in supplies}) != len(supplies):
        raise ValueError("BOM must contain 1–200 parts and distinct component/supplier rows")
    if any(d not in parts or d == row["id"] for row in parts.values() for d in row["depends_on"]):
        raise ValueError("BOM dependency must name another declared component")
    return {"format": "bom_csv", "components": [parts[k] for k in sorted(parts)],
            "supplies": sorted(supplies, key=lambda r: (r["component"], r["supplier"])), "nets": []}


def parse_kicad(data: bytes):
    # UTF-8-only admission keeps the entity/DTD rejection meaningful: alternate
    # encodings cannot hide '<!DOCTYPE' with embedded zero bytes.
    text = data.decode("utf-8-sig", errors="strict")
    if "\x00" in text or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("KiCad XML DTDs, entities and NULs are forbidden")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        raise ValueError("Malformed KiCad XML") from error
    if root.tag != "export" or len(list(root.iter())) > 10_000:
        raise ValueError("Expected bounded KiCad intermediate export XML")
    pending = [(root, 0)]
    while pending:
        node, depth = pending.pop()
        if depth > 16:
            raise ValueError("KiCad XML nesting budget exceeded")
        pending.extend((child, depth+1) for child in node)
    components = []
    for node in root.findall("./components/comp"):
        ref = node.attrib.get("ref", "")
        if not re.fullmatch(IDENT, ref):
            raise ValueError("Invalid KiCad component reference")
        components.append({"id": ref, "quantity": 1, "value": label(node.findtext("value") or "unspecified", 200),
                           "footprint": label(node.findtext("footprint") or "unspecified", 200), "depends_on": []})
    names = {c["id"] for c in components}
    if not 1 <= len(components) <= 200 or len(names) != len(components):
        raise ValueError("KiCad requires 1–200 distinct component references")
    nets, pins = [], set()
    for net in root.findall("./nets/net"):
        if len(nets) >= 256:
            raise ValueError("KiCad net count exceeds 256")
        code, name = label(net.attrib.get("code", ""), 80), label(net.attrib.get("name", ""), 200)
        nodes = []
        for node in net.findall("node"):
            ref, pin = node.attrib.get("ref", ""), label(node.attrib.get("pin", ""), 80)
            if ref not in names or (ref, pin) in pins:
                raise ValueError("KiCad net has unknown reference or multiply assigned pin")
            pins.add((ref, pin))
            nodes.append({"component": ref, "pin": pin})
        if not 1 <= len(nodes) <= 200 or len(pins) > 1000:
            raise ValueError("KiCad net/pin budget exceeded")
        nets.append({"id": code, "name": name, "nodes": sorted(nodes, key=lambda x: (x["component"], x["pin"]))})
    if len({n["id"] for n in nets}) != len(nets):
        raise ValueError("Duplicate KiCad net code")
    return {"format": "kicad_xml", "components": sorted(components, key=lambda r: r["id"]),
            "nets": sorted(nets, key=lambda n: n["id"]), "supplies": [],
            "net_connections_are_not_causal_or_supply_dependencies": True}


FLOAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
TRIPLE = rf"({FLOAT})\s+({FLOAT})\s+({FLOAT})"
FACET = re.compile(rf"facet\s+normal\s+{TRIPLE}\s+outer\s+loop\s+vertex\s+{TRIPLE}\s+vertex\s+{TRIPLE}\s+vertex\s+{TRIPLE}\s+endloop\s+endfacet", re.ASCII)


def stl_triangles(data: bytes):
    if len(data) >= 84:
        count = struct.unpack_from("<I", data, 80)[0]
        if count <= 10_000 and len(data) == 84+count*50:
            if not count:
                raise ValueError("STL is empty")
            rows = []
            attributes = 0
            for index in range(count):
                values = struct.unpack_from("<12fH", data, 84+50*index)
                attributes += values[12] != 0
                rows.append(tuple(tuple(values[3+3*v:6+3*v]) for v in range(3)))
            return rows, "binary", attributes
    text = data.decode("ascii", errors="strict")
    lines = text.strip().splitlines()
    if len(lines) < 3 or not re.fullmatch(r"solid(?: [^\r\n]*)?", lines[0].strip()) or not re.fullmatch(r"endsolid(?: [^\r\n]*)?", lines[-1].strip()):
        raise ValueError("Expected complete bounded ASCII or binary STL")
    if lines[-1].strip()[8:].strip() not in {"", lines[0].strip()[5:].strip()}:
        raise ValueError("ASCII STL solid/endsolid names disagree")
    body, rows, position = "\n".join(lines[1:-1]), [], 0
    for match in FACET.finditer(body):
        if body[position:match.start()].strip():
            raise ValueError("Unrecognized ASCII STL content")
        values = [float(v) for v in match.groups()]
        rows.append(tuple(tuple(values[3+3*v:6+3*v]) for v in range(3)))
        if len(rows) > 10_000:
            raise ValueError("STL exceeds 10,000 triangles")
        position = match.end()
    if body[position:].strip() or not rows:
        raise ValueError("Malformed ASCII STL facets")
    return rows, "ascii", 0


def parse_stl(data: bytes, unit: str):
    rows, encoding, attributes = stl_triangles(data)
    scale = {"mm": 1.0, "m": 1000.0, "inch": 25.4}[unit]
    if any(not math.isfinite(v) or abs(v) > 1_000_000 for triangle in rows for vertex in triangle for v in vertex):
        raise ValueError("STL coordinates must be finite and within the geometric budget")
    vertices = [v for triangle in rows for v in triangle]
    edges, directed = Counter(), Counter()
    area, volume, degenerate = 0.0, 0.0, 0
    for a, b, c in rows:
        u, v = [b[k]-a[k] for k in range(3)], [c[k]-a[k] for k in range(3)]
        cross = (u[1]*v[2]-u[2]*v[1], u[2]*v[0]-u[0]*v[2], u[0]*v[1]-u[1]*v[0])
        triangle_area = math.sqrt(sum(x*x for x in cross))/2
        area += triangle_area
        degenerate += triangle_area == 0
        volume += sum(a[k]*(b[(k+1)%3]*c[(k+2)%3]-b[(k+2)%3]*c[(k+1)%3]) for k in range(3))/6
        for left, right in ((a, b), (b, c), (c, a)):
            edges[tuple(sorted((left, right)))] += 1
            directed[(left, right)] += 1
    boundary = sum(count == 1 for count in edges.values())
    nonmanifold = sum(count != 2 for count in edges.values())
    orientation_errors = sum(directed[(a, b)] != directed[(b, a)] for a, b in edges)
    closed = nonmanifold == 0 and orientation_errors == 0 and degenerate == 0
    return {"format": "stl", "encoding": encoding, "length_unit_declared_by_owner": unit,
            "triangle_count": len(rows), "exact_coordinate_unique_vertices": len(set(vertices)),
            "bounding_box_mm": [[min(v[k] for v in vertices)*scale for k in range(3)],
                                 [max(v[k] for v in vertices)*scale for k in range(3)]],
            "surface_area_mm2": area*scale*scale, "oriented_closed_mesh_volume_mm3": abs(volume)*scale**3 if closed else None,
            "degenerate_triangles": degenerate, "boundary_edges": boundary, "non_two_incidence_edges": nonmanifold,
            "orientation_mismatch_edges": orientation_errors, "closed_oriented_edge_incidence_check": closed,
            "self_intersections_checked": False, "nonzero_attribute_fields": attributes,
            "components": [], "nets": [], "supplies": [], "scope": SCOPE}


def parse_bytes(data: bytes, request: Parse):
    if not 0 < len(data) <= 2*1024*1024:
        raise ValueError("Hardware file exceeds 2 MiB")
    result = parse_bom(data) if request.format == "bom_csv" else parse_kicad(data) if request.format == "kicad_xml" else parse_stl(data, request.length_unit)
    return {**result, "file_sha256": hashlib.sha256(data).hexdigest(), "cost_unit": request.cost_unit, "scope": SCOPE}


def ingestion_pages(data: bytes, mime: str):
    """Normal ingestion adapter, preserving unknown native STL units explicitly."""
    import json
    if mime not in MIMES or not 0 < len(data) <= 2*1024*1024:
        raise ValueError("Unsupported or oversized hardware ingestion input")
    if MIMES[mime] == "kicad_xml":
        result = parse_kicad(data)
    else:
        result = parse_stl(data, "mm")
        # The geometric computation at scale one is unitless until a user
        # supplies a unit in a separate reviewed hardware.parse operation.
        result["bounding_box_native_coordinates"] = result.pop("bounding_box_mm")
        result["surface_area_native_units_squared"] = result.pop("surface_area_mm2")
        result["oriented_closed_mesh_volume_native_units_cubed"] = result.pop("oriented_closed_mesh_volume_mm3")
        result["length_unit_declared_by_owner"] = None
        result["physical_unit_unknown"] = True
    result["scope"] = SCOPE
    return [(1, json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False), "bounded-hardware-structure")]


def analyze(parsed, request: Analyze):
    components = {c["id"]: c for c in parsed["components"]}
    if request.supplies and not set(s.component for s in request.supplies) <= components.keys():
        raise ValueError("Supply facts refer to unknown parsed components")
    if parsed["format"] == "stl":
        if request.supplies or request.blocked_countries or request.blocked_suppliers or request.use_undated_csv_supply_assertions:
            raise ValueError("A mesh does not contain identified BOM supply components")
        return {"geometry": parsed, "scope": SCOPE, "manufacturing_tolerances_available": False}
    supplies = {(s.component, s.supplier): s.model_dump(mode="json") for s in request.supplies if s.valid_from <= request.as_of <= s.valid_until}
    dated_keys = {(s.component, s.supplier) for s in request.supplies}
    if request.use_undated_csv_supply_assertions:
        for row in parsed["supplies"]:
            key = row["component"], row["supplier"]
            if key not in dated_keys:
                supplies[key] = row
    blocked, selected = [], {}
    for part in sorted(components):
        all_routes = [r for r in supplies.values() if r["component"] == part]
        routes = [r for r in all_routes if r["supplier"] not in request.blocked_suppliers and r["country"] not in request.blocked_countries]
        if not routes:
            blocked.append({"component": part, "reason": "all_declared_routes_blocked" if all_routes else "no_current_reviewed_supply_fact"})
            continue
        best = min(routes, key=lambda r: (r["lead_days"], number(r["unit_cost"]), r["supplier"]))
        selected[part] = {"component": part, "supplier": best["supplier"], "country": best["country"], "lead_days": best["lead_days"],
                          "available_declared_suppliers": len(routes), "single_declared_supplier": len(routes) == 1,
                          "extended_cost": exact(number(best["unit_cost"])*components[part]["quantity"])}
    waiting, completion, paths = set(components), {}, {}
    while waiting:
        ready = sorted(p for p in waiting if not set(components[p]["depends_on"]) & waiting)
        if not ready:
            break
        for part in ready:
            deps = components[part]["depends_on"]
            if part not in selected or any(completion[d] is None for d in deps):
                completion[part], paths[part] = None, []
            else:
                previous = max(deps, key=lambda d: (completion[d], d)) if deps else None
                completion[part] = selected[part]["lead_days"]+(completion[previous] if previous else 0)
                paths[part] = (paths[previous] if previous else [])+[part]
        waiting -= set(ready)
    slowest = max((p for p in completion if completion[p] is not None), key=lambda p: (completion[p], p), default=None)
    degrees = {p: 0 for p in components}
    adjacency = {p: set() for p in components}
    for net in parsed["nets"]:
        participants = {n["component"] for n in net["nodes"]}
        for p in participants:
            degrees[p] += 1
            adjacency[p].update(participants-{p})
    groups, unseen = [], set(components)
    while unseen:
        pending, found = [min(unseen)], set()
        while pending:
            point = pending.pop()
            if point in found:
                continue
            found.add(point)
            pending.extend(adjacency[point]-found)
        unseen -= found
        groups.append(sorted(found))
    return {"as_of": request.as_of.isoformat(), "selected_supply_routes": list(selected.values()), "unavailable_components": blocked,
            "known_selected_route_cost": exact(sum((Fraction(v["extended_cost"]) for v in selected.values()), Fraction())),
            "cost_is_complete": not blocked and not waiting, "cost_unit": parsed["cost_unit"],
            "undeclared_or_expired_supply_is_unknown": True,
            "assembly_completion_days": completion, "unresolved_dependency_cycle_nodes": sorted(waiting),
            "critical_known_path": paths[slowest] if slowest else [],
            "critical_known_path_days": completion[slowest] if slowest else None,
            "schedule_complete": not waiting and all(v is not None for v in completion.values()),
            "dependency_semantics": "declared sequential procurement/assembly prerequisites; electrical nets are not assembly edges",
            "electrical_connected_components": groups if parsed["nets"] else [], "electrical_net_incidence": degrees,
            "scope": SCOPE}


async def read_parsing(ctx, sources, request):
    saved = (await sources.get(request.parsing_id, "hardware.parsing"))["payload"]
    if saved.get("version") != VERSION or sha(saved) != request.parsing_sha256:
        raise ValueError("Hardware parsing version/digest changed")
    original = Parse.model_validate(saved["request"])
    data, _ = await bounded_file(ctx, original.file_id, original.file_sha256)
    result = await asyncio.to_thread(parse_bytes, data, original)
    if result != saved["result"]:
        raise ValueError("Hardware parse failed source replay")
    return saved


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown hardware operation")
    await ctx.require_consent("memory")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Parse):
        data, _ = await bounded_file(ctx, request.file_id, request.file_sha256)
        result = {"version": VERSION, "request": request.model_dump(mode="json"),
                  "result": await asyncio.to_thread(parse_bytes, data, request)}
        kind, dependencies = "hardware.parsing", [request.file_id]
    else:
        parsed = await read_parsing(ctx, sources, request)
        result = {"version": "checked-hardware-analysis-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": [await sources.quote(s.evidence) for s in request.supplies],
                  "result": await asyncio.to_thread(analyze, parsed["result"], request)}
        kind, dependencies = "hardware.analysis", [request.parsing_id, *(s.evidence.source_id for s in request.supplies)]
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, result, dependencies)
    return {"record_id": str(identifier), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    saved = (await sources.get(record_id, "hardware.analysis"))["payload"]
    if saved.get("version") != "checked-hardware-analysis-v1":
        raise ValueError("Unknown hardware analysis version")
    request = Analyze.model_validate(saved["request"])
    parsed = await read_parsing(ctx, sources, request)
    bindings = [await sources.quote(s.evidence) for s in request.supplies]
    replay = await asyncio.to_thread(analyze, parsed["result"], request)
    if replay != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Hardware analysis failed exact replay")
    await sources.revalidate()
    return {"record_id": str(record_id), "result": replay, "source_bindings": bindings,
            "source_file_id": parsed["request"]["file_id"], "source_file_sha256": parsed["request"]["file_sha256"],
            "assumptions": [request.assumptions], "scope": SCOPE, "deterministic_replay_verified": True}
