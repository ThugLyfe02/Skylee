"""Owner-scoped document evidence, dependency impact and forensic diagnostics.

Declared dependencies are data, never executable formulas.  PDF diagnostics
report structural risks without returning hidden text or historical objects.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import math
import re
import zipfile
from collections import defaultdict, deque
from typing import Any, Literal
from uuid import UUID
from xml.etree import ElementTree

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_BYTES = 20 * 1024 * 1024
MAX_TEXT = 2_000_000
MAX_PAGES = 200


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class EvidenceSpan(Request):
    file_id: UUID
    file_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    page: int = Field(default=1, ge=1, le=MAX_PAGES)
    quote: str = Field(min_length=1, max_length=8000)

    @model_validator(mode="after")
    def nonempty_quote(self):
        if not self.quote.strip():
            raise ValueError("evidence quote cannot be only whitespace")
        return self


class DependencyNode(Request):
    key: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9_.:/-]+$")
    label: str = Field(min_length=1, max_length=240)
    kind: Literal["assumption", "value", "clause", "formula", "claim", "section"]
    value: str = Field(min_length=1, max_length=8000)
    evidence: list[EvidenceSpan] = Field(min_length=1, max_length=8)


class DependencyEdge(Request):
    source: str = Field(min_length=1, max_length=120)
    target: str = Field(min_length=1, max_length=120)
    relation: Literal["depends_on", "references", "derived_from"] = "depends_on"
    rationale: str = Field(min_length=1, max_length=1000)
    # Direction is upstream source -> downstream target for every edge kind.


class DependencyBuild(Request):
    nodes: list[DependencyNode] = Field(min_length=1, max_length=500)
    edges: list[DependencyEdge] = Field(default_factory=list, max_length=2000)


class DependencyDiff(Request):
    before_id: UUID
    after_id: UUID


class ChecklistItem(Request):
    key: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=2000)
    any_phrases: list[str] = Field(min_length=1, max_length=12)
    required: bool = True

    @model_validator(mode="after")
    def bound_phrases(self):
        if any(not p.strip() or len(p) > 200 for p in self.any_phrases):
            raise ValueError("checklist phrases must contain 1–200 characters")
        return self


class OmissionCheck(Request):
    file_id: UUID
    file_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    checklist: list[ChecklistItem] = Field(min_length=1, max_length=100)
    reference_name: str = Field(min_length=1, max_length=200)


class ForensicRequest(Request):
    file_id: UUID
    file_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


OPERATIONS = {
    "documents.dependency_build": DependencyBuild,
    "documents.dependency_diff": DependencyDiff,
    "documents.omissions": OmissionCheck,
    "documents.forensics": ForensicRequest,
}
CONSENTS: dict[str, str] = {}


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def sha(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def file_digest(data: bytes, expected: str) -> None:
    if not data or len(data) > MAX_BYTES:
        raise ValueError("source size is outside the document operation limit")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("source file digest changed")


def _rect_intersection(a: tuple, b: tuple) -> float:
    return max(0.0, min(a[2], b[2]) - max(a[0], b[0])) * max(
        0.0, min(a[3], b[3]) - max(a[1], b[1]))


def _page_diagnostic(page) -> dict[str, Any]:
    """Conservative indicators; deliberately omit text and annotation payloads."""
    if not math.isfinite(page.rect.width * page.rect.height) or (
        page.rect.width * page.rect.height > 10_000_000
    ):
        raise ValueError("PDF page geometry exceeds policy")
    traces = page.get_texttrace()
    boxes = page.get_bboxlog()
    if len(traces) > 20_000 or len(boxes) > 30_000:
        raise ValueError("PDF page object complexity exceeds policy")
    invisible = 0
    obscured = 0
    # Bounded pair comparisons; uncertain pages require visible-render review.
    comparisons = 0
    scan_incomplete = False
    for span in traces:
        if span.get("type", 0) > 1 or span.get("opacity", 1.0) <= 0.001:
            invisible += 1
        seqno = span.get("seqno", -1)
        bbox = span.get("bbox", (0, 0, 0, 0))
        for kind, rect, *_ in boxes[seqno + 1:]:
            if kind not in {"fill-path", "fill-image", "fill-shade"}:
                continue
            comparisons += 1
            if comparisons > 200_000:
                scan_incomplete = True
                break
            if _rect_intersection(bbox, rect) > 0:
                obscured += 1
                break
        if scan_incomplete:
            break
    counts: dict[str, int] = defaultdict(int)
    annotations = page.annots()
    if annotations:
        for annotation in annotations:
            counts[str(annotation.type[1])] += 1
            if sum(counts.values()) > 2000:
                raise ValueError("PDF annotation count exceeds policy")
    redactions = counts.get("Redact", 0)
    return {
        "page": page.number + 1,
        "text_spans": len(traces),
        "invisible_text_spans": invisible,
        "potentially_obscured_spans": obscured,
        "annotation_types": dict(counts),
        "unapplied_redaction_annotations": redactions,
        "object_overlap_scan_incomplete": scan_incomplete,
        "requires_visible_render_review": bool(invisible or obscured or redactions or scan_incomplete),
    }


def diagnose_pdf(data: bytes) -> dict[str, Any]:
    if not data.startswith(b"%PDF-") or len(data) > MAX_BYTES:
        raise ValueError("forensics requires a bounded PDF")
    import pymupdf
    with pymupdf.open(stream=data, filetype="pdf") as doc:
        if doc.is_encrypted or not 1 <= len(doc) <= MAX_PAGES or doc.xref_length() > 100_000:
            raise ValueError("PDF encryption/page policy")
        pages = [_page_diagnostic(p) for p in doc]
        # Counting markers is an indicator only: embedded streams can contain
        # similar bytes.  No prior revision or redaction content is extracted.
        revision_markers = len(re.findall(rb"(?m)^startxref\s*$", data))
        optional_layers = len(doc.get_ocgs())
        return {
            "file_sha256": hashlib.sha256(data).hexdigest(),
            "page_count": len(doc),
            "xref_object_count": doc.xref_length(),
            "optional_content_group_count": optional_layers,
            "incremental_save_marker_count": revision_markers,
            "incremental_history_possible": revision_markers > 1,
            "pages": pages,
            "recommendation": "Render the current visible page and OCR only that rendering; review redaction annotations before release.",
            "redaction_content_recovered": False,
            "limits": ["Object overlap is a risk indicator, not proof of hidden sensitive content.",
                       "Invisible text may be a legitimate OCR layer.",
                       "Applied redactions cannot be reconstructed by this diagnostic.",
                       "This diagnostic does not remove annotations or sanitize a PDF."],
        }


def source_pages(data: bytes) -> dict[int, str]:
    """Read visible-evidence candidates without recovering hidden PDF content.

    Risky PDFs are rejected here so their unreviewed hidden layers cannot become
    quoted evidence.  The normal ingestion pipeline can separately OCR a visible
    rendering; this endpoint never treats such OCR as automatically verified.
    """
    if len(data) > MAX_BYTES:
        raise ValueError("source exceeds size limit")
    if data.startswith(b"%PDF-"):
        import pymupdf
        with pymupdf.open(stream=data, filetype="pdf") as doc:
            if doc.is_encrypted or not 1 <= len(doc) <= MAX_PAGES or doc.xref_length() > 100_000:
                raise ValueError("PDF encryption/page policy")
            if doc.get_ocgs():
                raise ValueError("PDF optional layers require visible-render review")
            result = {}
            for page in doc:
                if _page_diagnostic(page)["requires_visible_render_review"]:
                    raise ValueError("PDF hidden/overlaid text requires visible-render review")
                result[page.number + 1] = page.get_text("text", sort=True)
    elif data.startswith(b"PK"):
        # DOCX only: do not evaluate spreadsheet formulas, XML entities or macros.
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > 5000 or sum(i.file_size for i in infos) > 40 * 1024 * 1024:
                raise ValueError("OOXML expansion limit")
            names = {i.filename: i for i in infos}
            target = "word/document.xml"
            if target not in names or names[target].file_size > 10 * 1024 * 1024:
                raise ValueError("only bounded DOCX evidence is accepted")
            xml = archive.read(target)
            if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
                raise ValueError("XML entities are not accepted")
            tree = ElementTree.fromstring(xml)
            ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
            # Deleted revisions and explicitly hidden runs are not evidence.
            if tree.find(".//" + ns + "del") is not None or tree.find(".//" + ns + "vanish") is not None:
                raise ValueError("DOCX hidden/tracked content requires a reviewed visible export")
            paragraphs = []
            for paragraph in tree.iter(ns + "p"):
                paragraphs.append("".join(n.text or "" for n in paragraph.iter(ns + "t")))
            result = {1: "\n".join(paragraphs)}
    else:
        text = data.decode("utf-8-sig", errors="strict")
        if "\x00" in text:
            raise ValueError("binary data is not an accepted text source")
        result = {1: text}
    if sum(len(text) for text in result.values()) > MAX_TEXT:
        raise ValueError("source text exceeds policy")
    return result


async def verify_evidence(ctx, evidence: list[EvidenceSpan]) -> list[dict[str, Any]]:
    files: dict[UUID, tuple[str, dict[int, str]]] = {}
    if len({e.file_id for e in evidence}) > 20:
        raise ValueError("at most 20 source files per operation")
    verified = []
    for item in evidence:
        if item.file_id not in files:
            data = await ctx.file_bytes(item.file_id)
            file_digest(data, item.file_sha256)
            files[item.file_id] = (item.file_sha256, await asyncio.to_thread(source_pages, data))
        digest, pages = files[item.file_id]
        if digest != item.file_sha256:
            raise ValueError("inconsistent source file digest")
        if item.page not in pages or item.quote not in pages[item.page]:
            raise ValueError("evidence quote is not an exact substring of the selected source page")
        verified.append({**item.model_dump(mode="json"), "citation": f"[{item.file_id}:{item.page}]",
                         "verification": "exact_source_quote", "fact_verified": False})
    return verified


def dependency_snapshot(nodes: list[dict], edges: list[dict]) -> dict[str, Any]:
    """Hash a declared DAG; every descendant hash commits to upstream hashes."""
    node_map = {node["key"]: node for node in nodes}
    if len(node_map) != len(nodes):
        raise ValueError("duplicate node key")
    adjacency: dict[str, set[str]] = {key: set() for key in node_map}
    incoming: dict[str, list[dict]] = {key: [] for key in node_map}
    edge_keys: set[tuple] = set()
    for edge in edges:
        source, target = edge["source"], edge["target"]
        key = (source, target, edge["relation"])
        if source not in node_map or target not in node_map:
            raise ValueError("dependency references an unknown node")
        if key in edge_keys:
            raise ValueError("duplicate dependency edge")
        edge_keys.add(key)
        adjacency[source].add(target)
        incoming[target].append(edge)
    indegree = {key: len({e["source"] for e in inc}) for key, inc in incoming.items()}
    ready = deque(sorted(key for key, degree in indegree.items() if not degree))
    order: list[str] = []
    while ready:
        key = ready.popleft()
        order.append(key)
        for target in sorted(adjacency[key]):
            indegree[target] -= 1
            if indegree[target] == 0:
                ready.append(target)
    if len(order) != len(nodes):
        raise ValueError("dependency graph contains a cycle")
    hashes = {}
    own = {}
    for key in order:
        own[key] = sha(node_map[key])
        parents = [dict(edge, upstream_hash=hashes[edge["source"]])
                   for edge in sorted(incoming[key], key=canonical)]
        hashes[key] = sha({"node": own[key], "upstream": parents})
    sinks = sorted(key for key in node_map if not adjacency[key])
    root = sha({"version": "skylee-dependency-v1", "sinks": [(key, hashes[key]) for key in sinks]})
    return {"nodes": nodes, "edges": edges, "topological_order": order,
            "content_hashes": own, "node_hashes": hashes, "merkle_root": root,
            "edge_direction": "upstream_source_to_downstream_target",
            "dependency_basis": "owner_declared", "automatic_recalculation": False}


def dependency_diff(before: dict, after: dict) -> dict[str, Any]:
    old, new = before["content_hashes"], after["content_hashes"]
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in old.keys() & new.keys() if old[k] != new[k])
    old_edges = {canonical(e): e for e in before["edges"]}
    new_edges = {canonical(e): e for e in after["edges"]}
    added_edges = [new_edges[k] for k in sorted(new_edges.keys() - old_edges.keys())]
    removed_edges = [old_edges[k] for k in sorted(old_edges.keys() - new_edges.keys())]
    changed_targets = {e["target"] for e in added_edges + removed_edges}
    seeds = set(added + removed + changed) | changed_targets
    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in before["edges"] + after["edges"]:
        adjacency[edge["source"]].add(edge["target"])
    reached = set(seeds)
    paths = {key: [key] for key in seeds}
    todo = deque(sorted(seeds))
    while todo:
        source = todo.popleft()
        for target in sorted(adjacency[source]):
            if target not in reached:
                reached.add(target)
                paths[target] = paths[source] + [target]
                todo.append(target)
    return {"before_root": before["merkle_root"], "after_root": after["merkle_root"],
            "added_nodes": added, "removed_nodes": removed, "changed_nodes": changed,
            "added_edges": added_edges, "removed_edges": removed_edges,
            "direct_review_required": sorted(seeds & set(new)),
            "downstream_review_required": sorted((reached - seeds) & set(new)),
            "impact_paths": {k: paths[k] for k in sorted(reached & set(new))},
            "automatic_recalculation": False,
            "meaning": "Potential impact follows declared dependencies; values and legal effects require verification."}


def omission_report(pages: dict[int, str], checklist: list[ChecklistItem]) -> list[dict]:
    seen: set[str] = set()
    output = []
    for item in checklist:
        if item.key in seen:
            raise ValueError("duplicate checklist key")
        seen.add(item.key)
        matches = []
        for page, text in sorted(pages.items()):
            # Literal phrase matching, with word boundaries and whitespace
            # normalization.  No semantic completeness claim is made.
            normalized = re.sub(r"\s+", " ", text).casefold()
            for phrase in item.any_phrases:
                candidate = re.sub(r"\s+", " ", phrase.strip()).casefold()
                pattern = r"(?<!\w)" + re.escape(candidate) + r"(?!\w)"
                if re.search(pattern, normalized):
                    matches.append({"page": page, "phrase": phrase})
        output.append({"key": item.key, "description": item.description, "required": item.required,
                       "status": "literal_evidence_found" if matches else "not_found_requires_review",
                       "matches": matches[:20], "match_count": len(matches),
                       "intent_inferred": False})
    return output


async def _save(ctx, kind: str, result: dict, parents: list[UUID], file_ids: list[UUID]) -> dict:
    record_id = await ctx.store.create(kind, result, parents=list(dict.fromkeys(parents + file_ids)),
                                       metadata={"source_file_ids": [str(f) for f in sorted(set(file_ids), key=str)]})
    return {"record_id": str(record_id), **result}


async def perform(ctx, operation: str, payload: dict) -> dict:
    if operation not in OPERATIONS:
        raise ValueError("unsupported document operation")
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, DependencyBuild):
        nodes = [n.model_dump(mode="json") for n in request.nodes]
        evidence = [e for node in request.nodes for e in node.evidence]
        await verify_evidence(ctx, evidence)
        result = dependency_snapshot(nodes, [e.model_dump(mode="json") for e in request.edges])
        result["evidence_verification"] = "exact_source_quotes; relations_are_owner_asserted"
        return await _save(ctx, "dependency_graph", result, [], [e.file_id for e in evidence])
    if isinstance(request, DependencyDiff):
        before = await ctx.store.get(request.before_id, kind="dependency_graph")
        after = await ctx.store.get(request.after_id, kind="dependency_graph")
        result = dependency_diff(before["payload"], after["payload"])
        return await _save(ctx, "dependency_diff", result, [request.before_id, request.after_id], [])
    data = await ctx.file_bytes(request.file_id)
    file_digest(data, request.file_sha256)
    if isinstance(request, ForensicRequest):
        result = await asyncio.to_thread(diagnose_pdf, data)
        return await _save(ctx, "pdf_diagnostic", result, [], [request.file_id])
    pages = await asyncio.to_thread(source_pages, data)
    result = {"file_id": str(request.file_id), "file_sha256": request.file_sha256,
              "reference_name": request.reference_name,
              "items": omission_report(pages, request.checklist),
              "method": "literal_reference_checklist", "intent_inferred": False,
              "limits": "Absence of a matching phrase is not proof of omission; presence is not adequacy or legal validity."}
    return await _save(ctx, "omission_report", result, [], [request.file_id])
