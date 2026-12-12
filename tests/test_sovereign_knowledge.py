"""Deterministic algorithm and contract tests; no deployed DB/model claims.

Test doubles below replace models, storage and sockets only in this test file.
PDF structural tests use actual PyMuPDF when installed.
"""
from __future__ import annotations

import hashlib
import math
import socket
import ssl
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

from pydantic import ValidationError

from skylee.sovereign import documents, knowledge, research


class FixtureStore:
    def __init__(self, ctx):
        self.ctx = ctx
        self.rows = {}

    async def create(self, kind, payload, parents=None, metadata=None):
        for parent in parents or []:
            if UUID(str(parent)) not in self.ctx.files and UUID(str(parent)) not in self.rows:
                raise ValueError("source unavailable")
        rid = uuid4()
        self.rows[rid] = {"id": str(rid), "kind": kind, "payload": payload,
                          "metadata": metadata or {}, "parents": parents or [],
                          "created_at": datetime.now(timezone.utc).isoformat()}
        return rid

    async def get(self, rid, kind=None):
        row = self.rows.get(UUID(str(rid)))
        if row is None or kind is not None and row["kind"] != kind:
            raise ValueError("record unavailable")
        return row

    async def list(self, kind, limit=100, payloads=False):
        return [r for r in self.rows.values() if r["kind"] == kind][:limit]


class FixtureModels:
    """Known vectors for deterministic algorithm assertions, never production."""
    def __init__(self):
        self.calls = []

    async def vectors(self, texts, query=False):
        self.calls.append(("vectors", query, len(texts)))
        return [[float("risk" in text.casefold()) + 0.1,
                 float("supply" in text.casefold()) + 0.1,
                 0.2] for text in texts]

    async def rank(self, query, texts):
        self.calls.append(("rank", False, len(texts)))
        return [float(len(set(knowledge.terms(query)) & set(knowledge.terms(text)))) for text in texts]

    async def project(self, text):
        return text.replace("alice@example.com", "[EMAIL_ADDRESS]")


class FixtureContext:
    def __init__(self):
        self.tenant, self.owner = uuid4(), uuid4()
        self.files = {}
        self.models = FixtureModels()
        self.store = FixtureStore(self)
        self.scopes = {"shared_patterns", "public_research", "matching"}
        self.publications = {}
        self.proposals = []
        self.settings = SimpleNamespace(public_source_allowlist=["https://example.org/paper"],
                                        providers=[SimpleNamespace(kind="local", tier=2, context_tokens=32768, authorized=lambda: True)])
        self.task_id = None
        self.generation = None

    async def file_bytes(self, fid):
        if fid not in self.files:
            raise ValueError("file unavailable")
        return self.files[fid]

    async def require_consent(self, scope):
        if scope not in self.scopes:
            raise PermissionError("consent unavailable")

    async def publish(self, rid, scope, fields):
        await self.require_consent(scope)
        pid = uuid4()
        row = {"id": str(pid), "contributor_id": str(self.owner), "fields": fields,
               "created_at": datetime.now(timezone.utc).isoformat(), "scope": scope}
        self.publications[pid] = row
        return row

    async def shared_list(self, scope, limit=100):
        return [r for r in self.publications.values() if r["scope"] == scope][:limit]

    async def shared_get(self, rid, scope):
        row = self.publications.get(UUID(str(rid)))
        if row is None or row["scope"] != scope:
            raise ValueError("shared source unavailable")
        return row

    async def propose_match(self, a, b, summary):
        self.proposals.append((a, b, summary))
        return uuid4()

    async def match_accept(self, mid):
        return {"id": str(mid), "status": "pending_other_party", "participants": []}


def source(ctx, text="Supply risk concerns a specialized supplier."):
    fid = uuid4()
    ctx.files[fid] = text.encode()
    return documents.EvidenceSpan(file_id=fid, file_sha256=hashlib.sha256(text.encode()).hexdigest(), quote=text)


def node(key, value):
    return {"key": key, "label": key, "kind": "value", "value": value, "evidence": []}


def edge(a, b):
    return {"source": a, "target": b, "relation": "depends_on", "rationale": "Declared dependency"}


def graph_request(evidence):
    return {"entities": [{"key": "buyer", "label": "Buyer", "kind": "organization"},
                         {"key": "supplier", "label": "Supplier", "kind": "organization"},
                         {"key": "material", "label": "Material", "kind": "asset"}],
            "relations": [{"key": "supply", "predicate": "supplies", "description": "Supply risk",
                           "participants": [{"entity": "buyer", "role": "purchaser"},
                                            {"entity": "supplier", "role": "producer"},
                                            {"entity": "material", "role": "product"}],
                           "evidence": [evidence.model_dump(mode="json")]}]}


class DependencyTests(unittest.TestCase):
    def test_merkle_hash_invariant_to_input_order(self):
        nodes = [node("a", "1"), node("b", "2"), node("c", "3")]
        edges = [edge("a", "b"), edge("b", "c")]
        first = documents.dependency_snapshot(nodes, edges)
        second = documents.dependency_snapshot(nodes[::-1], edges[::-1])
        self.assertEqual(first["merkle_root"], second["merkle_root"])

    def test_upstream_change_propagates_without_recalculation(self):
        before = documents.dependency_snapshot([node("a", "1"), node("b", "2"), node("c", "3"), node("other", "4")],
                                               [edge("a", "b"), edge("b", "c")])
        after = documents.dependency_snapshot([node("a", "9"), node("b", "2"), node("c", "3"), node("other", "4")],
                                              [edge("a", "b"), edge("b", "c")])
        report = documents.dependency_diff(before, after)
        self.assertEqual(report["changed_nodes"], ["a"])
        self.assertEqual(report["downstream_review_required"], ["b", "c"])
        self.assertEqual(report["impact_paths"]["c"], ["a", "b", "c"])
        self.assertNotEqual(before["node_hashes"]["c"], after["node_hashes"]["c"])
        self.assertEqual(before["node_hashes"]["other"], after["node_hashes"]["other"])
        self.assertFalse(report["automatic_recalculation"])

    def test_cycle_and_unknown_node_rejected(self):
        for edges in ([edge("a", "b"), edge("b", "a")], [edge("a", "unknown")]):
            with self.assertRaises(ValueError):
                documents.dependency_snapshot([node("a", "1"), node("b", "2")], edges)

    def test_edge_change_marks_downstream(self):
        nodes = [node("a", "1"), node("b", "2"), node("c", "3")]
        before = documents.dependency_snapshot(nodes, [edge("a", "b"), edge("b", "c")])
        after = documents.dependency_snapshot(nodes, [edge("b", "c")])
        report = documents.dependency_diff(before, after)
        self.assertEqual(report["changed_nodes"], [])
        self.assertEqual(report["downstream_review_required"], ["c"])
        self.assertEqual(report["impact_paths"]["c"], ["b", "c"])

    def test_omission_report_has_literal_not_intent_semantics(self):
        items = [documents.ChecklistItem(key="insurance", description="Insurance clause", any_phrases=["insurance"]),
                 documents.ChecklistItem(key="law", description="Governing law", any_phrases=["Governing law"])]
        report = documents.omission_report({1: "Reinsurance is excluded. Governing\nlaw is specified."}, items)
        self.assertEqual(report[0]["status"], "not_found_requires_review")
        self.assertEqual(report[1]["status"], "literal_evidence_found")
        self.assertTrue(all(not item["intent_inferred"] for item in report))


class GraphAlgorithmTests(unittest.TestCase):
    def test_nary_hops_keep_evidence_path(self):
        relations = [{"key": "r1", "participants": [{"entity": k} for k in ["a", "b", "c"]]},
                     {"key": "r2", "participants": [{"entity": k} for k in ["c", "d"]]},
                     {"key": "r3", "participants": [{"entity": k} for k in ["d", "e"]]}]
        paths = knowledge.evidence_paths(relations, ["r1"], 1)
        self.assertEqual(paths["r2"], [{"relation": "r1"}, {"via_entity": "c", "relation": "r2"}])
        self.assertNotIn("r3", paths)
        self.assertIn("r3", knowledge.evidence_paths(relations, ["r1"], 2))

    def test_rrf_deduplicates_rankings(self):
        score = knowledge.reciprocal_rank_fusion([["a", "a", "b"], ["b"]])
        self.assertAlmostEqual(score["a"], 1 / 61)
        self.assertAlmostEqual(score["b"], 1 / 62 + 1 / 61)

    def test_local_bm25_and_invalid_vectors(self):
        scores = knowledge.lexical_scores("rare supply", ["rare supply", "ordinary product", "supply supply supply"])
        self.assertGreater(scores[0], scores[1])
        self.assertEqual(scores[1], 0)
        self.assertAlmostEqual(knowledge.cosine([1, 0], [1, 0]), 1)
        for a, b in [([0, 0], [1, 0]), ([1], [1, 0]), ([math.nan], [1])]:
            with self.assertRaises(ValueError):
                knowledge.cosine(a, b)

    def test_historical_graph_does_not_invent_intervals(self):
        from datetime import date
        self.assertFalse(knowledge.eligible({}, date(2026, 1, 1)))
        self.assertTrue(knowledge.eligible({"valid_from": "2026-01-01"}, date(2026, 1, 1)))
        self.assertFalse(knowledge.eligible({"valid_from": "2026-01-01"}, date(2026, 1, 2)))

    def test_contributor_frequency_not_document_spam(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        rows = []
        for person in ("a", "b", "c"):
            for _ in range(5):
                rows.append({"id": str(uuid4()), "contributor_id": person,
                             "created_at": (now - timedelta(days=1)).isoformat(),
                             "fields": {"type": "contribution", "tags": ["thermal", "thermal"]}})
        report = knowledge.trend_report(rows, knowledge.TrendRequest(), now)
        self.assertEqual(report["current_contributors"], 3)
        self.assertEqual(report["trends"][0]["current_contributors"], 3)
        self.assertFalse(report["differential_privacy"])


class ScopedOperationTests(unittest.IsolatedAsyncioTestCase):
    async def test_quote_verification_checks_exact_file_digest_and_ownership(self):
        ctx = FixtureContext()
        evidence = source(ctx)
        verified = await documents.verify_evidence(ctx, [evidence])
        self.assertEqual(verified[0]["verification"], "exact_source_quote")
        self.assertFalse(verified[0]["fact_verified"])
        altered = evidence.model_copy(update={"quote": "Not in the source"})
        with self.assertRaises(ValueError):
            await documents.verify_evidence(ctx, [altered])
        altered = evidence.model_copy(update={"file_sha256": "0" * 64})
        with self.assertRaises(ValueError):
            await documents.verify_evidence(ctx, [altered])
        stranger = FixtureContext()
        with self.assertRaises(ValueError):
            await documents.verify_evidence(stranger, [evidence])

    async def test_graph_build_links_sources_and_query_is_local(self):
        ctx = FixtureContext()
        evidence = source(ctx)
        result = await knowledge.perform(ctx, "knowledge.hypergraph_build", graph_request(evidence))
        row = await ctx.store.get(result["record_id"])
        self.assertEqual(row["parents"], [evidence.file_id])
        self.assertFalse(result["relation_semantics_verified"])
        answer = await knowledge.perform(ctx, "knowledge.hypergraph_query", {"graph_id": result["record_id"], "query": "supply risk"})
        self.assertEqual(answer["results"][0]["relation"]["key"], "supply")
        self.assertTrue(any(call[0] == "rank" for call in ctx.models.calls))

    async def test_dossier_rejects_implicit_entity_merge(self):
        ctx = FixtureContext()
        result = await knowledge.perform(ctx, "knowledge.hypergraph_build", graph_request(source(ctx)))
        with self.assertRaises(ValueError):
            await knowledge.perform(ctx, "knowledge.dossier", {"graph_ids": [result["record_id"]],
                                                               "entity_key": "supplier", "entity_label": "Different Company"})

    async def test_local_extraction_checks_quotes_and_disallows_external_inference(self):
        ctx = FixtureContext()
        evidence = source(ctx)
        calls = []

        class Router:
            async def structured(self, messages, **kwargs):
                calls.append(kwargs)
                return knowledge.GraphBuild.model_validate(graph_request(evidence))

        ctx.router = Router()
        result = await knowledge.perform(ctx, "knowledge.hypergraph_extract", {
            "sources": [{"file_id": str(evidence.file_id), "file_sha256": evidence.file_sha256, "pages": [1]}]})
        self.assertEqual(result["extraction"], "local_structured_inference_with_exact_quote_checks")
        self.assertFalse(calls[0]["external"])
        self.assertFalse(result["relation_semantics_verified"])

    async def test_local_extraction_rejects_fabricated_quotes(self):
        ctx = FixtureContext()
        evidence = source(ctx)
        fabricated = evidence.model_copy(update={"quote": "This quote is absent."})

        class Router:
            async def structured(self, messages, **kwargs):
                return knowledge.GraphBuild.model_validate(graph_request(fabricated))

        ctx.router = Router()
        with self.assertRaises(ValueError):
            await knowledge.perform(ctx, "knowledge.hypergraph_extract", {
                "sources": [{"file_id": str(evidence.file_id), "file_sha256": evidence.file_sha256, "pages": [1]}]})
        self.assertFalse(ctx.store.rows)

    async def test_local_extraction_checks_actual_default_context_before_call(self):
        ctx = FixtureContext()
        text = "source word " * 2400
        fid = uuid4()
        ctx.files[fid] = text.encode()

        class Router:
            async def structured(self, messages, **kwargs):
                raise AssertionError("oversized context must never reach the provider")

        ctx.router = Router()
        with self.assertRaisesRegex(ValueError, "local model context"):
            await knowledge.perform(ctx, "knowledge.hypergraph_extract", {
                "sources": [{"file_id": str(fid), "file_sha256": hashlib.sha256(text.encode()).hexdigest(), "pages": [1]}]})

    async def test_unrelated_owner_cannot_query_graph(self):
        owner = FixtureContext()
        graph = await knowledge.perform(owner, "knowledge.hypergraph_build", graph_request(source(owner)))
        with self.assertRaises(ValueError):
            await knowledge.perform(FixtureContext(), "knowledge.hypergraph_query", {"graph_id": graph["record_id"], "query": "supply risk"})

    async def test_dependency_operation_links_file_lineage(self):
        ctx = FixtureContext()
        evidence = source(ctx)
        n = documents.DependencyNode(key="risk", label="Risk", kind="claim", value="Supply risk", evidence=[evidence])
        result = await documents.perform(ctx, "documents.dependency_build", {"nodes": [n.model_dump(mode="json")]})
        self.assertIn(evidence.file_id, (await ctx.store.get(result["record_id"]))["parents"])

    async def test_publication_is_explicit_projection_not_raw_evidence(self):
        ctx = FixtureContext()
        evidence = source(ctx, "Private source evidence is retained only in the vault.")
        result = await knowledge.perform(ctx, "knowledge.contribute", {
            "public_text": "Public supply risk overview by alice@example.com", "tags": ["Supply"],
            "evidence": [evidence.model_dump(mode="json")], "publication_confirmed": True, "rights_confirmed": True})
        published = ctx.publications[UUID(result["publication_id"])]["fields"]
        self.assertNotIn("alice@example.com", published["public_text"])
        self.assertNotIn("evidence", published)
        self.assertNotIn(str(evidence.file_id), str(published))
        self.assertFalse(published["fact_verified"])

    async def test_consent_denial_has_no_publication(self):
        ctx = FixtureContext()
        ctx.scopes.clear()
        with self.assertRaises(PermissionError):
            await knowledge.perform(ctx, "knowledge.contribute", {"public_text": "Public thermal interface material study.",
                                                                   "tags": ["thermal"], "publication_confirmed": True,
                                                                   "rights_confirmed": True})
        self.assertFalse(ctx.publications)
        self.assertFalse(ctx.store.rows)

    async def test_reverse_scan_uses_owned_query_and_explicit_registry(self):
        ctx = FixtureContext()
        query = await knowledge.perform(ctx, "knowledge.standing_query", {"query": "supply risk", "minimum_cosine": 0.95})
        await ctx.publish(uuid4(), "shared_patterns", {"type": "contribution", "public_text": "supply risk", "tags": []})
        report = await knowledge.perform(ctx, "knowledge.reverse_scan", {"query_id": query["record_id"]})
        self.assertEqual(len(report["matches"]), 1)
        self.assertFalse(report["notification_sent"])
        self.assertEqual(report["candidate_count"], 1)

    async def test_match_cannot_use_two_offers_from_same_party(self):
        ctx = FixtureContext()
        payload = {"need": "Supply risk analysis assistance is needed.", "offer": "Supply risk analysis data can be provided.",
                   "tags": ["supply"], "publication_confirmed": True, "rights_confirmed": True}
        first = await knowledge.perform(ctx, "knowledge.match_offer", payload)
        second = await knowledge.perform(ctx, "knowledge.match_offer", payload)
        with self.assertRaises(ValueError):
            await knowledge.perform(ctx, "knowledge.match_propose", {"offer_a": first["publication_id"], "offer_b": second["publication_id"]})
        self.assertFalse(ctx.proposals)

    async def test_match_candidate_does_not_disclose_identity(self):
        ctx = FixtureContext()
        payload = {"need": "Supply risk analysis assistance is needed.", "offer": "Supply risk analysis data can be provided.",
                   "tags": ["supply"], "publication_confirmed": True, "rights_confirmed": True}
        first = await knowledge.perform(ctx, "knowledge.match_offer", payload)
        second = await knowledge.perform(ctx, "knowledge.match_offer", payload)
        ctx.publications[UUID(second["publication_id"])]["contributor_id"] = str(uuid4())
        report = await knowledge.perform(ctx, "knowledge.match_propose", {"offer_a": first["publication_id"], "offer_b": second["publication_id"]})
        self.assertFalse(report["identity_disclosed"])
        self.assertFalse(report["cryptographic_psi"])
        self.assertEqual(report["status"], "awaiting_two_independent_acceptances")


class ResearchPolicyTests(unittest.TestCase):
    def test_exact_url_allowlisting_blocks_ssrf_shapes(self):
        allowlist = {"https://example.org/paper"}
        self.assertEqual(research.approved_url("https://EXAMPLE.ORG:443/paper", allowlist), "https://example.org/paper")
        rejected = ["http://example.org/paper", "https://example.org:444/paper", "https://example.org@127.0.0.1/paper",
                    "https://127.0.0.1/paper", "https://example.org/paper#fragment", "https://example.org/paper?private=secret",
                    "https://example.org\n/paper", "https://example.org/%0dattack", "https://example.org\\@evil.test/paper",
                    "https://example.org./paper", "https://localhost/paper"]
        for url in rejected:
            with self.subTest(url=url), self.assertRaises(ValueError):
                research.approved_url(url, allowlist)

    def test_dns_rejects_any_private_answer(self):
        public = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        private = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        self.assertEqual(research.verified_addresses([public]), [(socket.AF_INET, "93.184.216.34")])
        with self.assertRaises(ValueError):
            research.verified_addresses([public, private])

    def test_translation_and_mapped_ipv6_rejected(self):
        for address in ["::1", "::ffff:8.8.8.8", "64:ff9b::7f00:1", "2002:7f00:0001::", "10.0.0.1", "100.64.0.1", "224.0.0.1"]:
            with self.subTest(address=address):
                self.assertFalse(research.public_ip(address))

    def test_html_scripts_and_entity_xml_are_not_evidence(self):
        text, clipped = research.response_text(b"<h1>Public title</h1><script>private()</script><p>Evidence</p>", "text/html")
        self.assertIn("Evidence", text)
        self.assertNotIn("private()", text)
        self.assertFalse(clipped)
        with self.assertRaises(ValueError):
            research.response_text(b'<!DOCTYPE a [<!ENTITY x "evil">]><a>&x;</a>', "application/xml")

    def test_response_text_truncation_is_explicit(self):
        with patch.object(research, "MAX_TEXT", 10):
            text, clipped = research.response_text(b"a" * 20, "text/plain")
        self.assertEqual(len(text), 10)
        self.assertTrue(clipped)

    def test_gap_priority_requires_approved_sources(self):
        high = research.Gap(key="high", topic="Risk", approved_public_query="Published risk framework",
                            approved_urls=["https://example.org/paper"], failed_cases=8, total_cases=10,
                            impact_weight=1.0, public_query_approved=True)
        low = high.model_copy(update={"key": "low", "failed_cases": 1, "impact_weight": 0.1})
        report = research.gap_report([low, high], {"https://example.org/paper"})
        self.assertEqual(report["gaps"][0]["key"], "high")
        self.assertFalse(report["external_queries_sent"])
        with self.assertRaises(ValueError):
            research.gap_report([high], {"https://other.example/paper"})

    def test_redirect_and_compression_are_rejected_without_followup(self):
        class Response:
            def __init__(self, status, encoding="identity"):
                self.status = status
                self.encoding = encoding

            def getheaders(self):
                return [("Content-Type", "text/plain")]

            def getheader(self, name, default=None):
                return {"Content-Encoding": self.encoding}.get(name, default)

        class Connection:
            def __init__(self, response):
                self.response = response
                self.requests = 0

            def request(self, *args, **kwargs):
                self.requests += 1

            def getresponse(self):
                return self.response

            def abort(self):
                pass

            def close(self):
                pass

        for response in [Response(302), Response(200, "gzip")]:
            connection = Connection(response)
            with patch.object(research, "PinnedHTTPSConnection", return_value=connection), self.assertRaises(ValueError):
                research.fetch_pinned("https://example.org/paper", (socket.AF_INET, "93.184.216.34"))
            self.assertEqual(connection.requests, 1)

    def test_typed_inputs_reject_unknown_fields_and_false_approval(self):
        with self.assertRaises(ValidationError):
            research.FetchRequest(url="https://example.org/paper", public_source_confirmed=True, headers={"Authorization": "secret"})
        with self.assertRaises(ValidationError):
            research.FetchRequest(url="https://example.org/paper", public_source_confirmed=False)

    def test_pinned_socket_uses_numeric_address_and_original_sni(self):
        events = []

        class Socket:
            def settimeout(self, value):
                self.timeout = value

            def connect(self, target):
                events.append(("connect", target))

            def do_handshake(self):
                events.append(("handshake",))

            def shutdown(self, how):
                events.append(("shutdown",))

            def close(self):
                pass

        class TLS:
            def wrap_socket(self, raw, **kwargs):
                events.append(("tls", kwargs))
                return raw

        connection = research.PinnedHTTPSConnection("example.org", socket.AF_INET, "93.184.216.34", 20)
        self.assertTrue(connection._context.check_hostname)
        self.assertEqual(connection._context.verify_mode, ssl.CERT_REQUIRED)
        connection._context = TLS()
        with patch.object(research.socket, "socket", return_value=Socket()), patch.object(
            research.socket, "getaddrinfo", side_effect=AssertionError("DNS must not repeat")):
            connection.connect()
            connection.abort()
        self.assertIn(("connect", ("93.184.216.34", 443)), events)
        self.assertIn(("tls", {"server_hostname": "example.org", "do_handshake_on_connect": False}), events)
        self.assertIn(("handshake",), events)


class PDFDiagnosticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import pymupdf
        except ImportError:
            raise unittest.SkipTest("optional PyMuPDF dependency unavailable")
        cls.pdf = pymupdf

    def test_hidden_text_is_diagnosed_but_not_returned(self):
        with self.pdf.open() as doc:
            page = doc.new_page()
            page.insert_text((72, 72), "Visible text")
            page.insert_text((72, 100), "HIDDEN SECRET", render_mode=3)
            data = doc.tobytes()
        report = documents.diagnose_pdf(data)
        self.assertEqual(report["pages"][0]["invisible_text_spans"], 1)
        self.assertNotIn("HIDDEN SECRET", str(report))
        self.assertFalse(report["redaction_content_recovered"])
        with self.assertRaises(ValueError):
            documents.source_pages(data)

    def test_redaction_annotation_prevents_source_verification(self):
        with self.pdf.open() as doc:
            page = doc.new_page()
            page.insert_text((72, 72), "Private data")
            page.add_redact_annot(self.pdf.Rect(70, 55, 180, 80))
            data = doc.tobytes()
        report = documents.diagnose_pdf(data)
        self.assertEqual(report["pages"][0]["unapplied_redaction_annotations"], 1)
        with self.assertRaises(ValueError):
            documents.source_pages(data)

    def test_plain_visible_pdf_can_supply_quotes(self):
        with self.pdf.open() as doc:
            page = doc.new_page()
            page.insert_text((72, 72), "Visible source assertion")
            data = doc.tobytes()
        pages = documents.source_pages(data)
        self.assertIn("Visible source assertion", pages[1])


if __name__ == "__main__":
    unittest.main()
