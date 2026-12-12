"""Isolated logic/security tests; in-memory doubles are confined to this file."""
from __future__ import annotations

import copy
import json
import math
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

from pydantic import ValidationError

from skylee.sovereign import learning, training

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


class MemoryStore:
    """Exercises owner enforcement, missing sources and descendant revocation."""
    def __init__(self, owner: UUID, records: dict | None = None):
        self.owner = owner
        self.records = records if records is not None else {}

    async def create(self, kind, payload, parents=None, metadata=None):
        for parent in parents or []:
            await self.get(parent)
        identifier = uuid4()
        self.records[str(identifier)] = {"id": str(identifier), "kind": kind,
                                         "payload": copy.deepcopy(payload), "metadata": metadata or {},
                                         "parents": [str(x) for x in parents or []], "created_at": NOW.isoformat(),
                                         "owner": self.owner}
        return identifier

    async def get(self, identifier, kind=None):
        record = self.records.get(str(identifier))
        if record is None or record["owner"] != self.owner or (kind and record["kind"] != kind):
            raise ValueError("Record unavailable")
        for parent in record["parents"]:
            if parent not in self.records:
                raise ValueError("Record unavailable")
        return copy.deepcopy(record)

    async def list(self, kind, limit=100, payloads=False):
        if not 1 <= limit <= 1000:
            raise ValueError("Invalid list limit")
        rows = [copy.deepcopy(r) for r in self.records.values() if r["owner"] == self.owner and r["kind"] == kind]
        return rows[:limit]

    async def erase(self, identifier):
        await self.get(identifier)
        pending = {str(identifier)}
        while True:
            children = {key for key, record in self.records.items()
                        if record["owner"] == self.owner and pending.intersection(record["parents"])}
            if children <= pending:
                break
            pending.update(children)
        for key in pending:
            self.records.pop(key, None)
        return len(pending)


class Models:
    async def vectors(self, texts, query=False):
        # Deliberately simple test vectors, never a production embedding substitute.
        return [[1.0, 0.0] if "alpha" in text else [0.0, 1.0] for text in texts]


class Context:
    def __init__(self, records=None):
        self.tenant, self.owner = uuid4(), uuid4()
        self.store = MemoryStore(self.owner, records)
        self.consents = {"memory", "training", "precompute"}
        self.settings = SimpleNamespace(embedding="test-only", providers=[])
        self.models = Models()
        self.router = None

    async def require_consent(self, scope):
        if scope not in self.consents:
            raise PermissionError(scope)

    async def interaction(self, prompt="alpha prompt", response="first response", parents=None, conversation=None):
        return await self.store.create("source.interaction", {
            "request": {"messages": [{"role": "user", "content": prompt}]},
            "response": response, "state": "complete",
            "compiled": {"messages": [{"role": "user", "content": prompt}]},
        }, parents=parents or [], metadata={"conversation_id": str(conversation or uuid4())})


def memory(text="alpha", *, pinned=False, age=0, expires=90):
    return {"text": text, "pinned": pinned, "observed_at": (NOW - timedelta(days=age)).isoformat(),
            "expires_at": (NOW + timedelta(days=expires)).isoformat(), "half_life_days": 30,
            "citations": ["[doc1:2:3]"]}


def export_row(index: int, lineage=None, prompt=None, conversation=None):
    raw = prompt or f"source question {index}"
    return {"id": str(UUID(int=index + 1)), "lineage": lineage or [str(UUID(int=index + 100))],
            "raw_prompt": raw, "prompt": [{"role": "user", "content": raw}],
            "chosen": f"reviewed answer {index}", "rejected": f"rejected answer {index}",
            "conversation_id": conversation}


class PureLearningTests(unittest.TestCase):
    def test_principle_requires_explicit_pin_and_acknowledgement(self):
        for payload in ({"text": "x", "kind": "principle"}, {"text": "x", "pinned": True},
                        {"text": "x", "kind": "principle", "pinned": True}):
            with self.assertRaises(ValidationError):
                learning.Remember.model_validate(payload)
        self.assertTrue(learning.Remember(text="principle", kind="principle", pinned=True, pin_acknowledged=True).pinned)

    def test_decay_half_life_expiry_and_pin(self):
        self.assertAlmostEqual(learning.decay_weight(memory(age=30), NOW), 0.5)
        self.assertEqual(learning.decay_weight(memory(age=300, pinned=True), NOW), 1)
        self.assertEqual(learning.decay_weight(memory(pinned=True, expires=0), NOW), 0)

    def test_unknown_fields_and_naive_times_rejected(self):
        with self.assertRaises(ValidationError):
            learning.Remember(text="x", silently_record_clipboard=True)
        with self.assertRaises(ValidationError):
            learning.Remember(text="x", observed_at=datetime(2026, 1, 1))

    def test_cosine_dimensions_nonfinite_and_zero(self):
        self.assertEqual(learning.cosine([0, 0], [0, 1]), 0)
        self.assertAlmostEqual(learning.cosine([1, 2], [1, 2]), 1)
        for a, b in (([1], [1, 2]), ([math.nan], [1]), ([1], [math.inf])):
            with self.assertRaises(ValueError):
                learning.cosine(a, b)

    def test_compression_preserves_all_lineage_and_citations(self):
        records = [{"id": str(uuid4()), "payload": {**memory(f"Observation {i}: budget is {i * 100}. " * 30),
                                                     "citations": [f"[doc{i}:1:1]"]}} for i in range(13)]
        result = learning.memory_tree(records, 512, 3)
        self.assertLessEqual(len(result["summary"]), 512)
        self.assertEqual(set(result["lineage"]), {r["id"] for r in records})
        self.assertEqual(set(result["citations"]), {f"[doc{i}:1:1]" for i in range(13)})
        leaves = [node for node in result["nodes"] if node["kind"] == "leaf"]
        self.assertEqual(len(leaves), len(records))
        for leaf, record in zip(leaves, records):
            self.assertEqual(leaf["source_text_sha256"], learning.fingerprint(record["payload"]["text"]))
        self.assertTrue(result["lossy"])
        self.assertFalse(result["recall_guaranteed"])

    def test_correction_literal_rules_are_conditioned_not_fact_proofs(self):
        rule = {"when_all": ["contract", "interest"], "forbidden": ["guaranteed"], "required": ["assumption"]}
        self.assertEqual(learning.rule_violations(rule, "write a story", "guaranteed"), [])
        findings = learning.rule_violations(rule, "CONTRACT INTEREST", "guaranteed yield")
        self.assertEqual({x["type"] for x in findings}, {"forbidden_literal", "missing_required_literal"})

    def test_behavior_cannot_include_captured_content(self):
        with self.assertRaises(ValidationError):
            learning.Behavior(source_id=uuid4(), event="response_copied", clipboard="secret")

    def test_prediction_counts_do_not_increase_on_replay(self):
        payload = {"previous": "ask_summary", "action": "ask_risks", "session_id": str(uuid4()),
                   "source_id": str(uuid4()), "observed_at": NOW.isoformat()}
        result = learning.predictions([{"payload": payload}] * 20, "ask_summary", NOW)
        self.assertEqual(result["observations"], 1)
        self.assertEqual(result["predictions"][0]["action"], "ask_risks")
        self.assertFalse(result["calibrated"])

    def test_prediction_ignores_out_of_window_and_future(self):
        records = [{"payload": {"previous": "ask_summary", "action": "ask_risks", "session_id": str(uuid4()),
                                 "source_id": str(uuid4()), "observed_at": at.isoformat()}}
                   for at in (NOW - timedelta(days=31), NOW + timedelta(seconds=1))]
        self.assertEqual(learning.predictions(records, "ask_summary", NOW)["observations"], 0)

    def test_exact_context_changes_owner_prompt_permission_and_model(self):
        snapshot = learning.FrozenContext(conversation_id=uuid4(), prompt_version="v1", permission_revision="a" * 64,
                                         routing_revision="b" * 64, model_revision="sha256:" + "c" * 64, provider="local")
        tenant, owner = uuid4(), uuid4()
        original = learning.context_key(tenant, owner, snapshot, [], "what is 1?", "ask_summary", 512)
        self.assertNotEqual(original, learning.context_key(tenant, uuid4(), snapshot, [], "what is 1?", "ask_summary", 512))
        self.assertNotEqual(original, learning.context_key(tenant, owner, snapshot, [], "what is 2?", "ask_summary", 512))
        changed = snapshot.model_copy(update={"permission_revision": "d" * 64})
        self.assertNotEqual(original, learning.context_key(tenant, owner, changed, [], "what is 1?", "ask_summary", 512))
        changed = snapshot.model_copy(update={"model_revision": "sha256:" + "e" * 64})
        self.assertNotEqual(original, learning.context_key(tenant, owner, changed, [], "what is 1?", "ask_summary", 512))


class ExportTests(unittest.TestCase):
    def test_group_split_unions_transitive_sources(self):
        rows = [export_row(0, ["x"]), export_row(1, ["x", "y"]), export_row(2, ["y"]), export_row(3, ["z"])]
        groups = training.source_groups(rows)
        self.assertEqual(groups[rows[0]["id"]], groups[rows[2]["id"]])
        self.assertNotEqual(groups[rows[0]["id"]], groups[rows[3]["id"]])
        dataset = training.build_export(rows, uuid4(), uuid4(), 0.2, 10, "owner consent evidence")
        self.assertIs(training.validate_export(dataset), dataset)

    def test_same_conversation_and_normalized_prompt_never_split(self):
        rows = [export_row(0, conversation="shared"), export_row(1, conversation="shared"),
                export_row(2, prompt="  SAME PROMPT "), export_row(3, prompt="same   prompt")]
        groups = training.source_groups(rows)
        self.assertEqual(groups[rows[0]["id"]], groups[rows[1]["id"]])
        self.assertEqual(groups[rows[2]["id"]], groups[rows[3]["id"]])

    def test_one_source_group_cannot_be_presented_as_holdout(self):
        with self.assertRaises(ValueError):
            training.build_export([export_row(0, ["same"]), export_row(1, ["same"])],
                                  uuid4(), uuid4(), 0.2, 1, "consent evidence")

    def test_deterministic_split(self):
        rows = [export_row(i) for i in range(12)]
        tenant, owner = uuid4(), uuid4()
        a = training.build_export(rows, tenant, owner, 0.2, 10, "consent evidence")
        b = training.build_export(rows[::-1], tenant, owner, 0.2, 10, "consent evidence")
        self.assertEqual(a["train"], b["train"])
        self.assertEqual(a["holdout"], b["holdout"])

    def test_dataset_and_authority_tampering_is_detected(self):
        dataset = training.build_export([export_row(i) for i in range(5)], uuid4(), uuid4(), 0.2, 1, "consent evidence")
        modified = copy.deepcopy(dataset)
        modified["train"][0]["chosen"][0]["content"] = "tampered"
        with self.assertRaises(ValueError):
            training.validate_export(modified)
        modified = copy.deepcopy(dataset)
        modified["manifest"]["owner_id"] = str(uuid4())
        with self.assertRaises(ValueError):
            training.validate_export(modified)
        modified = copy.deepcopy(dataset)
        modified["authorization"]["owner_id"] = str(uuid4())
        with self.assertRaises(ValueError):
            training.validate_export(modified)

    def test_contradictory_preferences_require_adjudication(self):
        a, b = export_row(0, prompt="same"), export_row(1, prompt="same")
        b["chosen"], b["rejected"] = a["rejected"], a["chosen"]
        with self.assertRaisesRegex(ValueError, "contradictory"):
            training.build_export([a, b, export_row(2)], uuid4(), uuid4(), 0.2, 1, "consent evidence")

    def test_directory_hash_pins_content_and_rejects_pickle_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.json").write_text("{}")
            (root / "model.safetensors").write_bytes(b"not-real-weights-test-only")
            first = training.directory_digest(root, model=True)
            (root / "config.json").write_text('{"changed":true}')
            self.assertNotEqual(first, training.directory_digest(root, model=True))
            (root / "unsafe.bin").write_bytes(b"x")
            with self.assertRaises(ValueError):
                training.directory_digest(root, model=True)
            (root / "unsafe.bin").unlink()
            (root / "linked.json").symlink_to(root / "config.json")
            with self.assertRaises(ValueError):
                training.directory_digest(root, model=True)

    def test_config_requires_revision_and_local_model(self):
        with self.assertRaises(ValidationError):
            training.OfflineConfig(model_path="https://model", base_model_id="model", base_revision="main",
                                   base_tree_sha256="a" * 64, model_license_reference="reviewed license",
                                   operator_authorization_reference="approval evidence", authorized_dataset_sha256="b" * 64)

    def test_secure_json_does_not_overwrite_and_limits_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            training.secure_json(path, {"test": True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                training.secure_json(path, {"test": False})

    def test_steering_residual_norm_bound_and_invalid_inputs(self):
        for vector_norm, residual_norm, multiplier, cap in ((1000, 1, 3, 0.05), (1, 10, -3, 0.1), (0, 10, 1, 0.1)):
            scale = training.steering_scale(vector_norm, residual_norm, multiplier, cap)
            self.assertLessEqual(abs(scale) * vector_norm, cap * residual_norm + 1e-9)
        for arguments in ((1, 1, 4, 0.05), (math.inf, 1, 1, 0.05), (1, 1, 1, 0.6)):
            with self.assertRaises(ValueError):
                training.steering_scale(*arguments)

    def test_steering_rejects_final_normalized_layer_and_unknown_layout(self):
        blocks = [object(), object(), object()]
        model = SimpleNamespace(model=SimpleNamespace(layers=blocks))
        self.assertIs(training._decoder_layer(model, 2), blocks[1])
        with self.assertRaises(ValueError):
            training._decoder_layer(model, 3)
        with self.assertRaises(ValueError):
            training._decoder_layer(SimpleNamespace(), 1)

    def test_steering_rejects_wrong_owner_before_model_load(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            model = root / "base"
            model.mkdir()
            (model / "config.json").write_text("{}")
            (model / "model.safetensors").write_bytes(b"test-only-no-weights")
            dataset = training.build_export([export_row(i) for i in range(3)], uuid4(), uuid4(), 0.2, 1, "consent evidence")
            dataset_path = root / "data.json"
            dataset_path.write_text(json.dumps(dataset))
            config = training.OfflineConfig(
                model_path=model, base_model_id="test-only", base_revision="a" * 40,
                base_tree_sha256=training.directory_digest(model, model=True),
                model_license_reference="test only license", operator_authorization_reference="test only authorization",
                authorized_dataset_sha256=dataset["manifest"]["dataset_sha256"], device="cpu")
            vectors = root / "contrastive_vectors.safetensors"
            vectors.write_bytes(b"test-only-no-vectors")
            import hashlib
            digest = hashlib.sha256(vectors.read_bytes()).hexdigest()
            manifest = {"artifact_sha256": digest, "kind": "activation_steering", "state": "extracted_unqualified",
                        "scope": "owner", "method": "chosen_minus_rejected_last_token_mean", "layers": [1],
                        "base_tree_sha256": config.base_tree_sha256, "dataset_sha256": config.authorized_dataset_sha256,
                        "tenant_id": dataset["manifest"]["tenant_id"], "owner_id": str(uuid4())}
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "not bound"):
                training.evaluate_steering(dataset_path, config, root / "output", manifest_path, digest, 1)


class AsyncLearningTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ctx = Context()

    async def test_memory_is_owner_scoped_and_consent_required(self):
        self.ctx.consents.remove("memory")
        with self.assertRaises(PermissionError):
            await learning.perform(self.ctx, "memory.remember", {"text": "alpha"})
        self.ctx.consents.add("memory")
        result = await learning.perform(self.ctx, "memory.remember", {"text": "alpha"})
        other = Context(self.ctx.store.records)
        with self.assertRaises(ValueError):
            await other.store.get(UUID(result["memory_id"]))
        self.assertEqual((await learning.perform(other, "memory.recall", {"query": "alpha"}))["memories"], [])

    async def test_memory_recall_excludes_unrelated_embeddings(self):
        await learning.perform(self.ctx, "memory.remember", {"text": "alpha project"})
        await learning.perform(self.ctx, "memory.remember", {"text": "beta project"})
        result = await learning.perform(self.ctx, "memory.recall", {"query": "alpha"})
        self.assertEqual([x["text"] for x in result["memories"]], ["alpha project"])

    async def test_forget_after_revocation_invalidates_compression(self):
        first = await learning.perform(self.ctx, "memory.remember", {"text": "alpha first"})
        second = await learning.perform(self.ctx, "memory.remember", {"text": "alpha second"})
        combined = await learning.perform(self.ctx, "memory.compress", {"memory_ids": [first["memory_id"], second["memory_id"]]})
        self.ctx.consents.remove("memory")
        await learning.perform(self.ctx, "memory.forget", {"memory_id": first["memory_id"]})
        with self.assertRaises(ValueError):
            await self.ctx.store.get(UUID(combined["compression_id"]))

    async def test_preference_must_match_stored_prompt_and_response(self):
        source = await self.ctx.interaction()
        body = {"source_id": str(source), "prompt": "alpha prompt", "rejected": "first response",
                "chosen": "corrected response", "explicitly_submitted": True, "training_use_acknowledged": True}
        result = await learning.perform(self.ctx, "learning.preference", body)
        self.assertEqual(result["label"], "explicit_owner_preference")
        self.assertFalse(result["correctness_verified"])
        body["rejected"] = "fabricated original"
        with self.assertRaises(ValueError):
            await learning.perform(self.ctx, "learning.preference", body)

    async def test_implicit_signal_never_becomes_pair(self):
        source = await self.ctx.interaction()
        result = await learning.perform(self.ctx, "learning.behavior", {"source_id": str(source), "event": "response_copied"})
        self.assertFalse(result["training_pair"])
        self.assertFalse(result["gold_label"])
        self.assertEqual(await self.ctx.store.list("learning.preference"), [])

    async def test_correction_requires_exact_evidence_and_explicit_verification(self):
        source = await self.ctx.store.create("source.file", {"text": "Effective rate is 12 percent."}, parents=[])
        body = {"domain": "rates", "explanation": "Use the documented rate.", "when_all": ["rate"],
                "required": ["12 percent"], "evidence": [{"source_id": str(source), "quote": "Effective rate is 12 percent."}]}
        result = await learning.perform(self.ctx, "learning.correction", body)
        check = {"domain": "rates", "prompt": "What rate applies?", "draft": "10 percent"}
        self.assertEqual((await learning.perform(self.ctx, "learning.check_corrections", check))["findings"], [])
        await learning.perform(self.ctx, "learning.verify_correction", {
            "correction_id": result["correction_id"], "reviewed_sources": True,
            "confirms_rule": True, "note": "I checked the source and rule."})
        findings = await learning.perform(self.ctx, "learning.check_corrections", check)
        self.assertEqual(len(findings["findings"]), 1)
        self.assertFalse(findings["factual_correctness_guaranteed"])
        self.ctx.store.records[str(source)]["payload"]["text"] = "Effective rate is 10 percent."
        stale = await learning.perform(self.ctx, "learning.check_corrections", check)
        self.assertEqual(stale["findings"], [])
        self.assertEqual(stale["stale_rules_requiring_review"], [result["correction_id"]])
        body["evidence"][0]["quote"] = "Forged source quote."
        with self.assertRaises(ValueError):
            await learning.perform(self.ctx, "learning.correction", body)

    async def test_training_export_and_research_manifest_do_not_claim_training(self):
        ids = []
        for i in range(4):
            source = await self.ctx.interaction(f"question {i}", f"response {i}")
            preference = await learning.perform(self.ctx, "learning.preference", {
                "source_id": str(source), "prompt": f"question {i}", "rejected": f"response {i}",
                "chosen": f"edited {i}", "explicitly_submitted": True, "training_use_acknowledged": True})
            ids.append(preference["preference_id"])
        exported = await training.perform(self.ctx, "training.export", {
            "preference_ids": ids, "private_training_acknowledged": True,
            "data_authority_reference": "Owner consent reference 123"})
        self.assertEqual(exported["status"], "exported_not_trained")
        manifest = await training.perform(self.ctx, "training.manifest", {
            "dataset_id": exported["dataset_id"], "artifact_kind": "lora", "base_model_id": "local/model",
            "base_revision": "a" * 40, "base_tree_sha256": "b" * 64,
            "model_license_reference": "Approved license 123", "operator_authorization_reference": "Operator approval 456",
            "domain": "internal", "algorithm": "dpo"})
        self.assertFalse(manifest["artifact_exists"])
        self.assertFalse(manifest["activation_allowed"])
        self.assertEqual(set(manifest["required_gates"].values()), {"not_evaluated"})

    async def test_training_export_rechecks_source_availability(self):
        ids, source_ids = [], []
        for i in range(2):
            source = await self.ctx.interaction(f"q{i}", f"r{i}")
            source_ids.append(source)
            preference = await learning.perform(self.ctx, "learning.preference", {
                "source_id": str(source), "prompt": f"q{i}", "rejected": f"r{i}", "chosen": f"e{i}",
                "explicitly_submitted": True, "training_use_acknowledged": True})
            ids.append(preference["preference_id"])
        await self.ctx.store.erase(source_ids[0])
        with self.assertRaises(ValueError):
            await training.perform(self.ctx, "training.export", {
                "preference_ids": ids, "private_training_acknowledged": True,
                "data_authority_reference": "Explicit owner consent"})

    async def test_low_evidence_precompute_does_not_call_model(self):
        result = await learning.perform(self.ctx, "prediction.precompute", {
            "context": {"conversation_id": str(uuid4()), "prompt_version": "v1", "permission_revision": "a" * 64,
                        "routing_revision": "b" * 64, "model_revision": "sha256:" + "c" * 64, "provider": "local"},
            "predicted_prompt": "Show risks", "previous": "ask_summary", "predicted_action": "ask_risks"})
        self.assertFalse(result["computed"])
        self.assertEqual(result["reason"], "insufficient_prediction_evidence")

    async def test_precompute_local_exact_match_and_source_change_rejection(self):
        source = await self.ctx.interaction()
        for _ in range(20):
            await learning.perform(self.ctx, "prediction.observe", {
                "source_id": str(source), "previous": "ask_summary", "action": "ask_risks", "session_id": str(uuid4())})
        provider = SimpleNamespace(name="local", kind="local", tier=1, revision="sha256:" + "c" * 64)
        self.ctx.settings.providers = [provider]

        class TestRouter:
            async def complete(self, messages, tier, external, max_tokens, run):
                if external or run.pinned_provider != "local":
                    raise AssertionError("precompute attempted an unauthorized provider")
                run.finish_reason, run.provider, run.model = "stop", "local", "test-only"
                return "Test-only response"

        self.ctx.router = TestRouter()
        snapshot = {"conversation_id": str(uuid4()), "prompt_version": "v1", "permission_revision": "a" * 64,
                    "routing_revision": "b" * 64, "model_revision": provider.revision, "provider": "local",
                    "sources": [{"source_id": str(source), "sha256": learning.fingerprint((await self.ctx.store.get(source))["payload"])}]}
        computed = await learning.perform(self.ctx, "prediction.precompute", {
            "context": snapshot, "predicted_prompt": "Show risks", "previous": "ask_summary", "predicted_action": "ask_risks"})
        self.assertTrue(computed["computed"])
        body = {"precompute_id": computed["precompute_id"], "context": snapshot,
                "current_prompt": "Show risks", "action": "ask_risks"}
        self.assertTrue((await learning.perform(self.ctx, "prediction.eligible", body))["eligible"])
        body["current_prompt"] = "Show NO risks"
        self.assertIsNone((await learning.perform(self.ctx, "prediction.eligible", body))["response"])
        body["current_prompt"] = "Show risks"
        self.ctx.store.records[str(source)]["payload"]["response"] = "changed source"
        self.assertFalse((await learning.perform(self.ctx, "prediction.eligible", body))["eligible"])

    async def test_export_rehydrates_conditioning_locally(self):
        preference_ids = []
        for index in range(2):
            prompt, response = f"What does John {index} need?", f"John {index} needs a report."
            source = await self.ctx.interaction(prompt, response)
            stored = self.ctx.store.records[str(source)]["payload"]
            token = "[SKY_1234567890abcdef_PERSON_1]"
            stored["compiled"]["messages"][0]["content"] = f"What does {token} {index} need?"
            stored["pii"] = {token: "John"}
            preference = await learning.perform(self.ctx, "learning.preference", {
                "source_id": str(source), "prompt": prompt, "rejected": response,
                "chosen": f"John {index} needs a checked report.", "explicitly_submitted": True, "training_use_acknowledged": True})
            preference_ids.append(preference["preference_id"])
        result = await training.perform(self.ctx, "training.export", {
            "preference_ids": preference_ids, "private_training_acknowledged": True,
            "data_authority_reference": "Owner approval for private export"})
        dataset = (await self.ctx.store.get(result["dataset_id"]))["payload"]
        for row in dataset["train"] + dataset["holdout"]:
            self.assertIn("John", row["prompt"][0]["content"])
            self.assertNotIn("SKY_", row["prompt"][0]["content"])


if __name__ == "__main__":
    unittest.main()
