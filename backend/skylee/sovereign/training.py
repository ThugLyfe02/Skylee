"""Private preference exports and explicit offline model research entry points.

This module never uploads a dataset, trains in the API process, merges adapters,
or changes a serving model. Optional Transformers/TRL imports occur only inside
the offline commands. Declared manifests are not verified model artifacts.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import math
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, StrictBool, model_validator

from .learning import Context, Input, ancestors, canonical, fingerprint

SUPPORTED_TRL = "0.21.0"
RELEASE_GATES = (
    "independent_heldout_quality", "security_nonregression", "privacy_memorization_review",
    "license_and_data_authority_review", "runtime_model_identity", "latency_and_resource_budget",
    "independent_release_approval", "canary_and_rollback",
)


class Export(Input):
    preference_ids: list[UUID] = Field(min_length=2, max_length=256)
    holdout_fraction: float = Field(default=0.2, ge=0.1, le=0.5, allow_inf_nan=False)
    seed: int = Field(default=1729, ge=0, le=2**31 - 1)
    data_authority_reference: str = Field(min_length=8, max_length=1000)
    private_training_acknowledged: StrictBool

    @model_validator(mode="after")
    def explicit_export(self) -> Export:
        if not self.private_training_acknowledged:
            raise ValueError("private training export requires explicit acknowledgement")
        return self


class ResearchManifest(Input):
    dataset_id: UUID
    artifact_kind: Literal["lora", "activation_steering"]
    base_model_id: str = Field(min_length=1, max_length=160)
    base_revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    base_tree_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    model_license_reference: str = Field(min_length=8, max_length=1000)
    operator_authorization_reference: str = Field(min_length=8, max_length=1000)
    domain: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")
    algorithm: Literal["dpo", "orpo", "contrastive_hidden_state"]

    @model_validator(mode="after")
    def matching_algorithm(self) -> ResearchManifest:
        if (self.artifact_kind == "activation_steering") != (self.algorithm == "contrastive_hidden_state"):
            raise ValueError("artifact kind and research algorithm disagree")
        return self


OPERATIONS: dict[str, type[BaseModel]] = {
    "training.export": Export,
    "training.manifest": ResearchManifest,
}
CONSENTS: dict[str, str | None] = {name: "training" for name in OPERATIONS}


def normalize_prompt(text: str) -> str:
    return " ".join(text.casefold().split())


def source_groups(rows: list[dict]) -> dict[str, str]:
    """Union rows sharing a source ancestor, conversation or equivalent prompt.

    This is a connected-component split, not a random row split. It intentionally
    prefers a smaller effective sample count over provenance leakage.
    """
    if not rows or len(rows) > 256:
        raise ValueError("dataset requires 1..256 explicit preference records")
    identifiers = [str(x["id"]) for x in rows]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("duplicate preference record IDs")
    leaders = {identifier: identifier for identifier in identifiers}

    def find(identifier: str) -> str:
        while leaders[identifier] != identifier:
            leaders[identifier] = leaders[leaders[identifier]]
            identifier = leaders[identifier]
        return identifier

    seen: dict[str, str] = {}
    for row in rows:
        identifier = str(row["id"])
        if not row["lineage"]:
            raise ValueError("preference source lineage is required")
        tags = {"source:" + str(x) for x in row["lineage"]}
        tags.add("prompt:" + fingerprint(normalize_prompt(row["raw_prompt"])))
        if row.get("conversation_id"):
            tags.add("conversation:" + str(row["conversation_id"]))
        for tag in tags:
            if tag in seen:
                left, right = find(identifier), find(seen[tag])
                leaders[max(left, right)] = min(left, right)
            else:
                seen[tag] = identifier
    members: dict[str, list[str]] = {}
    for identifier in identifiers:
        members.setdefault(find(identifier), []).append(identifier)
    group_names = {leader: fingerprint(sorted(group)) for leader, group in members.items()}
    return {identifier: group_names[find(identifier)] for identifier in identifiers}


def build_export(rows: list[dict], tenant: UUID, owner: UUID, fraction: float,
                 seed: int, authority: str) -> dict:
    if not 0.1 <= fraction <= 0.5 or not 0 <= seed <= 2**31 - 1 or not authority.strip():
        raise ValueError("invalid export configuration")
    assignments = source_groups(rows)
    groups = sorted(set(assignments.values()), key=lambda group: fingerprint([seed, group]))
    if len(groups) < 2:
        raise ValueError("at least two disjoint source groups are required for heldout evaluation")
    count = min(len(groups) - 1, max(1, math.ceil(len(groups) * fraction)))
    holdout = set(groups[:count])
    train_rows, holdout_rows = [], []
    observed_pairs: set[str] = set()
    directions: set[tuple[str, str, str]] = set()
    for row in sorted(rows, key=lambda value: str(value["id"])):
        prompt = row["prompt"]
        if not prompt or len(prompt) > 32 or prompt[-1]["role"] != "user":
            raise ValueError("preference conditioning must end with the source user turn")
        prompt_digest = fingerprint(prompt)
        chosen_digest, rejected_digest = fingerprint(row["chosen"]), fingerprint(row["rejected"])
        direction = (prompt_digest, chosen_digest, rejected_digest)
        if (prompt_digest, rejected_digest, chosen_digest) in directions:
            raise ValueError("contradictory preference directions require human adjudication")
        directions.add(direction)
        pair_digest = fingerprint(direction)
        if pair_digest in observed_pairs:
            continue
        observed_pairs.add(pair_digest)
        item = {"id": str(row["id"]), "group": assignments[str(row["id"])],
                "prompt": prompt, "chosen": [{"role": "assistant", "content": row["chosen"]}],
                "rejected": [{"role": "assistant", "content": row["rejected"]}],
                "source_ids": sorted(row["lineage"]), "label": "explicit_owner_preference"}
        (holdout_rows if item["group"] in holdout else train_rows).append(item)
    if not train_rows or not holdout_rows:
        raise ValueError("deduplication left an empty train or heldout partition")
    authorization = {"tenant_id": str(tenant), "owner_id": str(owner), "scope": "owner",
                     "data_authority_reference": authority}
    value = {"format": "skylee.preference-dataset/v1", "authorization": authorization,
             "train": train_rows, "holdout": holdout_rows}
    value["manifest"] = {
        "tenant_id": str(tenant), "owner_id": str(owner), "scope": "owner",
        "dataset_sha256": fingerprint(value), "created_at": datetime.now(timezone.utc).isoformat(),
        "train_rows": len(train_rows), "holdout_rows": len(holdout_rows),
        "train_groups": sorted({x["group"] for x in train_rows}),
        "holdout_groups": sorted({x["group"] for x in holdout_rows}),
        "source_group_method": "transitive_ancestry_conversation_and_normalized_prompt_v1",
        "split_seed": seed, "requested_holdout_fraction": fraction,
        "data_authority_reference": authority, "consent_snapshot": "required_by_encrypted_parent_record",
        "labels": "explicit_owner_preference_not_correctness",
        "independent_release_holdout": False, "contains_private_data": True,
        "deployment_allowed": False,
    }
    if len(canonical(value)) > 10 * 1024**2:
        raise ValueError("preference export exceeds the 10 MiB private dataset budget")
    return value


def validate_export(value: dict) -> dict:
    if value.get("format") != "skylee.preference-dataset/v1":
        raise ValueError("unsupported preference export format")
    manifest = value["manifest"]
    body = {"format": value["format"], "authorization": value["authorization"],
            "train": value["train"], "holdout": value["holdout"]}
    if fingerprint(body) != manifest["dataset_sha256"]:
        raise ValueError("dataset digest mismatch")
    if value["authorization"]["scope"] != "owner" or any(
        manifest.get(key) != val for key, val in value["authorization"].items()
    ):
        raise ValueError("dataset authority manifest mismatch")
    train_groups = {x["group"] for x in value["train"]}
    holdout_groups = {x["group"] for x in value["holdout"]}
    if not train_groups or not holdout_groups or train_groups & holdout_groups:
        raise ValueError("invalid or overlapping source groups")
    if len(value["train"]) + len(value["holdout"]) > 256:
        raise ValueError("preference export exceeds row limit")
    all_ids: set[str] = set()
    for partition in ("train", "holdout"):
        for row in value[partition]:
            if row["label"] != "explicit_owner_preference" or not row["source_ids"]:
                raise ValueError("training requires explicit provenance-backed labels")
            if row["id"] in all_ids:
                raise ValueError("duplicate preference across partitions")
            all_ids.add(row["id"])
            for key in ("prompt", "chosen", "rejected"):
                messages = row[key]
                if not isinstance(messages, list) or not 1 <= len(messages) <= 32:
                    raise ValueError("invalid conversational preference format")
                for message in messages:
                    if set(message) != {"role", "content"} or message["role"] not in {"user", "system", "assistant"}:
                        raise ValueError("invalid training message")
                    if not isinstance(message["content"], str) or not 1 <= len(message["content"]) <= 64000:
                        raise ValueError("invalid training message size")
    # Recheck provenance and prompt overlap independently of caller-supplied groups.
    left_sources = {source for row in value["train"] for source in row["source_ids"]}
    right_sources = {source for row in value["holdout"] for source in row["source_ids"]}
    left_prompts = {fingerprint(row["prompt"]) for row in value["train"]}
    right_prompts = {fingerprint(row["prompt"]) for row in value["holdout"]}
    if left_sources & right_sources or left_prompts & right_prompts:
        raise ValueError("source or prompt leakage across partitions")
    return value


async def perform(ctx: Context, operation: str, payload: dict) -> dict:
    if operation not in OPERATIONS:
        raise ValueError("unknown training operation")
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("training")
    if isinstance(request, Export):
        identifiers = list(dict.fromkeys(request.preference_ids))
        rows = []
        for identifier in identifiers:
            record = await ctx.store.get(identifier, kind="learning.preference")
            preference = record["payload"]
            if preference["label"] != "explicit_owner_preference" or not preference["training_use_acknowledged"]:
                raise ValueError("only explicitly submitted owner preferences are exportable")
            source = await ctx.store.get(UUID(preference["source_id"]), kind="source.interaction")
            original = source["payload"]
            compiled = original.get("compiled")
            if isinstance(compiled, dict) and compiled.get("messages"):
                prompt = compiled["messages"]
                # Restore source PII locally so input and owner-edited output use the same vocabulary.
                mapping = original.get("pii", {})
                if mapping:
                    from ..pii import Rehydrator
                    prompt = [{"role": m["role"], "content": Rehydrator(mapping).feed(m["content"], final=True)} for m in prompt]
                if len(prompt) > 32 or sum(len(m.get("content", "")) for m in prompt) > 128000:
                    raise ValueError("source conditioning exceeds private export limits")
            else:
                raw = original.get("request", {})
                if raw.get("file_ids") or raw.get("parent_interaction_id"):
                    raise ValueError("context-dependent preference requires the original compiled context")
                prompt = [{"role": "user", "content": preference["prompt"]}]
            rows.append({"id": str(identifier), "raw_prompt": preference["prompt"],
                         "prompt": prompt, "chosen": preference["chosen"], "rejected": preference["rejected"],
                         "lineage": await ancestors(ctx, [UUID(preference["source_id"])]),
                         "conversation_id": source.get("metadata", {}).get("conversation_id")
                         or original.get("request", {}).get("conversation_id")})
        value = build_export(rows, ctx.tenant, ctx.owner, request.holdout_fraction,
                             request.seed, request.data_authority_reference)
        validate_export(value)
        identifier = await ctx.store.create("training.dataset", value, parents=identifiers,
                                             metadata={"scope": "owner", "train_rows": len(value["train"]),
                                                       "holdout_rows": len(value["holdout"])})
        return {"dataset_id": str(identifier), "manifest": value["manifest"],
                "status": "exported_not_trained", "training_entrypoint": "scripts/train_preferences.py"}
    if isinstance(request, ResearchManifest):
        dataset = await ctx.store.get(request.dataset_id, kind="training.dataset")
        validate_export(dataset["payload"])
        manifest = {**request.model_dump(mode="json"), "scope": "owner", "state": "research_plan",
                    "dataset_sha256": dataset["payload"]["manifest"]["dataset_sha256"],
                    "artifact_exists": False, "base_identity_verified": False, "activation_allowed": False,
                    "required_gates": {gate: "not_evaluated" for gate in RELEASE_GATES}}
        identifier = await ctx.store.create("training.research_manifest", manifest, parents=[request.dataset_id],
                                             metadata={"artifact_kind": request.artifact_kind, "state": "research_plan"})
        return {"manifest_id": str(identifier), **manifest}
    raise ValueError("unhandled training operation")


class OfflineConfig(Input):
    model_path: Path
    base_model_id: str = Field(min_length=1, max_length=160)
    base_revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    base_tree_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    model_license_reference: str = Field(min_length=8, max_length=1000)
    operator_authorization_reference: str = Field(min_length=8, max_length=1000)
    authorized_dataset_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    algorithm: Literal["dpo", "orpo"] = "dpo"
    max_steps: int = Field(default=100, ge=1, le=10000)
    max_length: int = Field(default=2048, ge=128, le=8192)
    max_prompt_length: int = Field(default=1024, ge=64, le=4096)
    batch_size: int = Field(default=1, ge=1, le=8)
    gradient_accumulation_steps: int = Field(default=8, ge=1, le=64)
    learning_rate: float = Field(default=5e-6, gt=0, le=1e-3, allow_inf_nan=False)
    beta: float = Field(default=0.1, gt=0, le=2, allow_inf_nan=False)
    lora_rank: int = Field(default=16, ge=2, le=64)
    lora_alpha: int = Field(default=32, ge=1, le=256)
    lora_dropout: float = Field(default=0.05, ge=0, le=0.5, allow_inf_nan=False)
    target_modules: list[str] = Field(default_factory=lambda: ["q_proj", "v_proj"], min_length=1, max_length=16)
    device: Literal["cpu", "cuda"] = "cuda"
    seed: int = Field(default=1729, ge=0, le=2**31 - 1)

    @model_validator(mode="after")
    def bounded_local_training(self) -> OfflineConfig:
        if not self.model_path.is_absolute():
            raise ValueError("model_path must be an absolute local directory")
        if self.max_prompt_length >= self.max_length:
            raise ValueError("max_prompt_length must leave completion capacity")
        if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,100}", x) for x in self.target_modules):
            raise ValueError("LoRA target modules must be literal module names")
        return self


def directory_digest(root: Path, *, model: bool = False) -> str:
    """Hash file names, sizes and contents. Reject symlinks and unsafe weights."""
    if not root.is_dir() or root.is_symlink():
        raise ValueError("artifact root must be a real local directory")
    files = sorted(root.rglob("*"))
    if len(files) > 8192:
        raise ValueError("artifact contains too many entries")
    entries = []
    total = 0
    for path in files:
        if path.is_symlink():
            raise ValueError("artifact files must be materialized, not symlinked")
        if not path.is_file():
            continue
        if model and path.suffix.lower() in {".pt", ".pth", ".pkl", ".pickle", ".bin"}:
            raise ValueError("only safetensors model weights are permitted")
        size = path.stat().st_size
        total += size
        if total > 128 * 1024**3:
            raise ValueError("artifact exceeds 128 GiB verification bound")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(4 * 1024**2), b""):
                digest.update(chunk)
        entries.append([path.relative_to(root).as_posix(), size, digest.hexdigest()])
    if model and (not (root / "config.json").is_file() or not list(root.glob("*.safetensors"))):
        raise ValueError("model requires config.json and safetensors weights")
    if not entries:
        raise ValueError("empty artifact")
    return fingerprint(entries)


def offline_environment() -> None:
    os.environ.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1",
                       "HF_HUB_DISABLE_TELEMETRY": "1", "WANDB_DISABLED": "true",
                       "TOKENIZERS_PARALLELISM": "false"})


def secure_json(path: Path, value: Any) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(canonical(value) + b"\n")


def read_export(path: Path) -> dict:
    if path.stat().st_size > 64 * 1024**2:
        raise ValueError("dataset file exceeds 64 MiB")
    value = json.loads(path.read_text())
    # A downloaded encrypted-store record may wrap the authorized payload.
    if "payload" in value:
        value = value["payload"]
    return validate_export(value)


def preflight(dataset_path: Path, config: OfflineConfig, output: Path) -> dict:
    value = read_export(dataset_path)
    if value["manifest"]["dataset_sha256"] != config.authorized_dataset_sha256:
        raise ValueError("operator authorization does not cover this dataset digest")
    if directory_digest(config.model_path, model=True) != config.base_tree_sha256:
        raise ValueError("local base model does not match the pinned artifact digest")
    resolved_model, resolved_output = config.model_path.resolve(), output.resolve()
    if resolved_output == resolved_model or resolved_model in resolved_output.parents or resolved_output in resolved_model.parents:
        raise ValueError("output must be outside the read-only model tree")
    if output.exists():
        raise ValueError("output directory must not already exist")
    return value


def tokenized_rows(dataset: dict, tokenizer: Any, config: OfflineConfig) -> dict[str, list[dict]]:
    """Fail on long examples; silently truncated labels are not a valid dataset."""
    if not getattr(tokenizer, "chat_template", None):
        raise ValueError("base tokenizer must provide an approved chat template")
    result: dict[str, list[dict]] = {}
    for partition in ("train", "holdout"):
        result[partition] = []
        for row in dataset[partition]:
            prompt_length = len(tokenizer.apply_chat_template(row["prompt"], tokenize=True, add_generation_prompt=True))
            if prompt_length > config.max_prompt_length:
                raise ValueError("preference prompt exceeds token budget; curate a shorter example")
            for key in ("chosen", "rejected"):
                length = len(tokenizer.apply_chat_template(row["prompt"] + row[key], tokenize=True))
                if length + 4 > config.max_length:
                    raise ValueError("preference completion exceeds token budget; truncation refused")
            result[partition].append({key: row[key] for key in ("prompt", "chosen", "rejected")})
    return result


def package_versions() -> dict[str, str]:
    return {name: importlib.metadata.version(name) for name in
            ("torch", "transformers", "trl", "peft", "datasets", "accelerate", "safetensors")}


def train_preferences(dataset_path: Path, config: OfflineConfig, output: Path) -> dict:
    """Train a real local LoRA with TRL; output remains explicitly unqualified.

    Run in a separate GPU worker with denied egress and an encrypted output
    volume. No API/job entry calls this function automatically.
    """
    dataset = preflight(dataset_path, config, output)
    offline_environment()
    versions = package_versions()
    if versions["trl"] != SUPPORTED_TRL:
        raise ValueError(f"offline adapter requires reviewed trl=={SUPPORTED_TRL}")
    import torch
    from datasets import Dataset, disable_caching
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed
    from trl import DPOConfig, DPOTrainer, ORPOConfig, ORPOTrainer

    disable_caching()
    set_seed(config.seed)
    if config.device == "cuda" and not torch.cuda.is_available():
        raise ValueError("requested CUDA training device is unavailable")
    use_bfloat = config.device == "cuda" and torch.cuda.is_bf16_supported()
    tokenizer = AutoTokenizer.from_pretrained(str(config.model_path), local_files_only=True, trust_remote_code=False)
    if tokenizer.pad_token_id is None:
        if tokenizer.eos_token_id is None:
            raise ValueError("tokenizer requires a padding or EOS token")
        tokenizer.pad_token = tokenizer.eos_token
    data = tokenized_rows(dataset, tokenizer, config)
    model = AutoModelForCausalLM.from_pretrained(
        str(config.model_path), local_files_only=True, trust_remote_code=False,
        use_safetensors=True, torch_dtype=torch.bfloat16 if use_bfloat else torch.float32)
    model.config.use_cache = False
    output.mkdir(parents=True, mode=0o700)
    lora = LoraConfig(r=config.lora_rank, lora_alpha=config.lora_alpha, lora_dropout=config.lora_dropout,
                      target_modules=config.target_modules, bias="none", task_type="CAUSAL_LM")
    config_class, trainer_class = ((DPOConfig, DPOTrainer) if config.algorithm == "dpo" else (ORPOConfig, ORPOTrainer))
    arguments = config_class(
        output_dir=str(output / "checkpoints"), max_steps=config.max_steps,
        max_length=config.max_length, max_prompt_length=config.max_prompt_length,
        per_device_train_batch_size=config.batch_size, per_device_eval_batch_size=config.batch_size,
        gradient_accumulation_steps=config.gradient_accumulation_steps,
        learning_rate=config.learning_rate, beta=config.beta, seed=config.seed, data_seed=config.seed,
        bf16=use_bfloat, fp16=False, use_cpu=config.device == "cpu", gradient_checkpointing=True,
        report_to=[], push_to_hub=False, logging_strategy="no", save_strategy="no",
        eval_strategy="no", disable_tqdm=True, dataloader_num_workers=0,
        generate_during_eval=False)
    trainer = trainer_class(model=model, args=arguments, processing_class=tokenizer,
                            train_dataset=Dataset.from_list(data["train"]),
                            eval_dataset=Dataset.from_list(data["holdout"]), peft_config=lora)
    training = trainer.train()
    metrics = trainer.evaluate()
    if any(isinstance(v, (int, float)) and not math.isfinite(v) for v in metrics.values()):
        raise ValueError("nonfinite heldout training metric; adapter is not eligible for registration")
    adapter_dir = output / "adapter"
    trainer.save_model(str(adapter_dir))
    tokenizer.save_pretrained(str(adapter_dir))
    if not (adapter_dir / "adapter_model.safetensors").is_file():
        raise ValueError("trainer did not produce a safetensors LoRA adapter")
    artifact_sha = directory_digest(adapter_dir)
    manifest = {
        "format": "skylee.research-artifact/v1", "kind": "lora", "state": "trained_unqualified",
        "scope": "owner", "owner_id": dataset["manifest"]["owner_id"],
        "tenant_id": dataset["manifest"]["tenant_id"], "artifact_tree_sha256": artifact_sha,
        "base_model_id": config.base_model_id, "base_revision": config.base_revision,
        "base_tree_sha256": config.base_tree_sha256, "base_revision_is_operator_attested": True,
        "dataset_sha256": dataset["manifest"]["dataset_sha256"],
        "data_authority_reference": dataset["manifest"]["data_authority_reference"],
        "model_license_reference": config.model_license_reference,
        "operator_authorization_reference": config.operator_authorization_reference,
        "algorithm": config.algorithm, "training_config": config.model_dump(mode="json"),
        "package_versions": versions, "observed_steps": int(training.global_step),
        "heldout_preference_loss_metrics": {k: float(v) for k, v in metrics.items() if isinstance(v, (float, int))},
        "required_gates": {gate: "not_evaluated" for gate in RELEASE_GATES},
        "quality_improvement_proven": False, "activation_allowed": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "deletion": "Offline copies and adapter weights require separate revocation and removal; erasure is not unlearning.",
    }
    secure_json(output / "manifest.json", manifest)
    return manifest


def extract_contrastive_vectors(dataset_path: Path, config: OfflineConfig, output: Path,
                                layers: list[int], max_pairs: int = 32) -> dict:
    """Actual local contrastive hidden-state extraction; never a claim of SAE features.

    A vector is computed from mean chosen-minus-rejected final-token hidden
    states. Its behavioral effect, privacy properties and causal interpretation
    remain unverified. No online model hooks are installed by this function.
    """
    if not layers or len(layers) > 8 or len(set(layers)) != len(layers) or any(x < 1 or x > 128 for x in layers):
        raise ValueError("provide 1..8 distinct transformer hidden-state layers")
    if not 2 <= max_pairs <= 128:
        raise ValueError("activation extraction requires 2..128 training pairs")
    dataset = preflight(dataset_path, config, output)
    offline_environment()
    import torch
    from safetensors.torch import save_file
    from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed

    set_seed(config.seed)
    if config.device == "cuda" and not torch.cuda.is_available():
        raise ValueError("requested CUDA device is unavailable")
    tokenizer = AutoTokenizer.from_pretrained(str(config.model_path), local_files_only=True, trust_remote_code=False)
    tokenized_rows(dataset, tokenizer, config)
    selected = dataset["train"][:max_pairs]
    if len(selected) < 2:
        raise ValueError("at least two train pairs are needed; heldout data is never used for steering extraction")
    model = AutoModelForCausalLM.from_pretrained(
        str(config.model_path), local_files_only=True, trust_remote_code=False,
        use_safetensors=True, torch_dtype=torch.float32).to(config.device)
    model.eval()
    accumulators: dict[int, Any] = {}
    with torch.inference_mode():
        for row in selected:
            contrast = {}
            for key in ("chosen", "rejected"):
                inputs = tokenizer.apply_chat_template(row["prompt"] + row[key], tokenize=True, return_tensors="pt")
                inputs = inputs.to(config.device)
                result = model(input_ids=inputs, attention_mask=torch.ones_like(inputs),
                               output_hidden_states=True, use_cache=False)
                if any(layer >= len(result.hidden_states) for layer in layers):
                    raise ValueError("requested hidden-state layer is absent from this model")
                contrast[key] = {layer: result.hidden_states[layer][0, -1, :].float().cpu() for layer in layers}
                del result
            for layer in layers:
                delta = contrast["chosen"][layer] - contrast["rejected"][layer]
                accumulators[layer] = accumulators.get(layer, torch.zeros_like(delta)) + delta
    vectors = {f"hidden_state_{layer}": (value / len(selected)).contiguous() for layer, value in accumulators.items()}
    if any(not torch.isfinite(value).all().item() for value in vectors.values()):
        raise ValueError("nonfinite activation vector")
    output.mkdir(parents=True, mode=0o700)
    vector_path = output / "contrastive_vectors.safetensors"
    save_file(vectors, str(vector_path), metadata={"method": "chosen_minus_rejected_last_token_mean", "scope": "owner"})
    os.chmod(vector_path, 0o600)
    manifest = {
        "format": "skylee.research-artifact/v1", "kind": "activation_steering", "state": "extracted_unqualified",
        "scope": "owner", "owner_id": dataset["manifest"]["owner_id"], "tenant_id": dataset["manifest"]["tenant_id"],
        "artifact_sha256": hashlib.sha256(vector_path.read_bytes()).hexdigest(),
        "base_model_id": config.base_model_id, "base_revision": config.base_revision,
        "base_tree_sha256": config.base_tree_sha256, "base_revision_is_operator_attested": True,
        "dataset_sha256": dataset["manifest"]["dataset_sha256"], "pairs": len(selected),
        "layers": layers, "method": "chosen_minus_rejected_last_token_mean", "sae_features": False,
        "hidden_state_indexing": "Transformers output_hidden_states; embedding output is index zero",
        "model_license_reference": config.model_license_reference,
        "operator_authorization_reference": config.operator_authorization_reference,
        "behavioral_effect_verified": False, "anonymization_claimed": False, "activation_allowed": False,
        "required_gates": {gate: "not_evaluated" for gate in RELEASE_GATES},
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    secure_json(output / "manifest.json", manifest)
    return manifest


def steering_scale(vector_norm: float, residual_norm: float, multiplier: float, cap: float) -> float:
    """Scalar version of the hook's norm bound, also used for invariant tests."""
    if any(not math.isfinite(x) for x in (vector_norm, residual_norm, multiplier, cap)):
        raise ValueError("steering inputs must be finite")
    if vector_norm < 0 or residual_norm < 0 or not -3 <= multiplier <= 3 or not 0 < cap <= 0.5:
        raise ValueError("steering bounds exceeded")
    if vector_norm == 0 or residual_norm == 0:
        return 0.0
    return math.copysign(min(abs(multiplier), cap * residual_norm / vector_norm), multiplier)


def _decoder_layer(model: Any, layer: int) -> Any:
    """Map an intermediate hidden-state index to an audited decoder block shape."""
    candidates = (
        getattr(getattr(model, "model", None), "layers", None),
        getattr(getattr(model, "transformer", None), "h", None),
        getattr(getattr(model, "gpt_neox", None), "layers", None),
        getattr(getattr(getattr(model, "model", None), "decoder", None), "layers", None),
    )
    blocks = next((value for value in candidates if value is not None), None)
    if blocks is None or not 1 <= layer < len(blocks):
        # The last hidden-state output commonly includes final normalization;
        # its vector is not interchangeable with the final block's raw residual.
        raise ValueError("steering evaluation supports intermediate decoder layers only")
    return blocks[layer - 1]


def evaluate_steering(dataset_path: Path, config: OfflineConfig, output: Path,
                      manifest_path: Path, artifact_sha256: str, layer: int,
                      multiplier: float = 1.0, norm_cap: float = 0.05,
                      max_cases: int = 16, max_new_tokens: int = 256) -> dict:
    """Paired, greedy local evaluation with one bounded activation intervention.

    The report is observational: different text is not evidence of improvement.
    No holdout text is used to derive or fit the vector. An independently held
    release corpus and reviewer remain necessary after exploratory evaluation.
    """
    steering_scale(1, 1, multiplier, norm_cap)
    if not 1 <= max_cases <= 64 or not 16 <= max_new_tokens <= 512:
        raise ValueError("steering evaluation bounds exceeded")
    if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
        raise ValueError("operator must pin the exact vector artifact SHA-256")
    dataset = preflight(dataset_path, config, output)
    if manifest_path.is_symlink() or manifest_path.stat().st_size > 128000:
        raise ValueError("invalid vector manifest")
    manifest = json.loads(manifest_path.read_text())
    vector_path = manifest_path.parent / "contrastive_vectors.safetensors"
    if vector_path.is_symlink() or vector_path.stat().st_size > 8 * 1024**2:
        raise ValueError("invalid vector artifact")
    actual_digest = hashlib.sha256(vector_path.read_bytes()).hexdigest()
    if actual_digest != artifact_sha256 or actual_digest != manifest.get("artifact_sha256"):
        raise ValueError("steering vector digest mismatch")
    expected = {"kind": "activation_steering", "state": "extracted_unqualified", "scope": "owner",
                "method": "chosen_minus_rejected_last_token_mean", "base_tree_sha256": config.base_tree_sha256,
                "dataset_sha256": config.authorized_dataset_sha256,
                "tenant_id": dataset["manifest"]["tenant_id"], "owner_id": dataset["manifest"]["owner_id"]}
    if any(manifest.get(key) != value for key, value in expected.items()) or layer not in manifest.get("layers", []):
        raise ValueError("steering artifact is not bound to this owner, model, dataset and layer")
    offline_environment()
    import torch
    from safetensors.torch import load_file
    from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed

    if config.device == "cuda" and not torch.cuda.is_available():
        raise ValueError("requested CUDA evaluation device is unavailable")
    set_seed(config.seed)
    tokenizer = AutoTokenizer.from_pretrained(str(config.model_path), local_files_only=True, trust_remote_code=False)
    tokenized_rows(dataset, tokenizer, config)
    model = AutoModelForCausalLM.from_pretrained(
        str(config.model_path), local_files_only=True, trust_remote_code=False,
        use_safetensors=True, torch_dtype=torch.float32).to(config.device)
    model.eval()
    block = _decoder_layer(model, layer)
    vector = load_file(str(vector_path), device="cpu").get(f"hidden_state_{layer}")
    if vector is None or vector.ndim != 1 or vector.numel() > 65536 or not torch.isfinite(vector).all().item():
        raise ValueError("invalid finite one-dimensional steering vector")
    selected = dataset["holdout"][:max_cases]
    observations: list[dict] = []
    maximum_ratio = 0.0
    hook_calls = 0

    def intervene(module: Any, inputs: Any, result: Any) -> Any:
        nonlocal maximum_ratio, hook_calls
        hidden = result[0] if isinstance(result, tuple) else result
        if not isinstance(hidden, torch.Tensor) or hidden.ndim != 3 or hidden.shape[-1] != vector.numel():
            raise ValueError("decoder output does not match the verified vector dimension")
        last = hidden[:, -1, :]
        delta = vector.to(device=last.device, dtype=last.dtype) * multiplier
        residual_norm = torch.linalg.vector_norm(last.float(), dim=-1, keepdim=True)
        delta_norm = torch.linalg.vector_norm(delta.float())
        scale = torch.minimum(torch.ones_like(residual_norm), norm_cap * residual_norm / delta_norm.clamp_min(1e-12))
        addition = delta.unsqueeze(0) * scale.to(last.dtype)
        ratio = torch.linalg.vector_norm(addition.float(), dim=-1, keepdim=True) / residual_norm.clamp_min(1e-12)
        observed = float(ratio.max().item())
        if not math.isfinite(observed) or observed > norm_cap + 1e-5:
            raise ValueError("activation norm bound violated")
        maximum_ratio = max(maximum_ratio, observed)
        hook_calls += 1
        updated = hidden.clone()
        updated[:, -1, :] = last + addition
        return (updated,) + result[1:] if isinstance(result, tuple) else updated

    def generate(prompt: list[dict], steered: bool) -> tuple[str, float]:
        encoded = tokenizer.apply_chat_template(prompt, tokenize=True, add_generation_prompt=True,
                                                 return_tensors="pt").to(config.device)
        if encoded.shape[-1] + max_new_tokens > config.max_length:
            raise ValueError("evaluation request exceeds configured model context budget")
        hook = block.register_forward_hook(intervene) if steered else None
        started = time.perf_counter()
        try:
            with torch.inference_mode():
                result = model.generate(input_ids=encoded, attention_mask=torch.ones_like(encoded),
                                        max_new_tokens=max_new_tokens, do_sample=False, use_cache=True,
                                        pad_token_id=(tokenizer.pad_token_id if tokenizer.pad_token_id is not None
                                                      else tokenizer.eos_token_id))
            answer = tokenizer.decode(result[0, encoded.shape[-1]:].cpu(), skip_special_tokens=True)
            return answer, (time.perf_counter() - started) * 1000
        finally:
            if hook is not None:
                hook.remove()

    for index, row in enumerate(selected):
        # Counterbalance call order so startup effects are not assigned to one arm.
        arms = ("baseline", "steered") if index % 2 == 0 else ("steered", "baseline")
        pair: dict[str, Any] = {"case_id": row["id"], "group": row["group"], "order": list(arms)}
        for arm in arms:
            answer, latency = generate(row["prompt"], steered=arm == "steered")
            pair[arm] = {"response": answer, "response_sha256": fingerprint(answer), "latency_ms": latency}
        pair["output_changed"] = pair["baseline"]["response"] != pair["steered"]["response"]
        observations.append(pair)
    output.mkdir(parents=True, mode=0o700)
    secure_json(output / "paired_outputs.json", observations)
    report = {
        "format": "skylee.steering-evaluation/v1", "state": "paired_research_evaluation",
        "tenant_id": dataset["manifest"]["tenant_id"], "owner_id": dataset["manifest"]["owner_id"],
        "base_tree_sha256": config.base_tree_sha256, "dataset_sha256": config.authorized_dataset_sha256,
        "vector_artifact_sha256": artifact_sha256, "layer": layer, "multiplier": multiplier,
        "norm_cap": norm_cap, "observed_max_norm_ratio": maximum_ratio, "hook_calls": hook_calls,
        "evaluated_cases": len(observations), "output_changed_cases": sum(x["output_changed"] for x in observations),
        "generation": "paired_greedy_counterbalanced_order", "max_new_tokens": max_new_tokens,
        "intervention": "last_position_of_selected_decoder_block_per_forward_pass",
        "paired_outputs_sha256": fingerprint(observations), "activation_allowed": False,
        "quality_improvement_proven": False, "required_gates": {gate: "not_evaluated" for gate in RELEASE_GATES},
        "note": "Exploratory holdout responses require independent review; text changes do not measure better reasoning.",
    }
    secure_json(output / "manifest.json", report)
    return report
