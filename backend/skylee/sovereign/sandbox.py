"""Client contract for the separately operated, mTLS-only gVisor broker.

The API/worker deliberately contains no local subprocess execution fallback.
AST fingerprints identify candidates; they do not make Python safe to execute.
"""
from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import ssl
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from pydantic import Field, model_validator

from .formal import StrictModel


MAX_SOURCE_BYTES = 128 * 1024
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$")
DIGEST = r"^[0-9a-f]{64}$"


class SandboxUnavailable(RuntimeError):
    pass


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def safe_path(name: str) -> str:
    path = PurePosixPath(name)
    if (not name or len(name) > 200 or path.is_absolute() or str(path) != name
            or len(path.parts) > 8 or any(not NAME.fullmatch(part) or part in {".", ".."} for part in path.parts)):
        raise ValueError("Artifact names must be bounded, normalized relative POSIX paths")
    return name


def decode_file(value: str, maximum: int = MAX_INPUT_BYTES) -> bytes:
    if len(value) > ((maximum + 2) // 3) * 4:
        raise ValueError("Encoded file exceeds limit")
    try:
        content = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("Files must contain valid standard base64") from exc
    if len(content) > maximum:
        raise ValueError("Decoded file exceeds limit")
    return content


def fingerprint(source: str, *, allow_empty: bool = False) -> dict:
    raw = source.encode("utf-8")
    if (not raw and not allow_empty) or len(raw) > MAX_SOURCE_BYTES or "\x00" in source:
        raise ValueError("Python source is empty, contains NUL, or exceeds 128 KiB")
    try:
        tree = ast.parse(source, mode="exec")
        stack = [(tree, 1)]
        count = 0
        while stack:
            node, depth = stack.pop()
            count += 1
            if count > 20000 or depth > 100:
                raise ValueError("Python AST exceeds node/depth limits")
            stack.extend((item, depth + 1) for item in ast.iter_child_nodes(node))
        structural = ast.dump(tree, annotate_fields=True, include_attributes=False)
    except (SyntaxError, RecursionError, MemoryError) as exc:
        raise ValueError("Invalid or excessively complex Python source") from exc
    return {"sha256": hashlib.sha256(raw).hexdigest(),
            "ast_sha256": hashlib.sha256(structural.encode()).hexdigest(),
            "ast_nodes": count, "purpose": "deduplication_only"}


class SandboxLimits(StrictModel):
    wall_seconds: int = Field(default=15, ge=1, le=60)
    memory_mb: int = Field(default=256, ge=64, le=512)
    cpu_millis: int = Field(default=1000, ge=100, le=1000)
    pids: int = Field(default=32, ge=8, le=64)
    output_bytes: int = Field(default=131072, ge=1024, le=262144)
    artifact_bytes: int = Field(default=1048576, ge=1024, le=4194304)
    artifact_count: int = Field(default=16, ge=1, le=64)


class SandboxRequest(StrictModel):
    request_id: UUID = Field(default_factory=uuid4)
    program: str = Field(min_length=1, max_length=MAX_SOURCE_BYTES)
    inputs: dict[str, str] = Field(default_factory=dict, max_length=64)
    tests: dict[str, str] = Field(default_factory=dict, max_length=8)
    limits: SandboxLimits = Field(default_factory=SandboxLimits)

    @model_validator(mode="after")
    def bounded(self):
        fingerprint(self.program)
        total = 0
        for name, encoded in self.inputs.items():
            safe_path(name)
            total += len(decode_file(encoded))
        for name, source in self.tests.items():
            safe_path(name)
            if "/" in name or not name.startswith("test_") or not name.endswith(".py"):
                raise ValueError("Tests must be test_*.py files at the test directory root")
            fingerprint(source)
            total += len(source.encode())
        if total > MAX_INPUT_BYTES:
            raise ValueError("Combined input/test payload exceeds 4 MiB")
        return self

    def manifest(self) -> dict:
        return {"request_id": str(self.request_id), "program": fingerprint(self.program),
                "inputs": {k: hashlib.sha256(decode_file(v)).hexdigest() for k, v in sorted(self.inputs.items())},
                "tests": {k: hashlib.sha256(v.encode()).hexdigest() for k, v in sorted(self.tests.items())},
                "limits": self.limits.model_dump()}


class SandboxArtifact(StrictModel):
    path: str
    content_base64: str = Field(max_length=5592416)
    sha256: str = Field(pattern=DIGEST)
    bytes: int = Field(ge=0, le=4194304)


class SandboxResponse(StrictModel):
    request_id: UUID
    request_sha256: str = Field(pattern=DIGEST)
    runtime: Literal["gvisor-runsc"]
    runtime_sha256: str = Field(pattern=DIGEST)
    image: str = Field(pattern=r"^[^\s]+@sha256:[0-9a-f]{64}$", max_length=256)
    status: Literal["completed", "failed", "timeout", "output_limit", "artifact_limit"]
    exit_code: int | None = Field(default=None, ge=-255, le=255)
    test_exit_code: int | None = Field(default=None, ge=-255, le=255)
    stdout: str = Field(default="", max_length=262144)
    stderr: str = Field(default="", max_length=262144)
    output_truncated: bool = False
    artifacts: list[SandboxArtifact] = Field(default_factory=list, max_length=64)
    elapsed_ms: int = Field(ge=0, le=180000)


def validate_response(request: SandboxRequest, value: object) -> SandboxResponse:
    response = SandboxResponse.model_validate(value)
    if response.request_id != request.request_id or response.request_sha256 != digest(request.manifest()):
        raise ValueError("Sandbox response is not bound to this exact request")
    if response.status == "completed" and (response.exit_code != 0 or
            (request.tests and response.test_exit_code != 0) or response.output_truncated):
        raise ValueError("Sandbox reported success without a successful bounded run")
    total, names = 0, set()
    for artifact in response.artifacts:
        name = safe_path(artifact.path)
        if name in names:
            raise ValueError("Sandbox returned duplicate artifact names")
        names.add(name)
        raw = decode_file(artifact.content_base64, request.limits.artifact_bytes)
        if len(raw) != artifact.bytes or hashlib.sha256(raw).hexdigest() != artifact.sha256:
            raise ValueError("Artifact digest or byte count mismatch")
        total += len(raw)
    if total > request.limits.artifact_bytes or len(names) > request.limits.artifact_count:
        raise ValueError("Returned artifacts exceed requested bounds")
    if len(response.stdout.encode()) + len(response.stderr.encode()) > request.limits.output_bytes * 3:
        # Invalid UTF-8 replacement may expand a bounded captured byte stream.
        raise ValueError("Sandbox text output exceeds requested bounds")
    if response.status != "completed" and response.artifacts:
        raise ValueError("Failed executions must not publish artifacts")
    return response


async def execute(request: SandboxRequest) -> dict:
    endpoint = os.getenv("SKYLEE_SANDBOX_ENDPOINT", "")
    ca = os.getenv("SKYLEE_SANDBOX_CA", "")
    certificate = os.getenv("SKYLEE_SANDBOX_CLIENT_CERT", "")
    key = os.getenv("SKYLEE_SANDBOX_CLIENT_KEY", "")
    expected_image = os.getenv("SKYLEE_SANDBOX_IMAGE", "")
    expected_runtime = os.getenv("SKYLEE_RUNSC_SHA256", "")
    parsed = urlsplit(endpoint)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in {"", "/"}
            or not all(Path(x).is_file() for x in (ca, certificate, key))
            or not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", expected_image)
            or not re.fullmatch(DIGEST, expected_runtime)):
        raise SandboxUnavailable("Configure the mTLS sandbox broker, CA/client identity, image and runsc digests")
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    timeout = httpx.Timeout(request.limits.wall_seconds + 30, connect=5)
    try:
        async with asyncio.timeout(request.limits.wall_seconds + 30), httpx.AsyncClient(verify=context, timeout=timeout, follow_redirects=False,
                                    trust_env=False) as client:
            async with client.stream("POST", endpoint.rstrip("/") + "/execute",
                                     json=request.model_dump(mode="json")) as reply:
                if reply.status_code != 200:
                    raise SandboxUnavailable(f"Isolated broker rejected the execution ({reply.status_code})")
                body = bytearray()
                async for chunk in reply.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise SandboxUnavailable("Broker response exceeded the byte limit")
    except (httpx.HTTPError, ssl.SSLError, TimeoutError) as exc:
        raise SandboxUnavailable("Isolated broker unavailable; host execution is prohibited") from exc
    result = validate_response(request, json.loads(body))
    if result.image != expected_image or result.runtime_sha256 != expected_runtime:
        raise SandboxUnavailable("Broker runtime/image identity differs from the approved deployment")
    return result.model_dump(mode="json")
