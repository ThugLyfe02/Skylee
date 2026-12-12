"""A narrow, deterministic OpenAPI compiler and operator-enrolled GET executor.

An API description supplies types, never authority. Only an independently
enrolled, owner-bound policy can supply a destination or credential reference.
Generated TypeScript is a client artifact, not code evaluated by this service.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import math
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..db import scoped
from .research import PinnedHTTPSConnection, normalize_url, verified_addresses

VERSION = "v4-openapi-readonly-1"
MAX_SPEC_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_CONTRACT_BYTES = 2 * 1024 * 1024
MAX_PARAMETERS_BYTES = 16 * 1024
IDENT = r"^[A-Za-z][A-Za-z0-9_]{0,63}$"
DIGEST = r"^[0-9a-f]{64}$"
_SECRET_NAME = re.compile(r"(?:token|password|passwd|secret|authorization|api[_-]?key|credential|cookie)", re.I)
_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="skylee-connector")
_SLOTS = threading.BoundedSemaphore(4)


class ConnectorError(ValueError):
    """Sanitized policy/protocol error, with no remote body or secret values."""


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def strict_json(raw: bytes, maximum: int) -> Any:
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= maximum:
        raise ConnectorError("JSON byte limit exceeded")
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ConnectorError("Duplicate JSON member")
            result[key] = value
        return result
    def bad_constant(_):
        raise ConnectorError("Non-finite JSON number")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=bad_constant)
    except (UnicodeError, RecursionError, ValueError):
        raise ConnectorError("Invalid or excessive JSON document") from None
    stack, count = [(result, 0)], 0
    while stack:
        value, depth = stack.pop()
        count += 1
        if count > 30000 or depth > 32:
            raise ConnectorError("JSON structure exceeds bounds")
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise ConnectorError("Non-finite JSON number")
    return result


def safe_path_template(value: str, *, prefix: bool = False) -> str:
    if prefix and value == "":
        return value
    if (not value.startswith("/") or value.startswith("//") or len(value) > 1024
            or any(c in value for c in ("%", "\\", "?", "#"))
            or any(ord(c) < 33 or ord(c) > 126 for c in value)
            or any(part in (".", "..") for part in value.split("/"))):
        raise ConnectorError("Unnormalized connector path")
    for part in value.split("/")[1:]:
        if not part and value != "/":
            raise ConnectorError("Empty connector path segment")
        if not re.fullmatch(r"[A-Za-z0-9._~-]*|\{[A-Za-z][A-Za-z0-9_]{0,63}\}", part):
            raise ConnectorError("Unsupported path template")
    if prefix and ("{" in value or value.endswith("/")):
        raise ConnectorError("Base path must contain fixed nonempty segments")
    return value


class EnrolledOperation(Request):
    operation_id: str = Field(pattern=IDENT)
    method: Literal["GET"] = "GET"
    path: str
    read_only_attested: Literal[True]

    @model_validator(mode="before")
    @classmethod
    def explicit_boolean(cls, value):
        if isinstance(value, dict) and value.get("read_only_attested") is not True:
            raise ConnectorError("Read-only enrollment requires an explicit boolean attestation")
        return value

    @model_validator(mode="after")
    def path_is_safe(self):
        safe_path_template(self.path)
        return self


class ConnectorPolicy(Request):
    connector_id: str = Field(pattern=IDENT)
    tenant_id: UUID
    owner_id: UUID
    origin: str = Field(max_length=300)
    base_path: str = Field(default="", max_length=300)
    spec_sha256: str = Field(pattern=DIGEST)
    approval_sha256: str = Field(pattern=DIGEST)
    expires: datetime
    operations: list[EnrolledOperation] = Field(min_length=1, max_length=32)
    auth_mode: Literal["none", "bearer", "api_key"] = "none"
    secret_ref: str | None = Field(default=None, pattern=r"^SKYLEE_CONNECTOR_SECRET_[A-Z0-9_]{1,64}$")
    auth_header: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
    max_response_bytes: int = Field(default=262144, ge=1024, le=MAX_RESPONSE_BYTES)
    timeout_seconds: int = Field(default=15, ge=1, le=30)

    @model_validator(mode="after")
    def bound(self):
        normalized = normalize_url(self.origin)
        parsed = urlsplit(normalized)
        if parsed.path != "/" or parsed.query or self.origin != "https://" + parsed.hostname:
            raise ConnectorError("Origin must be an exact public HTTPS authority without a path or port")
        safe_path_template(self.base_path, prefix=True)
        if self.expires.tzinfo is None:
            raise ConnectorError("Connector approval requires timezone-aware expiry")
        if len({x.operation_id for x in self.operations}) != len(self.operations):
            raise ConnectorError("Duplicate enrolled operation")
        if len({x.path for x in self.operations}) != len(self.operations):
            raise ConnectorError("Duplicate enrolled GET path")
        if self.auth_mode == "none":
            if self.secret_ref is not None or self.auth_header is not None:
                raise ConnectorError("Unauthenticated policy cannot contain credential fields")
        elif not self.secret_ref:
            raise ConnectorError("Authenticated policy requires a dedicated secret reference")
        if self.auth_mode == "bearer" and self.auth_header not in (None, "Authorization"):
            raise ConnectorError("Bearer credentials use Authorization only")
        if self.auth_mode == "api_key" and (not self.auth_header or self.auth_header.lower() in {
                "host", "cookie", "connection", "content-length", "transfer-encoding", "accept",
                "accept-encoding", "proxy-authorization", "user-agent", "te", "trailer", "upgrade"}):
            raise ConnectorError("API key policy requires a dedicated safe request header")
        return self

    def active(self, tenant: UUID, owner: UUID) -> None:
        if self.tenant_id != tenant or self.owner_id != owner or self.expires <= datetime.now(timezone.utc):
            raise PermissionError("Connector is unavailable to this owner or its approval expired")

    def fingerprint(self) -> str:
        return digest(self.model_dump(mode="json"))


def policies(settings) -> list[ConnectorPolicy]:
    configured = getattr(settings, "connector_policies", None)
    if configured is None:
        configured = os.environ.get("SKYLEE_CONNECTORS_JSON", "[]")
    if isinstance(configured, str):
        configured = strict_json(configured.encode(), 256 * 1024)
    if not isinstance(configured, list) or len(configured) > 64:
        raise ConnectorError("Connector policy registry exceeds bounds")
    result = [x if isinstance(x, ConnectorPolicy) else ConnectorPolicy.model_validate(x) for x in configured]
    if len({x.connector_id for x in result}) != len(result):
        raise ConnectorError("Duplicate connector policy identifier")
    return result


def enrolled(ctx, identifier: str) -> ConnectorPolicy:
    found = next((p for p in policies(ctx.settings) if p.connector_id == identifier), None)
    if found is None:
        raise PermissionError("Connector is not operator enrolled")
    found.active(ctx.tenant, ctx.owner)
    # Store encryption and publication may wait after the transport returns.
    # Carry this approval through the authoritative DB-clock publication fence.
    ctx.require_valid_until(found.expires)
    return found


class CompileRequest(Request):
    spec_file_id: UUID
    connector_id: str = Field(pattern=IDENT)


class Parameters(Request):
    path: dict[str, Any] = Field(default_factory=dict, max_length=32)
    query: dict[str, Any] = Field(default_factory=dict, max_length=32)

    @model_validator(mode="after")
    def bounded(self):
        if len(canonical(self.model_dump())) > MAX_PARAMETERS_BYTES:
            raise ConnectorError("Connector parameters exceed the byte limit")
        return self


class InvokeRequest(Request):
    connector_record_id: UUID
    operation_id: str = Field(pattern=IDENT)
    parameters: Parameters = Field(default_factory=Parameters)


OPERATIONS = {"connector.compile": CompileRequest, "connector.validate": InvokeRequest,
              "connector.execute": InvokeRequest}
CONSENTS = {"connector.execute": "artifact_execution"}


class SchemaCompiler:
    """Closed JSON types; unsupported validation semantics are rejected."""
    def __init__(self, document: dict, version: str):
        self.document, self.version, self.nodes = document, version, 0

    def resolve(self, value: Any, stack: tuple[str, ...] = ()) -> dict:
        if not isinstance(value, dict):
            raise ConnectorError("Expected an OpenAPI object")
        if "$ref" not in value:
            return value
        reference = value["$ref"]
        if (not isinstance(reference, str) or not reference.startswith("#/components/")
                or set(value) - {"$ref", "description", "summary"} or reference in stack or len(stack) >= 16):
            raise ConnectorError("Only acyclic local component references are accepted")
        target: Any = self.document
        for part in reference[2:].split("/"):
            if re.search(r"~(?![01])", part):
                raise ConnectorError("Invalid local JSON pointer")
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                raise ConnectorError("Unresolved local component reference")
            target = target[part]
        return self.resolve(target, (*stack, reference))

    def compile(self, original: Any, depth: int = 0, refs: tuple[str, ...] = ()) -> dict:
        self.nodes += 1
        if self.nodes > 1200 or depth > 16:
            raise ConnectorError("Schema expansion exceeds bounds")
        if isinstance(original, dict) and "$ref" in original:
            ref = original["$ref"]
            if ref in refs:
                raise ConnectorError("Recursive schema references are not supported")
            refs = (*refs, ref)
        value = self.resolve(original)
        annotations = {"title", "description", "example", "examples", "deprecated", "readOnly", "writeOnly", "default", "xml", "externalDocs"}
        accepted = {"type", "nullable", "enum", "const", "properties", "required", "additionalProperties",
                    "items", "minItems", "maxItems", "minLength", "maxLength", "minimum", "maximum",
                    "exclusiveMinimum", "exclusiveMaximum", "format"}
        if any(k not in accepted | annotations and not k.startswith("x-") for k in value):
            raise ConnectorError("Unsupported schema validation keyword")
        kind = value.get("type")
        nullable = value.get("nullable", False)
        if type(nullable) is not bool or (nullable and not self.version.startswith("3.0.")):
            raise ConnectorError("Use the version-appropriate nullable schema")
        if isinstance(kind, list):
            if (not self.version.startswith("3.1.") or len(kind) != 2 or "null" not in kind
                    or not all(isinstance(x, str) for x in kind) or len(set(kind)) != 2):
                raise ConnectorError("Only a single type plus null is supported")
            kind, nullable = next(x for x in kind if x != "null"), True
        if not isinstance(kind, str) or kind not in {"object", "array", "string", "integer", "number", "boolean", "null"}:
            raise ConnectorError("Schema must declare a supported explicit JSON type")
        result: dict[str, Any] = {"type": kind}
        if nullable:
            result["nullable"] = True
        for field in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            if field not in value:
                continue
            bound = value[field]
            if kind not in {"number", "integer"}:
                raise ConnectorError("Numeric bound on a nonnumeric schema")
            if field.startswith("exclusive") and self.version.startswith("3.0."):
                if type(bound) is not bool:
                    raise ConnectorError("OpenAPI 3.0 exclusive bound must be boolean")
                other = "minimum" if field == "exclusiveMinimum" else "maximum"
                if bound:
                    if other not in value:
                        raise ConnectorError("Exclusive bound lacks its numeric endpoint")
                    result[field] = value[other]
            elif type(bound) not in (int, float) or abs(bound) > 1e308 or (type(bound) is float and not math.isfinite(bound)):
                raise ConnectorError("Invalid numeric bound")
            else:
                result[field] = bound
        if kind == "object":
            properties = value.get("properties", {})
            required = value.get("required", [])
            if (not isinstance(properties, dict) or len(properties) > 100 or
                    not isinstance(required, list) or any(not isinstance(x, str) for x in required) or
                    len(required) != len(set(required)) or set(required) - set(properties)):
                raise ConnectorError("Invalid closed object schema")
            if value.get("additionalProperties", False) is not False:
                raise ConnectorError("Free-form or additional object properties are unsupported")
            if any(len(k) > 128 or any(ord(c) < 32 for c in k) for k in properties):
                raise ConnectorError("Invalid schema property name")
            result.update(properties={k: self.compile(v, depth + 1, refs) for k, v in sorted(properties.items())},
                          required=sorted(required), additionalProperties=False)
        if kind == "array":
            result["items"] = self.compile(value.get("items"), depth + 1, refs)
        for lower, upper, default in (("minLength", "maxLength", 65536), ("minItems", "maxItems", 1000)):
            applicable = kind == ("string" if lower == "minLength" else "array")
            if not applicable and (lower in value or upper in value):
                raise ConnectorError("Length bound on an incompatible schema")
            if applicable:
                low, high = value.get(lower, 0), value.get(upper, default)
                if type(low) is not int or type(high) is not int or not 0 <= low <= high:
                    raise ConnectorError("Invalid schema length bounds")
                result.update({lower: low, upper: min(high, default)})
                if low > result[upper]:
                    raise ConnectorError("Schema minimum exceeds runtime bounds")
        if "format" in value:
            fmt = value["format"]
            permitted = {"string": {"uuid", "date", "date-time"}, "integer": {"int32", "int64"},
                         "number": {"float", "double"}}
            if not isinstance(fmt, str) or fmt not in permitted.get(kind, set()):
                raise ConnectorError("Unsupported schema format")
            result["format"] = fmt
        if "const" in value:
            if not self.version.startswith("3.1.") or "enum" in value:
                raise ConnectorError("Unsupported const declaration")
            result["enum"] = [value["const"]]
        elif "enum" in value:
            choices = value["enum"]
            if not isinstance(choices, list) or not 1 <= len(choices) <= 100:
                raise ConnectorError("Invalid schema enum")
            result["enum"] = choices
        if "enum" in result:
            if kind in {"object", "array"}:
                raise ConnectorError("Only scalar enums are supported")
            without_enum = {k: v for k, v in result.items() if k != "enum"}
            for option in result["enum"]:
                validate_value(without_enum, option)
        return result


def validate_value(schema: dict, value: Any, depth: int = 0) -> None:
    if depth > 20:
        raise ConnectorError("Value nesting exceeds the contract limit")
    if value is None and schema.get("nullable"):
        if "enum" in schema and None not in schema["enum"]:
            raise ConnectorError("Null is outside the declared enum")
        return
    kind = schema["type"]
    expected = {"object": dict, "array": list, "string": str, "integer": int,
                "number": (int, float), "boolean": bool, "null": type(None)}[kind]
    if (kind == "number" and type(value) not in (int, float)) or (kind != "number" and type(value) is not expected):
        raise ConnectorError("Value does not have its exact declared JSON type")
    if kind in {"integer", "number"}:
        if (type(value) is int and abs(value) > 2**53 - 1) or (type(value) is float and not math.isfinite(value)):
            raise ConnectorError("Number exceeds interoperable JSON bounds")
        if schema.get("format") == "int32" and not -(2**31) <= value < 2**31:
            raise ConnectorError("Integer exceeds int32 range")
        for key, bad in (("minimum", lambda x: value < x), ("maximum", lambda x: value > x),
                         ("exclusiveMinimum", lambda x: value <= x), ("exclusiveMaximum", lambda x: value >= x)):
            if key in schema and bad(schema[key]):
                raise ConnectorError("Number violates the compiled bounds")
    if kind == "string":
        if not schema["minLength"] <= len(value) <= schema["maxLength"] or any(ord(c) < 32 for c in value):
            raise ConnectorError("String violates length or control-character bounds")
        fmt = schema.get("format")
        try:
            if fmt == "uuid" and str(UUID(value)) != value:
                raise ValueError()
            if fmt == "date" and date.fromisoformat(value).isoformat() != value:
                raise ValueError()
            if fmt == "date-time" and ("T" not in value or datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is None):
                raise ValueError()
        except (ValueError, OverflowError):
            raise ConnectorError("String violates its declared format") from None
    if kind == "object":
        if set(value) - set(schema["properties"]) or set(schema["required"]) - set(value):
            raise ConnectorError("Object contains unknown or missing properties")
        for key, child in value.items():
            validate_value(schema["properties"][key], child, depth + 1)
    if kind == "array":
        if not schema["minItems"] <= len(value) <= schema["maxItems"]:
            raise ConnectorError("Array violates the compiled bounds")
        for child in value:
            validate_value(schema["items"], child, depth + 1)
    if "enum" in schema and canonical(value) not in {canonical(x) for x in schema["enum"]}:
        raise ConnectorError("Value is outside the declared enum")


def typescript_type(schema: dict) -> str:
    if "enum" in schema:
        result = " | ".join(json.dumps(x, ensure_ascii=True, allow_nan=False) for x in schema["enum"])
    elif schema["type"] == "object":
        result = "{ " + "; ".join(json.dumps(k) + ("" if k in schema["required"] else "?") + ": " +
                                    typescript_type(v) for k, v in schema["properties"].items()) + " }"
    elif schema["type"] == "array":
        result = "Array<" + typescript_type(schema["items"]) + ">"
    else:
        result = {"string": "string", "integer": "number", "number": "number", "boolean": "boolean", "null": "null"}[schema["type"]]
    return "(" + result + " | null)" if schema.get("nullable") else result


def client_artifact(operations: dict[str, dict], contract_sha256: str) -> str:
    rows = ["// Generated by Skylee. Runtime validation and authorization remain on the gateway.",
            "// Contract SHA-256: " + contract_sha256,
            "export type Transport = (request: { connector_record_id: string; operation_id: string; parameters: unknown }) => Promise<unknown>;"]
    for name, operation in operations.items():
        rows.append("export type " + name + "Input = " + typescript_type(operation["parameters_schema"]) + ";")
        rows.append("export type " + name + "Output = " + " | ".join(typescript_type(x) for x in operation["responses"].values()) + ";")
    rows.append("export function createConnector(recordId: string, transport: Transport) { return {")
    for name in operations:
        rows.append("  " + json.dumps(name) + ": async (parameters: " + name + "Input): Promise<" + name +
                    "Output> => await transport({connector_record_id: recordId, operation_id: " + json.dumps(name) +
                    ", parameters}) as " + name + "Output,")
    rows.append("}; }")
    return "\n".join(rows) + "\n"


def compile_openapi(raw: bytes, policy: ConnectorPolicy) -> dict:
    if hashlib.sha256(raw).hexdigest() != policy.spec_sha256:
        raise ConnectorError("Specification digest is not operator approved")
    document = strict_json(raw, MAX_SPEC_BYTES)
    if not isinstance(document, dict) or not isinstance(document.get("openapi"), str) or not re.fullmatch(r"3\.[01]\.\d+", document["openapi"]):
        raise ConnectorError("Only JSON OpenAPI 3.0.x and 3.1.x descriptions are supported")
    paths = document.get("paths")
    if not isinstance(paths, dict) or len(paths) > 1000:
        raise ConnectorError("Missing or excessive OpenAPI paths")
    compiler, output = SchemaCompiler(document, document["openapi"]), {}
    for allowed in sorted(policy.operations, key=lambda x: x.operation_id):
        item = compiler.resolve(paths.get(allowed.path))
        operation = compiler.resolve(item.get("get"))
        if operation.get("operationId") != allowed.operation_id:
            raise ConnectorError("Enrolled operation identity differs from the specification")
        if operation.get("requestBody") is not None or operation.get("callbacks"):
            raise ConnectorError("GET bodies and callback operations are unsupported")
        # GET is merely a method. The operator's independently reviewed assertion
        # above, exact spec digest, owner and expiry supply the read-only admission.
        parameters = {}
        for source in (item.get("parameters", []), operation.get("parameters", [])):
            if not isinstance(source, list) or len(source) > 32:
                raise ConnectorError("Invalid parameter list")
            seen = set()
            for original in source:
                parameter = compiler.resolve(original)
                name, location = parameter.get("name"), parameter.get("in")
                if (not isinstance(name, str) or not re.fullmatch(IDENT, name) or _SECRET_NAME.search(name)
                        or not isinstance(location, str) or location not in {"path", "query"} or (location, name) in seen):
                    raise ConnectorError("Only distinct noncredential path/query parameters are supported")
                seen.add((location, name))
                if (parameter.get("allowReserved", False) is not False or parameter.get("allowEmptyValue", False) is not False
                        or parameter.get("content") is not None or parameter.get("style", "simple" if location == "path" else "form") != ("simple" if location == "path" else "form")):
                    raise ConnectorError("Unsupported parameter serialization")
                required = parameter.get("required", False)
                if type(required) is not bool or (location == "path" and not required):
                    raise ConnectorError("Path parameters must be required")
                schema = compiler.compile(parameter.get("schema"))
                if schema["type"] not in {"string", "integer", "number", "boolean"} or schema.get("nullable"):
                    raise ConnectorError("Only nonnullable scalar request parameters are supported")
                parameters[(location, name)] = {"schema": schema, "required": required}
        names = set(re.findall(r"\{([^{}]+)\}", allowed.path))
        if names != {name for location, name in parameters if location == "path"}:
            raise ConnectorError("Path template and parameters differ")
        grouped = {}
        for location in ("path", "query"):
            grouped[location] = {"type": "object", "properties": {name: value["schema"] for (loc, name), value in sorted(parameters.items()) if loc == location},
                                 "required": sorted(name for (loc, name), value in parameters.items() if loc == location and value["required"]),
                                 "additionalProperties": False}
        responses, defined = {}, operation.get("responses")
        if not isinstance(defined, dict) or not 1 <= len(defined) <= 32:
            raise ConnectorError("Operation requires explicit response schemas")
        for status, response in sorted(defined.items()):
            if not re.fullmatch(r"2[0-9][0-9]", status):
                continue
            response = compiler.resolve(response)
            content = response.get("content", {})
            if status == "204" and not content:
                responses[status] = {"type": "null"}
            elif not isinstance(content, dict) or set(content) != {"application/json"}:
                raise ConnectorError("Successful responses must declare only application/json")
            else:
                responses[status] = compiler.compile(content["application/json"].get("schema"))
        if not responses:
            raise ConnectorError("At least one explicit successful response is required")
        output[allowed.operation_id] = {"method": "GET", "path": allowed.path,
            "parameters_schema": {"type": "object", "properties": grouped, "required": ["path", "query"], "additionalProperties": False},
            "responses": responses}
    contract = {"version": VERSION, "spec_sha256": policy.spec_sha256, "connector_id": policy.connector_id,
                "policy_fingerprint": policy.fingerprint(), "openapi_version": document["openapi"], "operations": output}
    sha = digest(contract)
    result = {**contract, "contract_sha256": sha, "client_filename": "connector.ts", "client_source": client_artifact(output, sha),
              "spec_authority_used": False, "read_only_basis": "operator_attestation_not_inferred_from_GET",
              "external_execution_performed": False, "trust": "untrusted_api_description"}
    if len(canonical(result)) > MAX_CONTRACT_BYTES:
        raise ConnectorError("Compiled contract exceeds bounds")
    return result


def prepare_request(contract: dict, policy: ConnectorPolicy, operation_id: str, parameters: Parameters) -> dict:
    if contract.get("version") != VERSION or contract.get("policy_fingerprint") != policy.fingerprint():
        raise ConnectorError("Connector policy changed; recompile the contract")
    operations = contract.get("operations", {})
    if operation_id not in operations:
        raise ConnectorError("Operation is not in the compiled enrollment")
    operation = operations[operation_id]
    values = parameters.model_dump()
    validate_value(operation["parameters_schema"], values)
    path = operation["path"]
    for key, value in values["path"].items():
        text = str(value).lower() if type(value) is bool else str(value)
        if (not text or len(text) > 256 or any(c in text for c in "/\\%?#") or text in {".", ".."}
                or any(ord(c) < 33 for c in text)):
            raise ConnectorError("Unsafe path parameter")
        path = path.replace("{" + key + "}", quote(text, safe=""))
    query = urlencode([(key, str(value).lower() if type(value) is bool else str(value)) for key, value in sorted(values["query"].items())], quote_via=quote)
    target = policy.base_path + path + ("?" + query if query else "")
    if len(target) > 8192:
        raise ConnectorError("Compiled request target exceeds bounds")
    return {"method": "GET", "target": target, "operation_id": operation_id,
            "request_sha256": digest({"policy": policy.fingerprint(), "operation": operation_id, "parameters": values})}


def validate_response(contract: dict, operation_id: str, status: int, raw: bytes, content_type: str) -> Any:
    schemas = contract["operations"][operation_id]["responses"]
    if str(status) not in schemas:
        raise ConnectorError("Undeclared HTTP status; retries and redirects are disabled")
    if status == 204:
        if raw:
            raise ConnectorError("Unexpected body in a no-content response")
        value = None
    else:
        if content_type.partition(";")[0].strip().lower() != "application/json":
            raise ConnectorError("Unexpected connector response MIME type")
        value = strict_json(raw, MAX_RESPONSE_BYTES)
    validate_value(schemas[str(status)], value)
    return value


def _fetch(policy: ConnectorPolicy, prepared: dict, contract: dict, cancelled: threading.Event, holder: dict) -> dict:
    """One fixed destination, one attempt, no proxy, redirect, cookie jar or code."""
    deadline = min(time.monotonic() + policy.timeout_seconds,
                   time.monotonic() + max(0, policy.expires.timestamp() - time.time()))
    connection = None
    timer = None
    secret = None
    try:
        host = urlsplit(policy.origin).hostname
        addresses = verified_addresses(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
        if cancelled.is_set() or time.monotonic() >= deadline:
            raise ConnectorError("Connector deadline expired before transmission")
        connection = PinnedHTTPSConnection(host, *addresses[0], timeout=deadline - time.monotonic())
        holder["connection"] = connection
        timer = threading.Timer(max(.001, deadline - time.monotonic()), connection.abort)
        timer.daemon = True
        timer.start()
        headers = {"Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close",
                   "User-Agent": "Skylee-ReadonlyConnector/4.0"}
        if policy.secret_ref:
            secret = os.environ.get(policy.secret_ref, "")
            if not 8 <= len(secret) <= 8192 or any(ord(c) < 33 or ord(c) > 126 for c in secret):
                raise ConnectorError("Dedicated connector secret is unavailable or invalid")
            headers["Authorization" if policy.auth_mode == "bearer" else policy.auth_header] = ("Bearer " if policy.auth_mode == "bearer" else "") + secret
        if cancelled.is_set() or time.monotonic() >= deadline:
            raise ConnectorError("Connector was cancelled before transmission")
        connection.request("GET", prepared["target"], headers=headers)
        response = connection.getresponse()
        if str(response.status) not in contract["operations"][prepared["operation_id"]]["responses"]:
            raise ConnectorError("Undeclared HTTP status; retries and redirects are disabled")
        if sum(len(k) + len(v) for k, v in response.getheaders()) > 32768:
            raise ConnectorError("Response headers exceed the limit")
        if response.getheader("Content-Encoding", "identity").strip().lower() not in {"identity", ""}:
            raise ConnectorError("Compressed connector responses are disabled")
        lengths = response.headers.get_all("Content-Length", [])
        if len(lengths) > 1 or (lengths and (not lengths[0].isdecimal() or int(lengths[0]) > policy.max_response_bytes)):
            raise ConnectorError("Response length is invalid or exceeds policy")
        body = bytearray()
        while True:
            if cancelled.is_set() or time.monotonic() >= deadline:
                raise ConnectorError("Connector deadline exceeded")
            if connection.sock:
                connection.sock.settimeout(max(.001, deadline - time.monotonic()))
            chunk = response.read1(min(65536, policy.max_response_bytes + 1 - len(body)))
            if not chunk:
                break
            body.extend(chunk)
            if len(body) > policy.max_response_bytes:
                raise ConnectorError("Response exceeds byte limit")
        if lengths and len(body) != int(lengths[0]):
            raise ConnectorError("Truncated connector response")
        raw = bytes(body)
        value = validate_response(contract, prepared["operation_id"], response.status, raw, response.getheader("Content-Type", ""))
        # A credential-reflecting endpoint must not turn an ephemeral secret into
        # a durable result. No response headers, errors or cookie values are saved.
        if secret and (secret.encode() in raw or secret.encode() in canonical(value) or
                       json.dumps(secret, ensure_ascii=True)[1:-1].encode() in canonical(value)):
            raise ConnectorError("Connector reflected its credential; result discarded")
        return {"status": response.status, "data": value, "response_bytes": len(raw),
                "response_sha256": hashlib.sha256(raw).hexdigest(), "resolved_ip": addresses[0][1],
                "request_sha256": prepared["request_sha256"], "attempts": 1,
                "transport": "dns_validated_numeric_ip_tls_original_hostname", "trust": "untrusted_connector_response"}
    except (OSError, ValueError, TimeoutError, http.client.HTTPException) as error:
        if isinstance(error, ConnectorError):
            raise
        raise ConnectorError("Connector transport or protocol failed") from None
    finally:
        secret = None
        if timer is not None:
            timer.cancel()
        if connection is not None:
            connection.abort()
            connection.close()


async def execute_request(policy: ConnectorPolicy, prepared: dict, contract: dict) -> dict:
    if not _SLOTS.acquire(blocking=False):
        raise ConnectorError("Connector worker capacity unavailable")
    cancelled, holder = threading.Event(), {}
    try:
        future = asyncio.get_running_loop().run_in_executor(_POOL, _fetch, policy, prepared, contract, cancelled, holder)
    except BaseException:
        _SLOTS.release()
        raise
    def completed(result):
        _SLOTS.release()
        if not result.cancelled():
            result.exception()
    future.add_done_callback(completed)
    try:
        return await asyncio.wait_for(asyncio.shield(future), policy.timeout_seconds + 1)
    finally:
        cancelled.set()
        if holder.get("connection"):
            holder["connection"].abort()


async def _fence(ctx):
    async with scoped(ctx.pool, ctx.tenant) as db:
        await ctx.fence(db)


async def _spec(ctx, file_id: UUID, expected: str) -> bytes:
    descriptor = await ctx.store.describe(file_id, kind="source.file")
    metadata = descriptor["metadata"]
    if metadata.get("mime_type") not in {"application/json", "application/openapi+json", "text/plain"}:
        raise ConnectorError("OpenAPI compilation requires an uploaded JSON specification")
    if not 1 <= metadata.get("size_bytes", 0) <= MAX_SPEC_BYTES or metadata.get("sha256") != expected:
        raise ConnectorError("Specification metadata does not match the approved bounds and digest")
    raw = await ctx.file_bytes(file_id)
    if len(raw) != metadata["size_bytes"] or hashlib.sha256(raw).hexdigest() != expected:
        raise ConnectorError("Specification changed during authorized read")
    return raw


async def perform(ctx, operation: str, payload: dict) -> dict:
    if operation not in OPERATIONS:
        raise ConnectorError("Unknown connector operation")
    request = OPERATIONS[operation].model_validate(payload)
    if operation == "connector.compile":
        policy = enrolled(ctx, request.connector_id)
        raw = await _spec(ctx, request.spec_file_id, policy.spec_sha256)
        result = compile_openapi(raw, policy)
        result["spec_file_id"] = str(request.spec_file_id)
        rid = await ctx.store.create("connector.contract", result, parents=[request.spec_file_id],
                                     metadata={"version": VERSION, "contract_sha256": result["contract_sha256"]})
        return {"record_id": str(rid), **result}
    descriptor = await ctx.store.describe(request.connector_record_id, kind="connector.contract")
    if descriptor["metadata"].get("encrypted_bytes", MAX_CONTRACT_BYTES + 8193) > MAX_CONTRACT_BYTES + 8192:
        raise ConnectorError("Stored connector contract exceeds bounds")
    stored = (await ctx.store.get(request.connector_record_id, kind="connector.contract"))["payload"]
    policy = enrolled(ctx, stored["connector_id"])
    # Recompile exact source bytes against current operator policy. Stored client
    # source is never executed, trusted as a validator, or used as an authority.
    raw = await _spec(ctx, UUID(stored["spec_file_id"]), policy.spec_sha256)
    contract = compile_openapi(raw, policy)
    if stored.get("contract_sha256") != contract["contract_sha256"]:
        raise ConnectorError("Stored connector requires recompilation")
    prepared = prepare_request(contract, policy, request.operation_id, request.parameters)
    if operation == "connector.validate":
        result = {"valid": True, "operation_id": request.operation_id,
                  "contract_sha256": contract["contract_sha256"], "request_sha256": prepared["request_sha256"],
                  "external_execution_performed": False, "credential_resolved": False}
    else:
        await ctx.require_consent("artifact_execution")
        await _fence(ctx)
        result = await execute_request(policy, prepared, contract)
        if enrolled(ctx, policy.connector_id).fingerprint() != policy.fingerprint():
            raise PermissionError("Connector policy changed during execution")
        await ctx.require_consent("artifact_execution")
        await _fence(ctx)
        result.update(operation_id=request.operation_id, contract_sha256=contract["contract_sha256"],
                      external_execution_performed=True, raw_binary_sent_to_llm=False)
    rid = await ctx.store.create("connector.result" if operation.endswith("execute") else "connector.validation",
                                 result, parents=[request.connector_record_id, UUID(stored["spec_file_id"])], metadata={"version": VERSION})
    return {"record_id": str(rid), **result}
