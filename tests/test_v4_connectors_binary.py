"""Real bounded format fixtures; outbound tools/transports remain test-only fixtures."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import Message
import hashlib
import io
import json
import socket
import sqlite3
import struct
import threading
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest

from skylee.sovereign import binary_intelligence as binary
from skylee.sovereign import connectors
from skylee.sovereign.common import ServiceContext


TENANT = UUID("00000000-0000-0000-0000-000000000001")
OWNER = UUID("00000000-0000-0000-0000-000000000002")


def specification(version="3.1.0"):
    return {"openapi": version, "info": {"title": "fixture", "version": "1"},
        "servers": [{"url": "https://untrusted-description.invalid/private"}],
        "paths": {"/items/{item_id}": {"get": {"operationId": "readItem", "parameters": [
            {"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer", "minimum": 1, "maximum": 100}},
            {"name": "detail", "in": "query", "schema": {"type": "boolean"}}],
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Item"}}}}}}}},
        "components": {"schemas": {"Item": {"type": "object", "properties": {
            "id": {"type": "integer"}, "name": {"type": "string", "maxLength": 128}},
            "required": ["id", "name"], "additionalProperties": False}}}}


def enrolled(spec=None, **changes):
    raw = json.dumps(spec or specification(), separators=(",", ":")).encode()
    values = dict(connector_id="fixture", tenant_id=TENANT, owner_id=OWNER,
        origin="https://api.example.com", base_path="/v1", spec_sha256=hashlib.sha256(raw).hexdigest(),
        approval_sha256="a" * 64, expires=datetime.now(timezone.utc) + timedelta(hours=1),
        operations=[{"operation_id": "readItem", "path": "/items/{item_id}", "read_only_attested": True}])
    values.update(changes)
    return raw, connectors.ConnectorPolicy(**values)


def test_openapi_compiles_a_deterministic_typed_client_without_spec_authority():
    raw, policy = enrolled()
    result = connectors.compile_openapi(raw, policy)
    assert result == connectors.compile_openapi(raw, policy)
    assert "export type readItemInput" in result["client_source"]
    assert "export type readItemOutput" in result["client_source"]
    assert "fetch(" not in result["client_source"]
    assert "untrusted-description.invalid" not in json.dumps(result)
    request = connectors.prepare_request(result, policy, "readItem", connectors.Parameters(path={"item_id": 7}, query={"detail": True}))
    assert request["method"] == "GET" and request["target"] == "/v1/items/7?detail=true"
    assert result["spec_authority_used"] is False
    assert result["read_only_basis"] == "operator_attestation_not_inferred_from_GET"


@pytest.mark.parametrize("changes", [
    {"origin": "http://api.example.com"}, {"origin": "https://api.example.com:443"},
    {"origin": "https://api.example.com/path"}, {"origin": "https://127.0.0.1"},
    {"origin": "https://user:secret@api.example.com"}, {"base_path": "/a/../b"},
    {"operations": [{"operation_id": "readItem", "method": "POST", "path": "/items/{item_id}", "read_only_attested": True}]},
    {"operations": [{"operation_id": "readItem", "path": "/items/{item_id}", "read_only_attested": False}]},
    {"operations": [{"operation_id": "readItem", "path": "/items/{item_id}", "read_only_attested": 1}]},
    {"auth_mode": "bearer", "secret_ref": "OPENAI_API_KEY"},
    {"auth_mode": "api_key", "secret_ref": "SKYLEE_CONNECTOR_SECRET_FIXTURE", "auth_header": "Host"},
])
def test_connector_enrollment_rejects_unbound_or_unattested_operations(changes):
    with pytest.raises(ValueError):
        enrolled(**changes)


def test_connector_expiry_scope_and_exact_spec_digest():
    raw, policy = enrolled()
    with pytest.raises(PermissionError):
        policy.active(TENANT, uuid4())
    expired = policy.model_copy(update={"expires": datetime.now(timezone.utc) - timedelta(seconds=1)})
    with pytest.raises(PermissionError):
        expired.active(TENANT, OWNER)
    with pytest.raises(connectors.ConnectorError, match="digest"):
        connectors.compile_openapi(raw + b" ", policy)


@pytest.mark.parametrize("mutation", ["external_ref", "recursive", "pattern", "postman", "header", "credential", "body", "unknown_format", "freeform"])
def test_openapi_subset_rejects_semantics_it_cannot_enforce(mutation):
    spec = specification()
    operation = spec["paths"]["/items/{item_id}"]["get"]
    schema = spec["components"]["schemas"]["Item"]
    if mutation == "external_ref":
        schema["properties"]["name"] = {"$ref": "https://evil.invalid/schema"}
    elif mutation == "recursive":
        schema["properties"]["child"] = {"$ref": "#/components/schemas/Item"}
    elif mutation == "pattern":
        schema["properties"]["name"]["pattern"] = "(a+)+$"
    elif mutation == "postman":
        spec.pop("openapi")
    elif mutation == "header":
        operation["parameters"].append({"name": "route", "in": "header", "schema": {"type": "string"}})
    elif mutation == "credential":
        operation["parameters"].append({"name": "access_token", "in": "query", "schema": {"type": "string"}})
    elif mutation == "body":
        operation["requestBody"] = {"content": {}}
    elif mutation == "unknown_format":
        schema["properties"]["name"]["format"] = "unimplemented"
    else:
        schema["additionalProperties"] = True
    raw, policy = enrolled(spec)
    with pytest.raises(connectors.ConnectorError):
        connectors.compile_openapi(raw, policy)


@pytest.mark.parametrize("parameters", [{"path": {"item_id": True}}, {"path": {"item_id": "7"}},
    {"path": {"item_id": 0}}, {"path": {"item_id": 101}}, {"path": {"item_id": 2}, "query": {"extra": "x"}},
    {"path": {}, "query": {}}])
def test_compiled_request_contract_is_exact_and_has_no_coercion(parameters):
    raw, policy = enrolled()
    compiled = connectors.compile_openapi(raw, policy)
    with pytest.raises(connectors.ConnectorError):
        connectors.prepare_request(compiled, policy, "readItem", connectors.Parameters(**parameters))


@pytest.mark.parametrize("raw", [b'{"id":1,"name":"a","extra":true}', b'{"id":true,"name":"a"}',
    b'{"id":"1","name":"a"}', b'{"id":1}', b'{"id":1,"id":2,"name":"a"}',
    b'{"id":NaN,"name":"a"}', b'{"id":1,"name":null}'])
def test_response_validation_rejects_extra_missing_duplicate_or_wrong_types(raw):
    source, policy = enrolled()
    compiled = connectors.compile_openapi(source, policy)
    with pytest.raises(connectors.ConnectorError):
        connectors.validate_response(compiled, "readItem", 200, raw, "application/json")


def test_openapi_30_nullable_and_31_nullable_have_explicit_enum_semantics():
    for version, declaration in (("3.0.3", {"type": "string", "nullable": True}),
                                 ("3.1.0", {"type": ["string", "null"]})):
        compiler = connectors.SchemaCompiler({}, version)
        schema = compiler.compile({**declaration, "enum": ["ready", None]})
        connectors.validate_value(schema, None)
        connectors.validate_value(schema, "ready")
        no_null = compiler.compile({**declaration, "enum": ["ready"]})
        with pytest.raises(connectors.ConnectorError):
            connectors.validate_value(no_null, None)


class FakeConnection:
    instances = []
    body = b'{"id":1,"name":"fixture"}'
    status = 200
    encoding = "identity"
    def __init__(self, host, family, address, timeout):
        self.__class__.instances.append(self)
        self.host, self.family, self.address = host, family, address
        self.sock = None
        self.closed, self.aborted, self.requests = False, False, []
        self.buffer = io.BytesIO(self.body)
    def request(self, method, target, headers):
        self.requests.append((method, target, dict(headers)))
    def getresponse(self):
        headers = Message()
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(self.body))
        headers["Content-Encoding"] = self.encoding
        return SimpleNamespace(status=self.status, headers=headers, getheaders=lambda: list(headers.items()),
            getheader=lambda key, default=None: headers.get(key, default), read1=self.buffer.read1)
    def close(self):
        self.closed = True
    def abort(self):
        self.aborted = True


def transport_fixture(monkeypatch, **changes):
    cls = type("FixtureConnection", (FakeConnection,), {"instances": [], **changes})
    monkeypatch.setattr(connectors, "PinnedHTTPSConnection", cls)
    monkeypatch.setattr(connectors.socket, "getaddrinfo", lambda *args, **kwargs:
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))])
    monkeypatch.setenv("SKYLEE_CONNECTOR_SECRET_FIXTURE", "synthetic-ephemeral-secret")
    raw, policy = enrolled(auth_mode="bearer", secret_ref="SKYLEE_CONNECTOR_SECRET_FIXTURE")
    compiled = connectors.compile_openapi(raw, policy)
    request = connectors.prepare_request(compiled, policy, "readItem", connectors.Parameters(path={"item_id": 1}))
    return cls, policy, compiled, request


def test_enrolled_transport_pins_ip_and_keeps_secret_out_of_result(monkeypatch):
    connection, policy, contract, request = transport_fixture(monkeypatch)
    result = connectors._fetch(policy, request, contract, threading.Event(), {})
    wire = connection.instances[0]
    assert wire.address == "8.8.8.8" and wire.host == "api.example.com"
    assert wire.requests[0][2]["Authorization"] == "Bearer synthetic-ephemeral-secret"
    assert wire.requests[0][1] == "/v1/items/1"
    assert "synthetic-ephemeral-secret" not in json.dumps(result)
    assert "Authorization" not in json.dumps(result)
    assert result["data"] == {"id": 1, "name": "fixture"}
    assert wire.closed and wire.aborted


@pytest.mark.parametrize("changes", [{"status": 307}, {"status": 403}, {"encoding": "gzip"},
    {"body": b'{"id":1,"name":"synthetic-ephemeral-secret"}'}])
def test_transport_never_redirects_or_persists_reflected_secrets(monkeypatch, changes):
    connection, policy, contract, request = transport_fixture(monkeypatch, **changes)
    with pytest.raises(connectors.ConnectorError):
        connectors._fetch(policy, request, contract, threading.Event(), {})
    assert len(connection.instances) == 1 and len(connection.instances[0].requests) == 1
    assert connection.instances[0].closed


def test_private_dns_answer_blocks_connection_before_credential_use(monkeypatch):
    connection, policy, contract, request = transport_fixture(monkeypatch)
    monkeypatch.setattr(connectors.socket, "getaddrinfo", lambda *args, **kwargs:
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
    with pytest.raises(connectors.ConnectorError):
        connectors._fetch(policy, request, contract, threading.Event(), {})
    assert not connection.instances


@pytest.mark.asyncio
async def test_cancelled_connector_retains_worker_slot_until_actual_completion(monkeypatch):
    pool, slots = ThreadPoolExecutor(max_workers=1), threading.BoundedSemaphore(1)
    gate, started = threading.Event(), threading.Event()
    monkeypatch.setattr(connectors, "_POOL", pool)
    monkeypatch.setattr(connectors, "_SLOTS", slots)
    def blocking(*args):
        started.set()
        gate.wait(2)
        return {}
    monkeypatch.setattr(connectors, "_fetch", blocking)
    raw, policy = enrolled()
    task = asyncio.create_task(connectors.execute_request(policy, {}, {}))
    try:
        for _ in range(100):
            if started.is_set():
                break
            await asyncio.sleep(.001)
        assert started.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not slots.acquire(blocking=False)
        gate.set()
        for _ in range(100):
            if slots.acquire(blocking=False):
                slots.release()
                break
            await asyncio.sleep(.001)
        else:
            pytest.fail("credential-free network worker slot was not released")
    finally:
        gate.set()
        pool.shutdown(wait=True)


def elf_fixture():
    # A genuine ELF64 relocatable object with .text, string and symbol tables.
    strings = b"\0fixture_function\0"
    names = b"\0.text\0.strtab\0.symtab\0.shstrtab\0"
    data = bytearray(64)
    data[0:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    text_offset = len(data)
    data.extend(b"\xc3")
    string_offset = len(data)
    data.extend(strings)
    symbol_offset = (len(data) + 7) & ~7
    data.extend(bytes(symbol_offset - len(data)))
    data.extend(bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0, 1))
    name_offset = len(data)
    data.extend(names)
    section_offset = (len(data) + 7) & ~7
    data.extend(bytes(section_offset - len(data)))
    section = lambda *v: struct.pack("<IIQQQQIIQQ", *v)
    data.extend(section(*([0] * 10)))
    data.extend(section(1, 1, 6, 0, text_offset, 1, 0, 0, 1, 0))
    data.extend(section(7, 3, 0, 0, string_offset, len(strings), 0, 0, 1, 0))
    data.extend(section(15, 2, 0, 0, symbol_offset, 48, 2, 1, 8, 24))
    data.extend(section(23, 3, 0, 0, name_offset, len(names), 0, 0, 1, 0))
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 1, 62, 1, 0, 0, section_offset, 0, 64, 0, 0, 64, 5, 4)
    return bytes(data)


def pe_fixture():
    # A compact PE32+ image with a real export directory in one .text section.
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 132, 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = 152
    struct.pack_into("<H", data, optional, 0x20b)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x2000, 0x200)
    struct.pack_into("<HH", data, optional + 68, 3, 0x140)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112, 0x1040, 40)
    section = optional + 240
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", data, section + 8, 512, 0x1000, 512, 512, 0, 0, 0, 0, 0x60000020)
    data[512] = 0xc3
    struct.pack_into("<IIHHIIIIIII", data, 576, 0, 0, 0, 0, 0x10c0, 1, 1, 1, 0x1090, 0x1094, 0x1098)
    struct.pack_into("<IIH", data, 656, 0x1000, 0x10a0, 0)
    data[672:689] = b"fixture_function\0"
    data[704:716] = b"fixture.dll\0"
    return bytes(data)


def test_elf_reads_actual_function_metadata_without_loading_sample():
    result = binary.inspect_binary(elf_fixture(), include_strings=True)
    assert result["format"] == "ELF" and result["bits"] == 64
    assert result["functions"] == [{"name": "fixture_function", "address": "0x0", "bytes": 1, "binding": 1, "section_index": 1}]
    assert result["sections"][1]["name"] == ".text" and result["sections"][1]["executable"]
    assert result["execution_performed"] is False and result["external_inference"] is False
    assert any(row["text"] == "fixture_function" for row in result["strings"])


def test_pe_reads_export_table_and_real_rva_mapping():
    result = binary.inspect_binary(pe_fixture())
    assert result["format"] == "PE" and result["bits"] == 64
    assert result["entry_rva"] == "0x1000"
    assert result["functions"] == [{"name": "fixture_function", "rva": "0x1000", "ordinal": 1}]
    assert result["aslr_flag"] and result["nx_compatible_flag"]
    assert result["signature_verified"] is False and result["strings"] == []


@pytest.mark.parametrize("kind", ["elf_offset", "elf_count", "pe_offset", "pe_section", "truncated"])
def test_static_executable_reader_rejects_out_of_bounds_structures(kind):
    raw = bytearray(pe_fixture() if kind.startswith("pe") else elf_fixture())
    if kind == "elf_offset":
        struct.pack_into("<Q", raw, 40, 2**63)
    elif kind == "elf_count":
        struct.pack_into("<H", raw, 60, 5000)
    elif kind == "pe_offset":
        struct.pack_into("<I", raw, 60, 0xffffffff)
    elif kind == "pe_section":
        struct.pack_into("<I", raw, 392 + 20, 0xffffffff)
    else:
        raw = raw[:20]
    with pytest.raises(binary.StaticFormatError):
        binary.inspect_binary(bytes(raw))


def packet_fixture(payload=b"private-application-payload-must-not-appear"):
    udp = struct.pack("!HHHH", 30000, 53, 8 + len(payload), 0) + payload
    ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                       b"\xc0\x00\x02\x01", b"\xc6\x33\x64\x02") + udp
    return bytes(12) + b"\x08\x00" + ipv4


def pcap_fixture(packet=None, endian="<", scale=10**6):
    packet = packet or packet_fixture()
    magic = 0xa1b2c3d4 if scale == 10**6 else 0xa1b23c4d
    return struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1) + struct.pack(endian + "IIII", 1, 123, len(packet), len(packet)) + packet


def pcapng_fixture(endian="<"):
    def block(kind, body):
        length = len(body) + 12
        return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)
    section = block(0x0a0d0d0a, struct.pack(endian + "IHHq", 0x1a2b3c4d, 1, 0, -1))
    interface = block(1, struct.pack(endian + "HHI", 1, 0, 65535))
    packet = packet_fixture()
    padding = bytes((-len(packet)) % 4)
    enhanced = block(6, struct.pack(endian + "IIIII", 0, 0, 1000123, len(packet), len(packet)) + packet + padding)
    return section + interface + enhanced


@pytest.mark.parametrize("capture", [pcap_fixture(), pcap_fixture(endian=">"), pcap_fixture(scale=10**9),
    pcapng_fixture(), pcapng_fixture(endian=">")])
def test_capture_parses_protocol_headers_without_exposing_payloads_or_addresses(capture):
    result = binary.inspect_pcap(capture)
    assert result["packets"] == 1
    assert result["network_protocols"] == {"IPv4": 1} and result["transport_protocols"] == {"UDP": 1}
    assert result["destination_ports"] == [{"port": 53, "packets": 1}]
    assert not result["packet_payloads_included"] and not result["endpoint_addresses_included"]
    serialized = json.dumps(result)
    assert "private-application-payload" not in serialized and "192.0.2.1" not in serialized


def test_pcapng_changes_endianness_at_section_boundaries_and_honors_limit():
    raw = pcapng_fixture() + pcapng_fixture(endian=">")
    assert binary.inspect_pcap(raw)["packets"] == 2
    limited = binary.inspect_pcap(raw, max_packets=1)
    assert limited["packets"] == 1 and limited["packet_limit_reached"]
    assert limited["unprocessed_bytes"] > 0


@pytest.mark.parametrize("raw", [pcap_fixture()[:-2], pcapng_fixture()[:-2]])
def test_capture_reports_truncation_honestly(raw):
    result = binary.inspect_pcap(raw)
    assert result["truncated_file"] and result["packets"] == 0


def test_capture_rejects_bad_lengths_and_repeated_pcapng_length():
    raw = bytearray(pcap_fixture())
    struct.pack_into("<I", raw, 24 + 8, 2**31)
    with pytest.raises(binary.StaticFormatError):
        binary.inspect_pcap(bytes(raw))
    raw = bytearray(pcapng_fixture())
    raw[-1] ^= 1
    with pytest.raises(binary.StaticFormatError):
        binary.inspect_pcap(bytes(raw))


def sqlite_fixture(rows=3, page_size=512, large_schema=False):
    connection = sqlite3.connect(":memory:")
    connection.execute(f"PRAGMA page_size={page_size}")
    connection.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT)")
    connection.executemany("INSERT INTO items(label) VALUES (?)", [("fixture-value-" + str(i) + "x" * 40,) for i in range(rows)])
    connection.execute("CREATE TABLE keys_only(label TEXT PRIMARY KEY) WITHOUT ROWID")
    connection.executemany("INSERT INTO keys_only VALUES (?)", [("key-" + str(i).zfill(5),) for i in range(rows)])
    connection.execute("CREATE VIEW never_run AS SELECT load_extension('/untrusted/path')")
    if large_schema:
        columns = ",".join("column_" + str(i) + "x" * 50 + " TEXT" for i in range(120))
        connection.execute("CREATE TABLE wide(" + columns + ")")
    connection.commit()
    raw = connection.serialize()
    connection.close()
    return raw


def test_sqlite_reads_real_schema_without_sql_engine_or_user_values(monkeypatch):
    raw = sqlite_fixture()
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: pytest.fail("SQL engine called by file reader"))
    result = binary.inspect_sqlite(raw)
    objects = {x["name"]: x for x in result["objects"]}
    assert objects["items"]["row_count_lower_bound"] == 3 and objects["items"]["exact"]
    assert objects["keys_only"]["row_count_lower_bound"] == 3 and objects["keys_only"]["btree_family"] == "index"
    assert objects["never_run"]["type"] == "view"
    assert not result["sql_executed"] and not result["extensions_loaded"] and not result["row_values_included"]
    assert "fixture-value" not in json.dumps(result) and "/untrusted/path" not in json.dumps(result)
    explicit = binary.inspect_sqlite(raw, include_schema_sql=True)
    assert "load_extension" in json.dumps(explicit)


def test_sqlite_walks_interior_pages_overflow_schema_and_without_rowid_tables():
    result = binary.inspect_sqlite(sqlite_fixture(rows=1500, large_schema=True), max_pages=8192)
    objects = {x["name"]: x for x in result["objects"]}
    assert objects["items"]["row_count_lower_bound"] == 1500 and objects["items"]["exact"]
    assert objects["keys_only"]["row_count_lower_bound"] == 1500 and objects["keys_only"]["exact"]
    assert objects["wide"]["row_count_lower_bound"] == 0
    assert result["pages_budget_used"] > 5


def test_sqlite_budget_reports_lower_bound_and_corrupt_geometry_fails():
    raw = sqlite_fixture(rows=500)
    result = binary.inspect_sqlite(raw, max_pages=2)
    assert any(not x.get("exact", True) for x in result["objects"])
    corrupt = bytearray(raw)
    corrupt[16:18] = b"\x00\x03"
    with pytest.raises(binary.StaticFormatError):
        binary.inspect_sqlite(bytes(corrupt))
    with pytest.raises(binary.StaticFormatError):
        binary.inspect_sqlite(raw[:-1])


def test_binary_ingestion_emits_bounded_metadata_pages_for_actual_formats():
    for data, mime, expected in ((elf_fixture(), "application/x-elf", "ELF"),
            (pe_fixture(), "application/vnd.microsoft.portable-executable", "PE"),
            (pcapng_fixture(), "application/x-pcapng", "PCAPNG"),
            (sqlite_fixture(), "application/vnd.sqlite3", "SQLite3")):
        pages = binary.ingestion_pages(data, mime)
        assert len(pages) == 1 and pages[0][0] == 1
        report = json.loads(pages[0][1])
        assert report["format"] == expected and report["external_inference"] is False
        assert "private-application-payload" not in pages[0][1]


class SourceContext:
    def __init__(self, raw, mime, *, declared_size=None):
        self.tenant, self.owner = TENANT, OWNER
        self.settings = SimpleNamespace(connector_policies=[], analysis_policies=[])
        self.raw, self.events, self.saved = raw, [], []
        self.publication_deadlines = []
        self.file_id = uuid4()
        self.metadata = {"mime_type": mime, "sha256": hashlib.sha256(raw).hexdigest(),
                         "size_bytes": len(raw) if declared_size is None else declared_size}
        self.store = SimpleNamespace(describe=self.describe, create=self.create)
    require_valid_until = ServiceContext.require_valid_until
    async def describe(self, rid, kind=None):
        self.events.append("describe")
        assert rid == self.file_id and kind == "source.file"
        return {"id": str(rid), "metadata": self.metadata}
    async def file_bytes(self, rid):
        self.events.append("read")
        return self.raw
    async def create(self, kind, payload, parents, metadata):
        self.events.append("create")
        self.saved.append((kind, payload, parents, metadata))
        return uuid4()


@pytest.mark.asyncio
async def test_static_operation_authorizes_metadata_before_read_and_records_parent():
    ctx = SourceContext(elf_fixture(), "application/x-elf")
    result = await binary.perform(ctx, "binary.inspect", {"file_id": str(ctx.file_id)})
    assert ctx.events == ["describe", "read", "create"]
    assert ctx.saved[0][2] == [ctx.file_id]
    assert result["source_file_id"] == str(ctx.file_id)


@pytest.mark.asyncio
async def test_oversized_or_wrong_mime_sources_fail_before_decryption():
    for ctx in (SourceContext(elf_fixture(), "application/x-elf", declared_size=binary.MAX_FILE_BYTES + 1),
                SourceContext(elf_fixture(), "text/plain")):
        with pytest.raises(binary.StaticFormatError):
            await binary.perform(ctx, "binary.inspect", {"file_id": str(ctx.file_id)})
        assert ctx.events == ["describe"]


@pytest.mark.asyncio
async def test_connector_compilation_uses_owned_file_metadata_and_lineage():
    raw, policy = enrolled()
    ctx = SourceContext(raw, "application/json")
    ctx.settings.connector_policies = [policy]
    result = await connectors.perform(ctx, "connector.compile", {"spec_file_id": str(ctx.file_id), "connector_id": "fixture"})
    assert ctx.events == ["describe", "read", "create"]
    assert ctx.saved[0][2] == [ctx.file_id]
    assert result["spec_file_id"] == str(ctx.file_id)
    assert result["external_execution_performed"] is False
    assert ctx.publication_deadlines == [policy.expires]


@pytest.mark.asyncio
async def test_optional_deeper_tools_unavailable_without_enrollment_before_file_read():
    ctx = SourceContext(elf_fixture(), "application/x-elf")
    with pytest.raises(PermissionError, match="enrolled"):
        await binary.perform(ctx, "analysis.deep", {"file_id": str(ctx.file_id), "analyzer": "ghidra"})
    assert ctx.events == []


def test_deep_analyzer_program_is_fixed_and_uses_only_isolated_input_paths():
    from skylee.sovereign.sandbox import fingerprint
    assert fingerprint(binary.ANALYZER_PROGRAM)["sha256"] == hashlib.sha256(binary.ANALYZER_PROGRAM.encode()).hexdigest()
    assert "shell=True" not in binary.ANALYZER_PROGRAM
    assert "'-n', '-r'" in binary.ANALYZER_PROGRAM
    assert "'/input/data/subject.bin'" in binary.ANALYZER_PROGRAM


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["connector", "analyzer"])
async def test_enrolled_approval_expiry_blocks_delayed_final_publication(kind, monkeypatch):
    """An approval live at admission must still be live at the DB barrier."""
    deadline = datetime.now(timezone.utc) + timedelta(hours=1)
    settings = SimpleNamespace(connector_policies=[], analysis_policies=[])
    ctx = ServiceContext(tenant=TENANT, owner=OWNER, settings=settings,
        models=None, router=None, vault=None, pool=None, storage=None)
    if kind == "connector":
        _, policy = enrolled(expires=deadline)
        settings.connector_policies = [policy]
        assert connectors.enrolled(ctx, "fixture") is policy
    else:
        image = "analyzers.example/qualified@sha256:" + "a" * 64
        policy = binary.AnalysisPolicy(analyzer="tshark", tenant_id=TENANT, owner_id=OWNER,
            image=image, program_sha256=hashlib.sha256(binary.ANALYZER_PROGRAM.encode()).hexdigest(),
            expires=deadline)
        settings.analysis_policies = [policy]
        monkeypatch.setenv("SKYLEE_SANDBOX_IMAGE", image)
        assert binary.analyzer_policy(ctx, "tshark") is policy
    assert ctx.publication_deadlines == [deadline]

    class DB:
        async def fetchval(self, query, *args):
            assert query == "SELECT clock_timestamp()"
            return deadline + timedelta(seconds=1)

    with pytest.raises(ValueError, match="deadline expired"):
        await ctx.fence(DB())
