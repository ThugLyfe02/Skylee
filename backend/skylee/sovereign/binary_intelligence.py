"""Bounded static file intelligence; untrusted bytes are never executable code.

The local readers use struct/bytes only. They do not load a binary, open an
untrusted SQLite database with an SQL engine, dissect application payloads, or
submit raw attachments to a language model. Optional deeper tools run solely in
the separately operated, digest-pinned gVisor broker.
"""
from __future__ import annotations

import asyncio
import base64
from collections import Counter
import hashlib
import json
import math
import os
import re
import struct
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..db import scoped

VERSION = "v4-static-file-1"
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_DEEP_BYTES = 3 * 1024 * 1024
BINARY_MIMES = frozenset({"application/octet-stream", "application/x-elf", "application/x-executable",
    "application/x-dosexec", "application/vnd.microsoft.portable-executable"})
PCAP_MIMES = frozenset({"application/vnd.tcpdump.pcap", "application/pcap", "application/x-pcapng", "application/pcapng"})
SQLITE_MIMES = frozenset({"application/vnd.sqlite3", "application/x-sqlite3"})
MIMES = BINARY_MIMES | PCAP_MIMES | SQLITE_MIMES


class StaticFormatError(ValueError):
    """Sanitized malformed/unsupported-file error without input fragments."""


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class BinaryInspect(Request):
    file_id: UUID
    include_strings: bool = False
    max_strings: int = Field(default=32, ge=1, le=128)
    max_symbols: int = Field(default=256, ge=1, le=1024)


class PcapInspect(Request):
    file_id: UUID
    max_packets: int = Field(default=10000, ge=1, le=50000)


class SQLiteInspect(Request):
    file_id: UUID
    include_schema_sql: bool = False
    max_pages: int = Field(default=2048, ge=1, le=8192)


class DeepInspect(Request):
    file_id: UUID
    analyzer: Literal["tshark", "ghidra"]


OPERATIONS = {"binary.inspect": BinaryInspect, "pcap.inspect": PcapInspect,
              "sqlite.inspect": SQLiteInspect, "analysis.deep": DeepInspect}
CONSENTS = {"analysis.deep": "artifact_execution"}


def supported_mime(mime: str) -> bool:
    return mime in MIMES


def _bounded(data: bytes) -> None:
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_FILE_BYTES:
        raise StaticFormatError("File is empty or exceeds the static analysis byte limit")


def _range(data, offset: int, size: int):
    if type(offset) is not int or type(size) is not int or offset < 0 or size < 0 or offset > len(data) - size:
        raise StaticFormatError("File structure points outside its bounded bytes")
    return memoryview(data)[offset:offset + size]


def _unpack(fmt: str, data, offset: int = 0):
    return struct.unpack(fmt, _range(data, offset, struct.calcsize(fmt)))


def _label(raw: bytes, maximum: int = 256) -> str:
    return "".join(c if ord(c) >= 32 and ord(c) != 127 else "\ufffd" for c in raw[:maximum].decode("utf-8", "replace"))


def _cstring(data, offset: int, maximum: int = 256, end: int | None = None) -> str:
    limit = len(data) if end is None else end
    if not 0 <= offset < limit <= len(data):
        raise StaticFormatError("String table offset exceeds bounds")
    raw = bytes(_range(data, offset, min(maximum + 1, limit - offset)))
    terminator = raw.find(b"\0")
    if terminator < 0:
        raise StaticFormatError("Unterminated or oversized metadata string")
    return _label(raw[:terminator], maximum)


def _base(data: bytes, kind: str) -> dict:
    return {"version": VERSION, "format": kind, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "trust": "untrusted_file_metadata", "execution_performed": False, "external_inference": False,
            "security_verdict": "not_a_malware_or_safety_verdict"}


def _elf(data: bytes, max_symbols: int) -> dict:
    _range(data, 0, 16)
    bit, encoding, ident_version = data[4:7]
    if bit not in (1, 2) or encoding not in (1, 2) or ident_version != 1:
        raise StaticFormatError("Unsupported ELF class, endianness or version")
    endian = "<" if encoding == 1 else ">"
    fmt = endian + ("HHIIIIIHHHHHH" if bit == 1 else "HHIQQQIHHHHHH")
    (etype, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum,
     shentsize, shnum, shstrndx) = _unpack(fmt, data, 16)
    expected = 52 if bit == 1 else 64
    if version != 1 or ehsize < expected or ehsize > len(data):
        raise StaticFormatError("Invalid ELF header size/version")
    section_fmt = endian + ("IIIIIIIIII" if bit == 1 else "IIQQQQIIQQ")
    section_size = struct.calcsize(section_fmt)
    section_zero = None
    if shoff:
        if not section_size <= shentsize <= 256:
            raise StaticFormatError("Invalid ELF section entry size")
        section_zero = _unpack(section_fmt, data, shoff)
        shnum = section_zero[5] if shnum == 0 else shnum
        shstrndx = section_zero[6] if shstrndx == 0xffff else shstrndx
        phnum = section_zero[7] if phnum == 0xffff else phnum
    elif shnum or shstrndx or phnum == 0xffff:
        raise StaticFormatError("ELF section table is missing")
    if shnum > 4096 or phnum > 4096:
        raise StaticFormatError("ELF table count exceeds bounds")
    sections = []
    if shnum:
        _range(data, shoff, shnum * shentsize)
        for index in range(shnum):
            v = _unpack(section_fmt, data, shoff + index * shentsize)
            item = dict(zip(("name_offset", "type", "flags", "address", "offset", "size", "link", "info", "alignment", "entry_size"), v))
            if item["type"] not in (0, 8):
                _range(data, item["offset"], item["size"])
            sections.append(item)
        if shstrndx >= shnum:
            raise StaticFormatError("ELF section-name table index exceeds bounds")
    names = sections[shstrndx] if shstrndx and sections else None
    if names is not None and names["type"] != 3:
        raise StaticFormatError("ELF section-name table has the wrong type")
    section_report = []
    for index, item in enumerate(sections):
        name = ""
        if item["name_offset"]:
            if names is None or item["name_offset"] >= names["size"]:
                raise StaticFormatError("ELF section name exceeds its string table")
            name = _cstring(data, names["offset"] + item["name_offset"], end=names["offset"] + names["size"])
        item["name"] = name
        section_report.append({"index": index, "name": name, "type": item["type"], "file_offset": item["offset"],
            "bytes": item["size"], "address": hex(item["address"]), "executable": bool(item["flags"] & 4),
            "writable": bool(item["flags"] & 1)})
    segments, stack_executable = [], None
    if phnum:
        ph_fmt = endian + ("IIIIIIII" if bit == 1 else "IIQQQQQQ")
        if not struct.calcsize(ph_fmt) <= phentsize <= 256:
            raise StaticFormatError("Invalid ELF program entry size")
        _range(data, phoff, phnum * phentsize)
        for index in range(phnum):
            v = _unpack(ph_fmt, data, phoff + index * phentsize)
            ptype, off, va, _, filesz, memsz, pflags, align = v if bit == 1 else (v[0], v[2], v[3], v[4], v[5], v[6], v[1], v[7])
            _range(data, off, filesz)
            if ptype == 1 and filesz > memsz:
                raise StaticFormatError("ELF load segment file size exceeds memory size")
            if ptype == 0x6474e551:
                stack_executable = bool(pflags & 1)
            segments.append({"type": ptype, "file_offset": off, "file_bytes": filesz, "memory_bytes": memsz,
                "address": hex(va), "executable": bool(pflags & 1), "writable": bool(pflags & 2)})
    symbols, imports, libraries = [], [], []
    visited_symbols, omitted_symbols = 0, False
    for item in sections:
        if item["type"] not in (2, 6, 11):
            continue
        if item["link"] >= len(sections) or sections[item["link"]]["type"] != 3:
            raise StaticFormatError("ELF symbol/dynamic string-table link is invalid")
        strings = sections[item["link"]]
        def name_at(offset):
            if not 0 <= offset < strings["size"]:
                raise StaticFormatError("ELF symbol name offset exceeds bounds")
            return _cstring(data, strings["offset"] + offset, end=strings["offset"] + strings["size"])
        if item["type"] == 6:
            dyn_fmt = endian + ("iI" if bit == 1 else "qQ")
            size = struct.calcsize(dyn_fmt)
            if item["entry_size"] != size or item["size"] % size:
                raise StaticFormatError("Invalid ELF dynamic table width")
            for offset in range(item["offset"], item["offset"] + min(item["size"], 4096 * size), size):
                tag, value = _unpack(dyn_fmt, data, offset)
                if tag == 0:
                    break
                if tag == 1 and len(libraries) < 256:
                    libraries.append(name_at(value))
            continue
        sym_fmt = endian + ("IIIBBH" if bit == 1 else "IBBHQQ")
        size = struct.calcsize(sym_fmt)
        if item["entry_size"] != size or item["size"] % size:
            raise StaticFormatError("Invalid ELF symbol entry size")
        count = item["size"] // size
        for index in range(min(count, max(0, 20000 - visited_symbols))):
            v = _unpack(sym_fmt, data, item["offset"] + index * size)
            name, value, length, info, other, section = v if bit == 1 else (v[0], v[4], v[5], v[1], v[2], v[3])
            visited_symbols += 1
            if not name:
                continue
            if section == 0:
                if len(imports) < max_symbols:
                    imports.append({"name": name_at(name), "symbol_type": info & 15})
                else:
                    omitted_symbols = True
            elif info & 15 in (2, 10):
                if len(symbols) < max_symbols:
                    symbols.append({"name": name_at(name), "address": hex(value), "bytes": length,
                                    "binding": info >> 4, "section_index": section})
                else:
                    omitted_symbols = True
        omitted_symbols |= count > 20000 or visited_symbols >= 20000
    return {**_base(data, "ELF"), "bits": 32 if bit == 1 else 64, "endianness": "little" if encoding == 1 else "big",
        "machine": machine, "object_type": etype, "entry_address": hex(entry), "os_abi": data[7],
        "sections": section_report, "segments": segments, "functions": symbols, "imports": imports,
        "needed_libraries": sorted(set(libraries)), "symbols_truncated": omitted_symbols,
        "stack_executable": stack_executable, "function_basis": "declared_symbol_tables_only_no_disassembly"}


def _pe(data: bytes, max_symbols: int) -> dict:
    peoff = _unpack("<I", data, 60)[0]
    if bytes(_range(data, peoff, 4)) != b"PE\0\0":
        raise StaticFormatError("Missing PE signature")
    machine, count, timestamp, symoff, symcount, optsize, characteristics = _unpack("<HHIIIHH", data, peoff + 4)
    if not 1 <= count <= 96:
        raise StaticFormatError("PE section count exceeds bounds")
    opt = peoff + 24
    _range(data, opt, optsize)
    magic = _unpack("<H", data, opt)[0]
    if magic not in (0x10b, 0x20b):
        raise StaticFormatError("Only PE32 and PE32+ images are supported")
    bits = 64 if magic == 0x20b else 32
    minimum, diroff = (112, 112) if bits == 64 else (96, 96)
    if optsize < minimum:
        raise StaticFormatError("Truncated PE optional header")
    entry = _unpack("<I", data, opt + 16)[0]
    base = _unpack("<Q" if bits == 64 else "<I", data, opt + (24 if bits == 64 else 28))[0]
    header_size = _unpack("<I", data, opt + 60)[0]
    subsystem, dllflags = _unpack("<HH", data, opt + 68)
    directories = _unpack("<I", data, opt + diroff - 4)[0]
    if directories > 16 or diroff + directories * 8 > optsize or header_size > len(data):
        raise StaticFormatError("Invalid PE data directories or header size")
    dirs = [_unpack("<II", data, opt + diroff + index * 8) for index in range(directories)]
    sections = []
    for index in range(count):
        position = opt + optsize + index * 40
        name = _label(bytes(_range(data, position, 8)).split(b"\0", 1)[0])
        vsize, address, size, offset, _, _, _, _, flags = _unpack("<IIIIIIHHI", data, position + 8)
        if size:
            _range(data, offset, size)
        sections.append({"name": name, "address": address, "memory_bytes": vsize,
                         "file_offset": offset, "bytes": size, "executable": bool(flags & 0x20000000),
                         "writable": bool(flags & 0x80000000)})
    def rva(address, size=1):
        if not address:
            raise StaticFormatError("Unexpected null PE metadata address")
        matches = [s for s in sections if s["address"] <= address < s["address"] + max(s["memory_bytes"], s["bytes"])]
        if address < header_size and not matches:
            _range(data, address, size)
            return address
        if len(matches) != 1:
            raise StaticFormatError("PE address mapping is missing or ambiguous")
        section = matches[0]
        delta = address - section["address"]
        if delta + size > section["bytes"]:
            raise StaticFormatError("PE metadata points beyond file-backed section bytes")
        offset = section["file_offset"] + delta
        _range(data, offset, size)
        return offset
    functions, imports, libraries = [], [], []
    truncated = False
    if dirs and dirs[0][0] and dirs[0][1]:
        address, length = dirs[0]
        start = rva(address, 40)
        _, _, _, _, name, ordinal_base, total, named, funcs, names, ordinals = _unpack("<IIHHIIIIIII", data, start)
        if named > 20000 or total > 100000:
            raise StaticFormatError("PE export table exceeds bounds")
        foff, noff, ooff = (rva(funcs, total * 4) if total else 0,
                            rva(names, named * 4) if named else 0, rva(ordinals, named * 2) if named else 0)
        for index in range(min(named, max_symbols)):
            ordinal = _unpack("<H", data, ooff + index * 2)[0]
            if ordinal >= total:
                raise StaticFormatError("PE export ordinal exceeds the function table")
            value = _unpack("<I", data, foff + ordinal * 4)[0]
            row = {"name": _cstring(data, rva(_unpack("<I", data, noff + index * 4)[0])),
                   "rva": hex(value), "ordinal": ordinal_base + ordinal}
            if address <= value < address + length:
                row["forwarded_to"] = _cstring(data, rva(value))
            functions.append(row)
        truncated |= named > max_symbols
    if len(dirs) > 1 and dirs[1][0] and dirs[1][1]:
        imp, size = dirs[1]
        if size < 20 or size > 1024 * 1024:
            raise StaticFormatError("Invalid PE import directory size")
        start = rva(imp, size)
        terminated = False
        for index in range(min(size // 20, 257)):
            original, stamp, chain, name, first = _unpack("<IIIII", data, start + index * 20)
            if not any((original, stamp, chain, name, first)):
                terminated = True
                break
            if index == 256:
                raise StaticFormatError("PE library count exceeds bounds")
            library = _cstring(data, rva(name))
            libraries.append(library)
            thunk, width = original or first, 8 if bits == 64 else 4
            for symbol_index in range(4097):
                value = _unpack("<Q" if bits == 64 else "<I", data, rva(thunk + symbol_index * width, width))[0]
                if value == 0:
                    break
                if symbol_index == 4096:
                    raise StaticFormatError("PE import thunk count exceeds bounds")
                if len(imports) >= max_symbols:
                    truncated = True
                    continue
                if value & (1 << (bits - 1)):
                    imports.append({"library": library, "ordinal": value & 0xffff})
                else:
                    imports.append({"library": library, "name": _cstring(data, rva(value, 3) + 2)})
        if not terminated:
            raise StaticFormatError("Unterminated PE import descriptor table")
    return {**_base(data, "PE"), "bits": bits, "machine": machine, "entry_rva": hex(entry),
        "image_base": hex(base), "subsystem": subsystem, "coff_timestamp_unverified": timestamp,
        "sections": sections, "functions": functions, "imports": imports, "needed_libraries": sorted(set(libraries)),
        "symbols_truncated": truncated, "aslr_flag": bool(dllflags & 0x40), "nx_compatible_flag": bool(dllflags & 0x100),
        "function_basis": "named_exports_and_entry_only_no_disassembly", "signature_verified": False}


def inspect_binary(data: bytes, *, include_strings: bool = False, max_strings: int = 32, max_symbols: int = 256) -> dict:
    _bounded(data)
    if not 1 <= max_strings <= 128 or not 1 <= max_symbols <= 1024:
        raise StaticFormatError("Binary report bounds are invalid")
    if data.startswith(b"\x7fELF"):
        result = _elf(data, max_symbols)
    elif data.startswith(b"MZ"):
        result = _pe(data, max_symbols)
    else:
        result = {**_base(data, "opaque"), "functions": [], "function_basis": "unrecognized_format_no_function_claim"}
    counts = Counter(data)
    result["byte_entropy_bits"] = round(-sum((n / len(data)) * math.log2(n / len(data)) for n in counts.values()), 5)
    matches, strings, sampled = 0, [], False
    for match in re.finditer(rb"[\x20-\x7e]{6,}", data):
        matches += 1
        if include_strings and len(strings) < max_strings:
            strings.append({"file_offset": match.start(), "text": match.group()[:256].decode("ascii"), "truncated": len(match.group()) > 256})
        if matches == 20000:
            sampled = True
            break
    result.update(ascii_string_count_lower_bound=matches, string_scan_truncated=sampled,
                  strings=strings, string_values_included=include_strings,
                  strings_omitted=max(0, matches - len(strings)))
    return result


def _packet(packet: memoryview, linktype: int, report: dict):
    """Network/transport headers only; no endpoint addresses or payload text."""
    offset, ethertype = 0, None
    if linktype == 1:
        if len(packet) < 14:
            report["short_headers"] += 1
            return
        ethertype = _unpack("!H", packet, 12)[0]
        offset = 14
        for _ in range(2):
            if ethertype not in (0x8100, 0x88a8):
                break
            if len(packet) < offset + 4:
                report["short_headers"] += 1
                return
            ethertype = _unpack("!H", packet, offset + 2)[0]
            offset += 4
    elif linktype == 101:
        if not packet:
            report["short_headers"] += 1
            return
        ethertype = {4: 0x800, 6: 0x86dd}.get(packet[0] >> 4)
    elif linktype in (113, 276):
        offset = 16 if linktype == 113 else 20
        if len(packet) < offset:
            report["short_headers"] += 1
            return
        ethertype = _unpack("!H", packet, 14 if linktype == 113 else 0)[0]
    else:
        report["unsupported_link_packets"] += 1
        return
    report["network_protocols"][{0x800: "IPv4", 0x86dd: "IPv6", 0x806: "ARP"}.get(ethertype, "other")] += 1
    fragment = False
    if ethertype == 0x800:
        if len(packet) < offset + 20:
            report["short_headers"] += 1
            return
        length = (packet[offset] & 15) * 4
        total = _unpack("!H", packet, offset + 2)[0]
        if packet[offset] >> 4 != 4 or length < 20 or total < length:
            report["malformed_headers"] += 1
            return
        protocol = packet[offset + 9]
        fragment = bool(_unpack("!H", packet, offset + 6)[0] & 0x1fff)
        if len(packet) < offset + length:
            report["short_headers"] += 1
            return
        packet = packet[:min(len(packet), offset + total)]
        offset += length
    elif ethertype == 0x86dd:
        if len(packet) < offset + 40:
            report["short_headers"] += 1
            return
        if packet[offset] >> 4 != 6:
            report["malformed_headers"] += 1
            return
        protocol = packet[offset + 6]
        length = _unpack("!H", packet, offset + 4)[0]
        if length:
            packet = packet[:min(len(packet), offset + 40 + length)]
        offset += 40
        for _ in range(8):
            if protocol not in (0, 43, 44, 51, 60):
                break
            if len(packet) < offset + 8:
                report["short_headers"] += 1
                return
            following = packet[offset]
            step = 8 if protocol == 44 else ((packet[offset + 1] + 2) * 4 if protocol == 51 else (packet[offset + 1] + 1) * 8)
            if protocol == 44:
                fragment = bool(_unpack("!H", packet, offset + 2)[0] & 0xfff8)
            if len(packet) < offset + step:
                report["short_headers"] += 1
                return
            offset, protocol = offset + step, following
            if fragment:
                break
        if protocol in (0, 43, 44, 51, 60) and not fragment:
            report["extension_limit_packets"] += 1
            return
    else:
        return
    report["transport_protocols"][{6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6", 50: "ESP"}.get(protocol, "other")] += 1
    if fragment:
        report["noninitial_fragments"] += 1
        return
    need = 20 if protocol == 6 else 8 if protocol == 17 else 0
    if not need:
        return
    if len(packet) < offset + need:
        report["short_headers"] += 1
        return
    if protocol == 6:
        length = (packet[offset + 12] >> 4) * 4
        if length < 20:
            report["malformed_headers"] += 1
            return
        if len(packet) < offset + length:
            report["short_headers"] += 1
            return
    elif _unpack("!H", packet, offset + 4)[0] < 8:
        report["malformed_headers"] += 1
        return
    report["destination_ports"][_unpack("!H", packet, offset + 2)[0]] += 1


def _capture_accumulator() -> dict:
    return {"packets": 0, "captured_bytes": 0, "original_bytes": 0, "capture_truncated_packets": 0,
        "short_headers": 0, "malformed_headers": 0, "unsupported_link_packets": 0,
        "noninitial_fragments": 0, "extension_limit_packets": 0, "network_protocols": Counter(),
        "transport_protocols": Counter(), "destination_ports": Counter(), "first_timestamp": None, "last_timestamp": None}


def _add_packet(data, offset, captured, original, snaplen, linktype, timestamp, report):
    if captured > original or captured > 1024 * 1024 or (snaplen and captured > snaplen):
        raise StaticFormatError("Capture packet lengths violate bounds")
    packet = _range(data, offset, captured)
    report["packets"] += 1
    report["captured_bytes"] += captured
    report["original_bytes"] += original
    report["capture_truncated_packets"] += captured < original
    if timestamp is not None:
        report["first_timestamp"] = timestamp if report["first_timestamp"] is None else min(timestamp, report["first_timestamp"])
        report["last_timestamp"] = timestamp if report["last_timestamp"] is None else max(timestamp, report["last_timestamp"])
    _packet(packet, linktype, report)


def _pcap(data: bytes, maximum: int) -> dict:
    magic = {b"\xd4\xc3\xb2\xa1": ("<", 10**6), b"\xa1\xb2\xc3\xd4": (">", 10**6),
             b"\x4d\x3c\xb2\xa1": ("<", 10**9), b"\xa1\xb2\x3c\x4d": (">", 10**9)}
    endian, scale = magic[data[:4]]
    major, minor, reserved1, reserved2, snaplen, flags = _unpack(endian + "HHIIII", data, 4)
    if (major, minor) != (2, 4) or not 1 <= snaplen <= MAX_FILE_BYTES:
        raise StaticFormatError("Unsupported PCAP version or snapshot length")
    linktype, report, offset, truncated = flags & 0xffff, _capture_accumulator(), 24, False
    while offset < len(data) and report["packets"] < maximum:
        if len(data) - offset < 16:
            truncated = True
            break
        seconds, fraction, captured, original = _unpack(endian + "IIII", data, offset)
        if fraction >= scale or captured > original or captured > snaplen or captured > 1024 * 1024:
            raise StaticFormatError("Malformed PCAP packet header")
        if offset + 16 + captured > len(data):
            truncated = True
            break
        _add_packet(data, offset + 16, captured, original, snaplen, linktype, seconds + fraction / scale, report)
        offset += 16 + captured
    return {**report, "format": "PCAP", "link_types": [linktype], "snaplen": snaplen,
            "timestamp_unit": "nanoseconds" if scale == 10**9 else "microseconds",
            "truncated_file": truncated, "packet_limit_reached": report["packets"] == maximum and offset < len(data),
            "unprocessed_bytes": len(data) - offset}


def _pcapng_options(data, offset, end, endian):
    count = 0
    while offset < end:
        if end - offset < 4:
            raise StaticFormatError("Truncated PCAPNG option header")
        code, length = _unpack(endian + "HH", data, offset)
        offset += 4
        if code == 0:
            if length or any(data[offset:end]):
                raise StaticFormatError("Invalid PCAPNG end-of-options")
            return
        padded = (length + 3) & ~3
        if offset + padded > end or count >= 256:
            raise StaticFormatError("PCAPNG options exceed bounds")
        yield code, bytes(_range(data, offset, length))
        count += 1
        offset += padded


def _pcapng(data: bytes, maximum: int) -> dict:
    report, offset, endian, interfaces, sections = _capture_accumulator(), 0, None, [], 0
    linktypes, skipped, truncated = set(), Counter(), False
    blocks = 0
    while offset < len(data) and report["packets"] < maximum:
        if len(data) - offset < 12:
            truncated = True
            break
        section = data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a"
        if section:
            bom = data[offset + 8:offset + 12]
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bom)
            if endian is None:
                raise StaticFormatError("Invalid PCAPNG byte-order magic")
        if endian is None:
            raise StaticFormatError("PCAPNG must begin with a section header")
        kind, length = _unpack(endian + "II", data, offset)
        if length < (28 if section else 12) or length % 4 or length > 2 * 1024 * 1024:
            raise StaticFormatError("Invalid PCAPNG block length")
        if offset + length > len(data):
            truncated = True
            break
        if _unpack(endian + "I", data, offset + length - 4)[0] != length:
            raise StaticFormatError("PCAPNG repeated block length mismatch")
        start, end = offset + 8, offset + length - 4
        if section:
            major, minor = _unpack(endian + "HH", data, start + 4)
            if (major, minor) != (1, 0) or sections >= 16:
                raise StaticFormatError("Unsupported or excessive PCAPNG sections")
            sections += 1
            interfaces = []
            list(_pcapng_options(data, start + 16, end, endian))
        elif kind == 1:
            if end - start < 8 or len(interfaces) >= 64:
                raise StaticFormatError("Invalid PCAPNG interface")
            link, reserved, snaplen = _unpack(endian + "HHI", data, start)
            if snaplen > MAX_FILE_BYTES or reserved:
                raise StaticFormatError("Invalid PCAPNG interface bounds")
            scale, adjustment = 10**6, 0
            for code, value in _pcapng_options(data, start + 8, end, endian):
                if code == 9:
                    if len(value) != 1 or (value[0] & 127) > (63 if value[0] & 128 else 18):
                        raise StaticFormatError("Invalid PCAPNG timestamp resolution")
                    scale = (2 if value[0] & 128 else 10) ** (value[0] & 127)
                elif code == 14:
                    if len(value) != 8:
                        raise StaticFormatError("Invalid PCAPNG timestamp offset")
                    adjustment = struct.unpack(endian + "q", value)[0]
            interfaces.append((link, snaplen, scale, adjustment))
            linktypes.add(link)
        elif kind in (2, 6):
            if end - start < 20:
                raise StaticFormatError("Truncated PCAPNG packet header")
            if kind == 6:
                interface, high, low, captured, original = _unpack(endian + "IIIII", data, start)
            else:
                interface, drops, high, low, captured, original = _unpack(endian + "HHIIII", data, start)
            if interface >= len(interfaces) or start + 20 + ((captured + 3) & ~3) > end:
                raise StaticFormatError("PCAPNG packet references missing interface or data")
            link, snaplen, scale, adjustment = interfaces[interface]
            _add_packet(data, start + 20, captured, original, snaplen, link, ((high << 32) | low) / scale + adjustment, report)
            list(_pcapng_options(data, start + 20 + ((captured + 3) & ~3), end, endian))
        elif kind == 3:
            if not interfaces or end - start < 4:
                raise StaticFormatError("Invalid PCAPNG simple packet")
            original = _unpack(endian + "I", data, start)[0]
            link, snaplen, _, _ = interfaces[0]
            captured = min(original, snaplen or original)
            if start + 4 + ((captured + 3) & ~3) != end:
                raise StaticFormatError("PCAPNG simple packet length mismatch")
            _add_packet(data, start + 4, captured, original, snaplen, link, None, report)
        else:
            skipped[hex(kind)] += 1
        offset += length
        blocks += 1
        if blocks >= 100000:
            raise StaticFormatError("PCAPNG block count exceeds bounds")
    return {**report, "format": "PCAPNG", "sections": sections, "link_types": sorted(linktypes),
        "ignored_block_types": dict(skipped), "truncated_file": truncated,
        "packet_limit_reached": report["packets"] == maximum and offset < len(data), "unprocessed_bytes": len(data) - offset}


def inspect_pcap(data: bytes, *, max_packets: int = 10000) -> dict:
    _bounded(data)
    if not 1 <= max_packets <= 50000:
        raise StaticFormatError("Packet limit is invalid")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        result = _pcapng(data, max_packets)
    elif data[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
        result = _pcap(data, max_packets)
    else:
        raise StaticFormatError("Unsupported capture signature")
    result["destination_ports"] = [{"port": port, "packets": count} for port, count in sorted(result["destination_ports"].items(), key=lambda x: (-x[1], x[0]))[:64]]
    result["network_protocols"] = dict(sorted(result["network_protocols"].items()))
    result["transport_protocols"] = dict(sorted(result["transport_protocols"].items()))
    return {**_base(data, result["format"]), **result, "application_payload_decoded": False,
            "packet_payloads_included": False, "endpoint_addresses_included": False, "name_resolution_performed": False,
            "reassembly_performed": False}


def _varint(data, offset: int, end: int) -> tuple[int, int]:
    value = 0
    for index in range(9):
        if offset >= end:
            raise StaticFormatError("Truncated SQLite varint")
        byte = data[offset]
        offset += 1
        if index == 8:
            return (value << 8) | byte, offset
        value = (value << 7) | (byte & 127)
        if byte < 128:
            return value, offset
    raise StaticFormatError("Invalid SQLite varint")


class SQLiteReader:
    """Read sqlite_schema and count physical B-tree entries without running SQL."""
    def __init__(self, data: bytes, max_pages: int):
        if data[:16] != b"SQLite format 3\0":
            raise StaticFormatError("Invalid SQLite 3 signature")
        _range(data, 0, 100)
        size = _unpack(">H", data, 16)[0]
        self.page_size = 65536 if size == 1 else size
        self.data = data
        if (self.page_size < 512 or self.page_size > 65536 or self.page_size & (self.page_size - 1)
                or len(data) % self.page_size or data[18] not in (1, 2) or data[19] not in (1, 2)
                or data[21:24] != b"\x40\x20\x20"):
            raise StaticFormatError("Invalid SQLite page geometry or format header")
        self.usable = self.page_size - data[20]
        self.pages = len(data) // self.page_size
        self.remaining = max_pages
        self.visited = set()
        if self.usable < 480:
            raise StaticFormatError("SQLite reserved page space exceeds bounds")
        encoding = _unpack(">I", data, 56)[0]
        if encoding not in (1, 2, 3):
            raise StaticFormatError("Unsupported SQLite text encoding")
        self.encoding = {1: "utf-8", 2: "utf-16le", 3: "utf-16be"}[encoding]

    def page(self, number):
        if not 1 <= number <= self.pages:
            raise StaticFormatError("SQLite page number exceeds file bounds")
        return _range(self.data, (number - 1) * self.page_size, self.usable)

    def header(self, number):
        page = self.page(number)
        start = 100 if number == 1 else 0
        kind = page[start]
        if kind not in (2, 5, 10, 13):
            raise StaticFormatError("Unsupported SQLite B-tree page type")
        header = 12 if kind in (2, 5) else 8
        count = _unpack(">H", page, start + 3)[0]
        cell_start = _unpack(">H", page, start + 5)[0] or 65536
        pointers_end = start + header + count * 2
        if not pointers_end <= cell_start <= self.usable:
            raise StaticFormatError("SQLite B-tree cell array overlaps content")
        pointers = [_unpack(">H", page, start + header + i * 2)[0] for i in range(count)]
        if len(set(pointers)) != len(pointers) or any(p < cell_start or p >= self.usable for p in pointers):
            raise StaticFormatError("Invalid SQLite cell pointer")
        right = _unpack(">I", page, start + 8)[0] if header == 12 else None
        return page, kind, pointers, right

    def payload(self, page, offset, length):
        if not 1 <= length <= 65536:
            raise StaticFormatError("SQLite schema record exceeds bounds")
        maximum = self.usable - 35
        minimum = ((self.usable - 12) * 32 // 255) - 23
        local = length
        if length > maximum:
            local = minimum + (length - minimum) % (self.usable - 4)
            if local > maximum:
                local = minimum
        output = bytearray(_range(page, offset, local))
        if local < length:
            next_page = _unpack(">I", page, offset + local)[0]
            seen = set()
            while len(output) < length:
                if next_page in seen or len(seen) >= 256 or self.remaining <= 0:
                    raise StaticFormatError("SQLite overflow chain exceeds bounds or cycles")
                seen.add(next_page)
                self.remaining -= 1
                block = self.page(next_page)
                next_page = _unpack(">I", block)[0]
                output.extend(block[4:4 + min(length - len(output), self.usable - 4)])
            if next_page:
                raise StaticFormatError("SQLite overflow chain has an unexpected tail")
        return bytes(output)

    def record(self, payload):
        header_size, offset = _varint(payload, 0, len(payload))
        if not offset <= header_size <= len(payload):
            raise StaticFormatError("Invalid SQLite record header")
        serials = []
        while offset < header_size:
            serial, offset = _varint(payload, offset, header_size)
            serials.append(serial)
            if len(serials) > 5:
                raise StaticFormatError("SQLite schema record has unexpected columns")
        if len(serials) != 5:
            raise StaticFormatError("SQLite schema record requires five columns")
        offset, values = header_size, []
        for serial in serials:
            if serial in (0, 8, 9):
                values.append({0: None, 8: 0, 9: 1}[serial])
                continue
            if serial in (10, 11):
                raise StaticFormatError("Reserved SQLite serial type")
            size = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8}.get(serial, (serial - 12) // 2)
            raw = bytes(_range(payload, offset, size))
            offset += size
            if serial <= 6:
                values.append(int.from_bytes(raw, "big", signed=True))
            elif serial == 7:
                values.append(struct.unpack(">d", raw)[0])
            elif serial % 2:
                try:
                    values.append(raw.decode(self.encoding, "strict"))
                except UnicodeError:
                    raise StaticFormatError("Invalid SQLite schema text encoding") from None
            else:
                values.append(raw)
        if offset != len(payload):
            raise StaticFormatError("SQLite schema record has trailing data")
        return values

    def schema(self):
        stack, seen, output = [(1, 0)], set(), []
        while stack:
            number, depth = stack.pop()
            if number in seen or depth > 32 or len(seen) >= 256 or self.remaining <= 0:
                raise StaticFormatError("SQLite schema tree exceeds bounds or cycles")
            seen.add(number)
            self.remaining -= 1
            page, kind, pointers, right = self.header(number)
            if kind == 5:
                stack.append((right, depth + 1))
                stack.extend((_unpack(">I", page, p)[0], depth + 1) for p in reversed(pointers))
            elif kind == 13:
                for pointer in pointers:
                    length, cursor = _varint(page, pointer, self.usable)
                    rowid, cursor = _varint(page, cursor, self.usable)
                    values = self.record(self.payload(page, cursor, length))
                    kind_name, name, table, root, sql = values
                    if (kind_name not in {"table", "index", "view", "trigger"} or not isinstance(name, str)
                            or not isinstance(table, str) or type(root) is not int or not 0 <= root <= self.pages
                            or (sql is not None and not isinstance(sql, str)) or len(name) > 512 or len(table) > 512):
                        raise StaticFormatError("Invalid SQLite schema row")
                    output.append({"type": kind_name, "name": name, "table": table, "root_page": root, "sql": sql})
                    if len(output) > 256:
                        raise StaticFormatError("SQLite schema object count exceeds bounds")
            else:
                raise StaticFormatError("SQLite schema must use a table B-tree")
        self.visited.update(seen)
        return output

    def count(self, root):
        stack, seen, total, family = [(root, 0)], set(), 0, None
        while stack:
            if self.remaining <= 0:
                return {"row_count_lower_bound": total, "exact": False, "pages_scanned": len(seen)}
            number, depth = stack.pop()
            if number in seen or number in self.visited or depth > 32:
                raise StaticFormatError("SQLite B-tree overlaps, cycles or exceeds depth")
            seen.add(number)
            self.remaining -= 1
            page, kind, pointers, right = self.header(number)
            current_family = "table" if kind in (5, 13) else "index"
            if family is not None and current_family != family:
                raise StaticFormatError("Mixed SQLite B-tree families")
            family = current_family
            total += len(pointers) if kind != 5 else 0
            if kind in (2, 5):
                stack.append((right, depth + 1))
                stack.extend((_unpack(">I", page, pointer)[0], depth + 1) for pointer in reversed(pointers))
        self.visited.update(seen)
        return {"row_count_lower_bound": total, "exact": True, "pages_scanned": len(seen), "btree_family": family}


def inspect_sqlite(data: bytes, *, include_schema_sql: bool = False, max_pages: int = 2048) -> dict:
    _bounded(data)
    if not 1 <= max_pages <= 8192:
        raise StaticFormatError("SQLite page budget is invalid")
    reader = SQLiteReader(data, max_pages)
    objects = reader.schema()
    for item in objects:
        sql = item.pop("sql")
        item["definition_sha256"] = hashlib.sha256(sql.encode()).hexdigest() if sql is not None else None
        if include_schema_sql and sql is not None:
            item["schema_sql"] = sql[:16384]
            item["schema_sql_truncated"] = len(sql) > 16384
        if item["type"] == "table" and item["root_page"]:
            item.update(reader.count(item["root_page"]))
        elif item["type"] == "table":
            item.update(row_count_lower_bound=None, exact=False, reason="virtual_table_not_executed")
    objects.sort(key=lambda x: (x["type"], x["name"]))
    return {**_base(data, "SQLite3"), "page_size": reader.page_size, "file_pages": reader.pages,
        "header_page_count": _unpack(">I", data, 28)[0], "freelist_pages": _unpack(">I", data, 36)[0],
        "text_encoding": reader.encoding, "schema_format": _unpack(">I", data, 44)[0],
        "user_version": _unpack(">I", data, 60)[0], "application_id": _unpack(">I", data, 68)[0],
        "write_version": data[18], "read_version": data[19], "objects": objects,
        "pages_budget_used": max_pages - reader.remaining, "row_values_included": False,
        "sql_executed": False, "extensions_loaded": False, "integrity_check_performed": False,
        "snapshot_scope": "main_file_only; WAL/journal state and transactional freshness are not established"}


def ingestion_pages(data: bytes, mime: str) -> list[tuple[int, str, str]]:
    if mime not in MIMES:
        raise StaticFormatError("Unsupported binary-ingestion MIME type")
    if mime in PCAP_MIMES or (mime in BINARY_MIMES and data[:4] in {b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}):
        report = inspect_pcap(data, max_packets=10000)
    elif mime in SQLITE_MIMES or (mime in BINARY_MIMES and data.startswith(b"SQLite format 3\0")):
        report = inspect_sqlite(data, max_pages=2048)
    else:
        report = inspect_binary(data, max_symbols=128)
    # Ingestion never includes raw strings, SQL definitions, row values, packet
    # payloads, or a decompilation. User-selected operations can request bounded
    # source strings/definitions explicitly; all material retains source lineage.
    text = json.dumps(report, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    if len(text) > 512000:
        raise StaticFormatError("Static ingestion report exceeds bounds")
    return [(1, text, VERSION)]


async def source_bytes(ctx, file_id: UUID, allowed: frozenset[str], maximum: int = MAX_FILE_BYTES) -> bytes:
    descriptor = await ctx.store.describe(file_id, kind="source.file")
    metadata = descriptor["metadata"]
    if (metadata.get("mime_type") not in allowed or type(metadata.get("size_bytes")) is not int
            or not 1 <= metadata["size_bytes"] <= maximum or not re.fullmatch(r"[0-9a-f]{64}", metadata.get("sha256", ""))):
        raise StaticFormatError("Source metadata violates analysis MIME, digest or size policy")
    raw = await ctx.file_bytes(file_id)
    if not isinstance(raw, bytes) or len(raw) != metadata["size_bytes"] or hashlib.sha256(raw).hexdigest() != metadata["sha256"]:
        raise StaticFormatError("Source bytes changed during authorized read")
    return raw


# This fixed source is evaluated only inside the separately enrolled gVisor
# image. The host never invokes these tools or compiles generated source.
ANALYZER_PROGRAM = r'''import hashlib, json, os, re, subprocess
from collections import Counter
from pathlib import Path
subject = Path('/input/data/subject.bin')
mode = json.loads(Path('/input/data/mode.json').read_text())['analyzer']
digest = hashlib.sha256(subject.read_bytes()).hexdigest()
out = Path('/out/report.json')
if mode == 'tshark':
    command = ['/usr/bin/tshark', '-n', '-r', str(subject), '-c', '2000', '-T', 'fields',
               '-E', 'occurrence=f', '-e', 'frame.len', '-e', 'frame.protocols']
    result = subprocess.run(command, capture_output=True, timeout=40, check=False)
    if result.returncode or len(result.stdout) > 262144:
        raise RuntimeError('Isolated tshark did not produce a bounded successful result')
    protocols, packets, size = Counter(), 0, 0
    for line in result.stdout.decode('utf-8', 'strict').splitlines():
        fields = line.split('\t')
        if len(fields) != 2 or not fields[0].isdigit() or not re.fullmatch(r'[A-Za-z0-9_.:-]{0,1024}', fields[1]):
            raise ValueError('Unexpected isolated analyzer fields')
        packets += 1
        size += int(fields[0])
        protocols.update(set(fields[1].split(':')))
    report = {'analyzer': 'tshark', 'packets_inspected': packets, 'packet_limit': 2000,
              'reported_frame_bytes': size, 'protocol_counts': dict(sorted(protocols.items())),
              'payloads_included': False, 'addresses_included': False}
elif mode == 'ghidra':
    Path('/tmp/project').mkdir()
    env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'LANG': 'C.UTF-8',
           'JAVA_TOOL_OPTIONS': '-Xmx256m -XX:ActiveProcessorCount=1 -Duser.home=/tmp'}
    command = ['/opt/ghidra/support/analyzeHeadless', '/tmp/project', 'inspection',
               '-import', str(subject), '-readOnly', '-deleteProject', '-max-cpu', '1',
               '-analysisTimeoutPerFile', '15', '-scriptPath', '/opt/skylee-analysis',
               '-postScript', 'BoundedFunctions.java', '-log', '/tmp/analysis.log',
               '-scriptlog', '/tmp/script.log']
    result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=env, timeout=45, check=False)
    if result.returncode or not out.is_file() or out.stat().st_size > 262144:
        raise RuntimeError('Isolated Ghidra did not produce a bounded successful result')
    report = json.loads(out.read_text())
    if report.get('analyzer') != 'ghidra':
        raise ValueError('Unexpected isolated analyzer report')
else:
    raise ValueError('Unknown fixed analyzer')
report.update(input_sha256=digest, network_enabled=False, sample_executed=False,
              trust='untrusted_isolated_tool_output')
out.write_text(json.dumps(report, sort_keys=True, separators=(',', ':')))
print(json.dumps({'report': 'report.json', 'analyzer': mode, 'input_sha256': digest}))
'''


class AnalysisPolicy(Request):
    analyzer: Literal["tshark", "ghidra"]
    tenant_id: UUID
    owner_id: UUID
    image: str = Field(pattern=r"^[^\s]+@sha256:[0-9a-f]{64}$", max_length=256)
    program_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expires: datetime

    @model_validator(mode="after")
    def aware(self):
        if self.expires.tzinfo is None:
            raise ValueError("Analyzer enrollment requires timezone-aware expiry")
        return self


def analyzer_policy(ctx, analyzer: str) -> AnalysisPolicy:
    from .connectors import strict_json
    configured = getattr(ctx.settings, "analysis_policies", None)
    if configured is None:
        configured = os.environ.get("SKYLEE_ANALYZERS_JSON", "[]")
    if isinstance(configured, str):
        configured = strict_json(configured.encode(), 65536)
    if not isinstance(configured, list) or len(configured) > 64:
        raise ValueError("Analyzer registry exceeds bounds")
    policies = [x if isinstance(x, AnalysisPolicy) else AnalysisPolicy.model_validate(x) for x in configured]
    matching = [x for x in policies if x.analyzer == analyzer and x.tenant_id == ctx.tenant and x.owner_id == ctx.owner]
    if len(matching) != 1:
        raise PermissionError("No unique operator-enrolled isolated analyzer is available")
    policy = matching[0]
    if (policy.expires <= datetime.now(timezone.utc) or policy.image != os.getenv("SKYLEE_SANDBOX_IMAGE")
            or policy.program_sha256 != hashlib.sha256(ANALYZER_PROGRAM.encode()).hexdigest()):
        raise PermissionError("Analyzer image, fixed program or approval is unavailable")
    # This helper runs before execution and again after its response. The final
    # task publication must also remain inside the same approved time window.
    ctx.require_valid_until(policy.expires)
    return policy


async def _deep(ctx, request: DeepInspect) -> dict:
    from . import sandbox
    from .connectors import strict_json
    policy = analyzer_policy(ctx, request.analyzer)
    await ctx.require_consent("artifact_execution")
    allowed = PCAP_MIMES | {"application/octet-stream"} if request.analyzer == "tshark" else BINARY_MIMES
    raw = await source_bytes(ctx, request.file_id, allowed, MAX_DEEP_BYTES)
    # Validate the signature with the bounded local reader before handing bytes
    # to a more complex isolated native parser.
    preliminary = inspect_pcap(raw, max_packets=1) if request.analyzer == "tshark" else inspect_binary(raw, max_symbols=1)
    if request.analyzer == "ghidra" and preliminary["format"] not in {"ELF", "PE"}:
        raise StaticFormatError("Ghidra enrollment accepts ELF and PE inputs only")
    spec = sandbox.SandboxRequest(program=ANALYZER_PROGRAM, inputs={
        "subject.bin": base64.b64encode(raw).decode(),
        "mode.json": base64.b64encode(json.dumps({"analyzer": request.analyzer}).encode()).decode()},
        limits=sandbox.SandboxLimits(wall_seconds=55, memory_mb=512, cpu_millis=1000, pids=64,
            output_bytes=4096, artifact_bytes=262144, artifact_count=1))
    async with scoped(ctx.pool, ctx.tenant) as db:
        await ctx.fence(db)
    reply = await sandbox.execute(spec)
    if reply["status"] != "completed" or reply["image"] != policy.image:
        raise ValueError("Isolated analysis did not complete; no host fallback is available")
    artifacts = reply["artifacts"]
    if len(artifacts) != 1 or artifacts[0]["path"] != "report.json":
        raise ValueError("Isolated analyzer returned an unexpected artifact")
    report = strict_json(base64.b64decode(artifacts[0]["content_base64"], validate=True), 262144)
    if (not isinstance(report, dict) or report.get("analyzer") != request.analyzer
            or report.get("input_sha256") != hashlib.sha256(raw).hexdigest()
            or report.get("sample_executed") is not False or report.get("network_enabled") is not False):
        raise ValueError("Isolated report is not bound to the selected source and mode")
    if analyzer_policy(ctx, request.analyzer).model_dump(mode="json") != policy.model_dump(mode="json"):
        raise PermissionError("Analyzer enrollment changed during execution")
    await ctx.require_consent("artifact_execution")
    return {"version": VERSION, "analysis": report, "runtime": reply["runtime"],
            "runtime_sha256": reply["runtime_sha256"], "image": reply["image"],
            "program_sha256": policy.program_sha256, "request_sha256": reply["request_sha256"],
            "elapsed_ms": reply["elapsed_ms"], "external_inference": False,
            "assurance": "configured_software_isolation_not_hardware_attestation"}


async def perform(ctx, operation: str, payload: dict) -> dict:
    if operation not in OPERATIONS:
        raise StaticFormatError("Unknown file analysis operation")
    request = OPERATIONS[operation].model_validate(payload)
    if operation == "analysis.deep":
        result = await _deep(ctx, request)
    else:
        allowed = BINARY_MIMES if operation == "binary.inspect" else (PCAP_MIMES | {"application/octet-stream"} if operation == "pcap.inspect" else SQLITE_MIMES | {"application/octet-stream"})
        raw = await source_bytes(ctx, request.file_id, allowed)
        if operation == "binary.inspect":
            result = await asyncio.to_thread(inspect_binary, raw, include_strings=request.include_strings,
                                            max_strings=request.max_strings, max_symbols=request.max_symbols)
        elif operation == "pcap.inspect":
            result = await asyncio.to_thread(inspect_pcap, raw, max_packets=request.max_packets)
        else:
            result = await asyncio.to_thread(inspect_sqlite, raw, include_schema_sql=request.include_schema_sql,
                                            max_pages=request.max_pages)
    result["source_file_id"] = str(request.file_id)
    rid = await ctx.store.create(operation + ".report", result, parents=[request.file_id],
                                 metadata={"version": VERSION, "source_file_ids": [str(request.file_id)]})
    return {"record_id": str(rid), **result}
