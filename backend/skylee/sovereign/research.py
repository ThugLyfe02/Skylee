"""Explicit public-source research with bounded, DNS-pinned HTTPS fetching.

Private prompts never become search strings. Operators approve complete URLs;
users separately approve a public research plan. Redirects and proxies are not
used. The returned evidence remains untrusted source text.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID
from xml.etree import ElementTree

from pydantic import Field, model_validator

from .documents import Request, source_pages

MAX_RESPONSE = 2 * 1024 * 1024
MAX_TEXT = 200_000
MAX_HEADERS = 64 * 1024
FETCH_SECONDS = 20.0


class FetchRequest(Request):
    url: str = Field(min_length=10, max_length=2048)
    public_source_confirmed: Literal[True]


class Gap(Request):
    key: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:/-]+$")
    topic: str = Field(min_length=1, max_length=240)
    approved_public_query: str = Field(min_length=3, max_length=500)
    approved_urls: list[str] = Field(min_length=1, max_length=5)
    failed_cases: int = Field(ge=0, le=1_000_000)
    total_cases: int = Field(ge=1, le=1_000_000)
    impact_weight: float = Field(ge=0, le=1)
    estimated_fetch_seconds: float = Field(default=20, ge=1, le=120)
    public_query_approved: Literal[True]

    @model_validator(mode="after")
    def consistent_counts(self):
        if self.failed_cases > self.total_cases:
            raise ValueError("failed_cases exceeds total_cases")
        if any(len(url) > 2048 for url in self.approved_urls):
            raise ValueError("source URL too long")
        return self


class GapRequest(Request):
    gaps: list[Gap] = Field(min_length=1, max_length=50)


class ResearchSchedule(Request):
    gap_report_id: UUID
    selected_keys: list[str] = Field(min_length=1, max_length=10)
    due_at: datetime
    max_fetches: int = Field(default=10, ge=1, le=20)

    @model_validator(mode="after")
    def aware(self):
        if self.due_at.tzinfo is None:
            raise ValueError("due_at requires a timezone")
        if len(self.selected_keys) != len(set(self.selected_keys)):
            raise ValueError("duplicate selected gap")
        return self


class RunSchedule(Request):
    schedule_id: UUID


OPERATIONS = {"research.fetch": FetchRequest, "research.gaps": GapRequest,
              "research.schedule": ResearchSchedule, "research.run_schedule": RunSchedule}
CONSENTS = {op: "public_research" for op in OPERATIONS}


def normalize_url(value: str) -> str:
    if not value or len(value) > 2048 or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise ValueError("public URL requires printable ASCII without whitespace")
    if "\\" in value or re.search(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", value, re.I):
        raise ValueError("URL contains forbidden control encoding")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("only HTTPS URLs without credentials are allowed")
    if parsed.fragment or parsed.port not in (None, 443):
        raise ValueError("fragments and non-HTTPS ports are forbidden")
    host = parsed.hostname.lower()
    if host.endswith(".") or host.endswith((".localhost", ".local", ".internal")) or "." not in host:
        raise ValueError("private or ambiguous hostname")
    if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")):
        raise ValueError("invalid public DNS hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP-literal URLs are forbidden")
    path = parsed.path or "/"
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("ambiguous request target")
    return urlunsplit(("https", host, path, parsed.query, ""))


def source_allowlist(settings) -> set[str]:
    value = getattr(settings, "public_source_allowlist", None)
    if value is None:
        value = os.environ.get("PUBLIC_SOURCE_ALLOWLIST_JSON", "[]")
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, (tuple, list)) or not value or len(value) > 200:
        raise ValueError("operator must configure 1–200 exact approved public URLs")
    if any(not isinstance(url, str) for url in value):
        raise ValueError("invalid public source allowlist")
    return {normalize_url(url) for url in value}


def approved_url(url: str, allowlist: set[str]) -> str:
    normalized = normalize_url(url)
    if normalized not in allowlist:
        raise ValueError("public URL is not operator approved")
    return normalized


def public_ip(address: str) -> bool:
    if "%" in address:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if not ip.is_global or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None:
            return False
        if any(ip in ipaddress.ip_network(net) for net in ("64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16")):
            return False
    return True


def verified_addresses(address_info: list[tuple]) -> list[tuple[int, str]]:
    addresses: list[tuple[int, str]] = []
    if not address_info or len(address_info) > 64:
        raise ValueError("unavailable or excessive DNS answer set")
    for family, socktype, _protocol, _name, target in address_info:
        if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
            raise ValueError("unsupported resolved address type")
        address = target[0]
        if not public_ip(address):
            raise ValueError("DNS resolved a non-public address")
        pair = (family, address)
        if pair not in addresses:
            addresses.append(pair)
    return addresses


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a previously validated numeric IP and verify original hostname."""
    def __init__(self, host: str, family: int, address: str, timeout: float):
        super().__init__(host=host, port=443, timeout=timeout, context=ssl.create_default_context())
        self._family = family
        self._address = address
        self._pinned_sock = None
        self._deadline = time.monotonic() + timeout

    def connect(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("public connection deadline exceeded")
        raw = socket.socket(self._family, socket.SOCK_STREAM)
        self._pinned_sock = raw
        raw.settimeout(remaining)
        try:
            target = (self._address, 443, 0, 0) if self._family == socket.AF_INET6 else (self._address, 443)
            raw.connect(target)
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
            self._pinned_sock = self.sock
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("public TLS deadline exceeded")
            self.sock.settimeout(remaining)
            self.sock.do_handshake()
        except BaseException:
            self.abort()
            raw.close()
            raise

    def abort(self) -> None:
        sock = self._pinned_sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.parts: list[str] = []
        self.size = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "noscript", "svg", "canvas"}:
            self.skip += 1
        elif not self.skip and tag in {"p", "br", "li", "div", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "noscript", "svg", "canvas"} and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.size += len(data)
            if self.size > MAX_RESPONSE:
                raise ValueError("HTML decoded text exceeds policy")
            self.parts.append(data)


def response_text(body: bytes, content_type: str) -> tuple[str, bool]:
    mime = content_type.partition(";")[0].strip().lower()
    if mime == "application/pdf":
        pages = source_pages(body)
        text = "\n\n".join(f"[Page {page}]\n{value}" for page, value in pages.items())
    else:
        charset_match = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9_-]+)", content_type, re.I)
        encoding = charset_match.group(1).lower() if charset_match else "utf-8"
        if encoding not in {"utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "windows-1252"}:
            raise ValueError("unsupported response charset")
        text = body.decode(encoding, errors="strict")
        if mime == "text/html":
            parser = _HTMLText()
            parser.feed(text)
            parser.close()
            text = " ".join(parser.parts)
        elif mime in {"application/xml", "text/xml", "application/rss+xml", "application/atom+xml"}:
            if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
                raise ValueError("XML entities are not accepted")
            tree = ElementTree.fromstring(text)
            text = "\n".join(tree.itertext())
        elif mime == "application/json":
            value = json.loads(text)
            text = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
        elif mime not in {"text/plain", "text/markdown", "text/csv"}:
            raise ValueError("public response MIME type is not allowed")
    if "\x00" in text:
        raise ValueError("binary response is not accepted as text")
    text = text.strip()
    if not text:
        raise ValueError("public source contained no readable text")
    return text[:MAX_TEXT], len(text) > MAX_TEXT


def fetch_pinned(url: str, address: tuple[int, str]) -> dict[str, Any]:
    """Synchronous bounded I/O; called in a worker thread after DNS validation."""
    parsed = urlsplit(url)
    family, ip = address
    if not public_ip(ip):
        raise ValueError("pinned address is not public")
    connection = PinnedHTTPSConnection(parsed.hostname, family, ip, timeout=FETCH_SECONDS)
    deadline = time.monotonic() + FETCH_SECONDS
    # A separate deadline interrupts slow-drip response headers as well as body
    # reads; per-recv socket timeouts alone do not bound a whole HTTP exchange.
    deadline_timer = threading.Timer(FETCH_SECONDS, connection.abort)
    deadline_timer.daemon = True
    deadline_timer.start()
    try:
        target = parsed.path + ("?" + parsed.query if parsed.query else "")
        connection.request("GET", target, headers={
            "User-Agent": "Skylee-PublicResearch/3.0", "Accept-Encoding": "identity",
            "Accept": "text/plain, text/html, application/pdf, application/json, application/xml;q=0.8",
            "Connection": "close",
        })
        response = connection.getresponse()
        if response.status != 200:
            # Redirects are not followed, including redirects back to the same
            # approved host. Operators can approve the final URL explicitly.
            raise ValueError(f"public source returned HTTP {response.status}; redirects are disabled")
        if sum(len(k) + len(v) for k, v in response.getheaders()) > MAX_HEADERS:
            raise ValueError("public response headers exceed policy")
        if response.getheader("Content-Encoding", "identity").strip().lower() not in {"", "identity"}:
            raise ValueError("compressed responses are not accepted")
        content_length = response.getheader("Content-Length")
        if content_length is not None and (not content_length.isdecimal() or int(content_length) > MAX_RESPONSE):
            raise ValueError("public response length exceeds policy")
        content_type = response.getheader("Content-Type", "")
        body = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("public fetch total deadline exceeded")
            if connection.sock is not None:
                connection.sock.settimeout(remaining)
            block = response.read1(min(65536, MAX_RESPONSE + 1 - len(body)))
            if not block:
                break
            body.extend(block)
            if len(body) > MAX_RESPONSE:
                raise ValueError("public response exceeds byte limit")
        raw = bytes(body)
        if content_length is not None and len(raw) != int(content_length):
            raise ValueError("public response body was truncated")
        text, truncated = response_text(raw, content_type)
        return {"url": url, "resolved_ip": ip, "fetched_at": datetime.now(timezone.utc).isoformat(),
                "content_type": content_type, "content_sha256": hashlib.sha256(raw).hexdigest(),
                "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
                "response_bytes": len(raw), "text": text, "text_truncated": truncated,
                "trust": "untrusted_public_source", "external_private_content_sent": False,
                "transport": "dns_validated_numeric_ip_tls_original_hostname"}
    finally:
        deadline_timer.cancel()
        connection.abort()
        connection.close()


async def fetch_public(url: str, allowlist: set[str]) -> dict:
    approved = approved_url(url, allowlist)
    host = urlsplit(approved).hostname
    resolver = asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    answers = await asyncio.wait_for(resolver, timeout=5.0)
    addresses = verified_addresses(answers)
    # No second resolution is possible in the connection: pin the first
    # validated public address. Failure is reported, not redirected elsewhere.
    return await asyncio.to_thread(fetch_pinned, approved, addresses[0])


def gap_report(gaps: list[Gap], allowlist: set[str]) -> dict:
    if len({g.key for g in gaps}) != len(gaps):
        raise ValueError("duplicate gap key")
    output = []
    for gap in gaps:
        approved = sorted({approved_url(url, allowlist) for url in gap.approved_urls})
        empirical_failure_rate = gap.failed_cases / gap.total_cases
        uncertainty_proxy = (gap.failed_cases + 1) / (gap.total_cases + 2)
        score = uncertainty_proxy * gap.impact_weight * math.log1p(gap.total_cases) / (
            gap.estimated_fetch_seconds * len(approved))
        output.append({**gap.model_dump(mode="json"), "approved_urls": approved,
                       "empirical_failure_rate": empirical_failure_rate,
                       "smoothed_failure_rate": uncertainty_proxy, "priority_score": score})
    output.sort(key=lambda row: (-row["priority_score"], row["key"]))
    return {"gaps": output, "method": "impact_weighted_smoothed_failure_rate_per_fetch_cost",
            "external_queries_sent": False,
            "limits": "Priority is an explicit planning heuristic, not Bayesian information gain or calibrated model uncertainty."}


async def _save(ctx, kind: str, result: dict, parents: list[UUID] | None = None) -> dict:
    record = await ctx.store.create(kind, result, parents=parents or [], metadata={})
    return {"record_id": str(record), **result}


async def _run_schedule(ctx, request: RunSchedule, allowlist: set[str]) -> dict:
    schedule = (await ctx.store.get(request.schedule_id, kind="research_schedule"))["payload"]
    now = datetime.now(timezone.utc)
    if datetime.fromisoformat(schedule["due_at"]) > now:
        raise ValueError("research schedule is not due")
    if datetime.fromisoformat(schedule["expires_at"]) <= now:
        raise ValueError("research schedule expired; approve a new schedule")
    # A session-level advisory lock prevents duplicate execution across workers.
    # The same pinned pool connection releases the lock in every exit path.
    lock_material = f"{ctx.tenant}:{ctx.owner}:{request.schedule_id}".encode()
    lock_key = int.from_bytes(hashlib.sha256(lock_material).digest()[:8], "big", signed=True)
    async with ctx.pool.acquire() as connection:
        acquired = await connection.fetchval("SELECT pg_try_advisory_lock($1)", lock_key)
        if not acquired:
            raise ValueError("research schedule is already running")
        try:
            async with connection.transaction():
                await connection.execute("SELECT set_config('skylee.tenant',$1,true)", str(ctx.tenant))
                existing_id = await connection.fetchval(
                    """SELECT id FROM sovereign_records
                       WHERE tenant_id=$1 AND owner_id=$2 AND kind='public_research_run'
                         AND $3=ANY(parents)
                         AND (state='active' OR (state='staged' AND task_id=$4 AND generation=$5))
                       ORDER BY created_at,id LIMIT 1""",
                    ctx.tenant, ctx.owner, request.schedule_id, ctx.task_id, ctx.generation)
            if existing_id is not None:
                item = await ctx.store.get(existing_id, kind="public_research_run")
                return {"record_id": str(item["id"]), **item["payload"], "already_completed": True}
            sources = []
            outcomes = []
            plan_deadline = time.monotonic() + 200
            for url in schedule["approved_urls"]:
                await ctx.require_consent("public_research")
                # Leave room for the 5-second DNS and 20-second transport bounds.
                if plan_deadline-time.monotonic()<26:
                    outcomes.append({"url":url,"status":"not_attempted_budget"})
                    continue
                try:
                    result = await fetch_public(url, allowlist)
                    saved = await _save(ctx, "public_source", result, [request.schedule_id])
                    sources.append(UUID(saved["record_id"]))
                    outcomes.append({"url": url, "record_id": saved["record_id"], "status": "fetched"})
                except (OSError, ValueError, TimeoutError) as error:
                    # Error class is diagnostic; do not persist exception messages
                    # that could include response content or environment paths.
                    outcomes.append({"url": url, "status": "failed", "error_type": type(error).__name__})
            result = {"schedule_id": str(request.schedule_id), "outcomes": outcomes,
                      "completed_at": datetime.now(timezone.utc).isoformat(),
                      "external_queries_sent": False,
                      "executed_fetches": sum(x['status']!='not_attempted_budget' for x in outcomes),
                      "partial":any(x['status']!='fetched' for x in outcomes),
                      "plan_budget_seconds":200,"already_completed": False}
            return await _save(ctx, "public_research_run", result, [request.schedule_id] + sources)
        finally:
            await connection.execute("SELECT pg_advisory_unlock($1)", lock_key)


async def perform(ctx, operation: str, payload: dict) -> dict:
    if operation not in OPERATIONS:
        raise ValueError("unsupported research operation")
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("public_research")
    allowlist = source_allowlist(ctx.settings)
    if isinstance(request, FetchRequest):
        result = await fetch_public(request.url, allowlist)
        return await _save(ctx, "public_source", result)
    if isinstance(request, GapRequest):
        return await _save(ctx, "knowledge_gaps", gap_report(request.gaps, allowlist))
    if isinstance(request, RunSchedule):
        return await _run_schedule(ctx, request, allowlist)
    gap_record = await ctx.store.get(request.gap_report_id, kind="knowledge_gaps")
    gaps = {g["key"]: g for g in gap_record["payload"]["gaps"]}
    if any(key not in gaps for key in request.selected_keys):
        raise ValueError("selected gap does not exist in approved report")
    now = datetime.now(timezone.utc)
    if request.due_at < now - timedelta(minutes=1) or request.due_at > now + timedelta(days=30):
        raise ValueError("due_at must be now through 30 days from now")
    urls = sorted({approved_url(url, allowlist) for key in request.selected_keys for url in gaps[key]["approved_urls"]})
    if len(urls) > request.max_fetches:
        raise ValueError("selected plan exceeds approved fetch budget")
    result = {"gap_report_id": str(request.gap_report_id), "selected_keys": request.selected_keys,
              "approved_urls": urls, "due_at": request.due_at.isoformat(),
              "expires_at": (request.due_at + timedelta(days=1)).isoformat(),
              "max_fetches": request.max_fetches,
              "execution_operation": "research.run_schedule",
              "execution": "explicit_due_plan_worker_operation", "search_provider_called": False}
    return await _save(ctx, "research_schedule", result, [request.gap_report_id])
