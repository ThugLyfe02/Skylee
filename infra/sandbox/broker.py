"""Dedicated execution-host broker. Run through main() to enforce mutual TLS.

This service belongs on an isolated execution host. It owns local container
control; gateway and inference workers never receive that capability.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import tempfile
import time
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError

from skylee.sovereign.sandbox import (MAX_RESPONSE_BYTES, SandboxRequest, SandboxUnavailable,
                                    decode_file, digest, safe_path, validate_response)


REQUEST_CAP = 7 * 1024 * 1024
admission = asyncio.Semaphore(2)
DOCKER = os.getenv("SKYLEE_SANDBOX_DOCKER", "/usr/bin/docker")
SOCKET = "unix:///var/run/docker.sock"


async def command(args: list[str], timeout: float, cap: int = 65536) -> tuple[int, bytes, bytes]:
    process = await asyncio.create_subprocess_exec(
        DOCKER, "--host", SOCKET, *args, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    total = 0

    async def read(stream):
        nonlocal total
        data = bytearray()
        while chunk := await stream.read(65536):
            total += len(chunk)
            if total > cap:
                raise SandboxUnavailable("Execution host command exceeded output bound")
            data.extend(chunk)
        return bytes(data)

    tasks = [asyncio.create_task(read(process.stdout)), asyncio.create_task(read(process.stderr))]
    try:
        async with asyncio.timeout(timeout):
            stdout, stderr = await asyncio.gather(*tasks)
            await process.wait()
        return process.returncode, stdout, stderr
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def readiness() -> tuple[str, str]:
    image = os.environ.get("SKYLEE_SANDBOX_IMAGE", "")
    expected = os.environ.get("SKYLEE_RUNSC_SHA256", "")
    import re
    if (not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", image)
            or not re.fullmatch(r"[0-9a-f]{64}", expected)):
        raise SandboxUnavailable("Image and runsc digests must be explicitly pinned")
    status, data, _ = await command(["info", "--format", "{{json .}}"], 5)
    if status:
        raise SandboxUnavailable("Container host unavailable")
    info = json.loads(data)
    if info.get("CgroupVersion") != "2" or not all(info.get(k) for k in
            ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")):
        raise SandboxUnavailable("Execution host requires cgroup v2 memory/swap/CPU/PID enforcement")
    runtime = info.get("Runtimes", {}).get("runsc", {}).get("path", "")
    path = Path(runtime) if runtime.startswith("/") else Path(shutil.which(runtime) or "/missing-runsc")
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SandboxUnavailable("The Docker runsc runtime does not match its approved digest")
    status, data, _ = await command(["image", "inspect", "--format", "{{json .RepoDigests}}", image], 5)
    if status or image not in json.loads(data):
        raise SandboxUnavailable("The pinned runtime image must already exist on the execution host")
    return image, expected


async def reap_expired():
    code, output, _ = await command(["ps", "-aq", "--filter", "label=dev.skylee.sandbox=v1"], 5)
    if code:
        raise SandboxUnavailable("Container cleanup control unavailable")
    identifiers = output.decode("ascii").split()
    if len(identifiers) > 1000:
        raise SandboxUnavailable("Execution host has too many unreconciled containers")
    if identifiers:
        code, data, _ = await command(["inspect", "--format", "{{json .}}", *identifiers], 5, 2097152)
        if code:
            raise SandboxUnavailable("Container cleanup inspection unavailable")
        for line in data.splitlines():
            state = json.loads(line)
            expiry = state.get("Config", {}).get("Labels", {}).get("dev.skylee.deadline", "0")
            if not expiry.isdigit() or int(expiry) <= int(time.time()):
                await command(["rm", "--force", "--volumes", state["Id"]], 10)


@asynccontextmanager
async def lifespan(app):
    await readiness()
    await reap_expired()

    async def watchdog():
        while True:
            await asyncio.sleep(5)
            try:
                await reap_expired()
            except (OSError, ValueError, TimeoutError, SandboxUnavailable):
                # New execution also runs readiness/reaping and fails closed.
                continue

    task = asyncio.create_task(watchdog())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


def install_file(directory: Path, name: str, data: bytes):
    safe_path(name)
    destination = directory / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    destination.chmod(0o444)


async def run(request: SandboxRequest) -> dict:
    image, runtime = await readiness()
    await reap_expired()
    root = Path(os.environ.get("SKYLEE_SANDBOX_SPOOL", "/run/skylee-sandbox"))
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or not root.is_absolute():
        raise SandboxUnavailable("Execution spool must be an absolute, private directory")
    name = "skylee-" + uuid4().hex
    started = time.monotonic()
    limits = request.limits
    with tempfile.TemporaryDirectory(prefix="job-", dir=root) as directory:
        source = Path(directory)
        (source / "data").mkdir()
        (source / "tests").mkdir()
        install_file(source, "program.py", request.program.encode())
        install_file(source, "harness.py", Path(__file__).with_name("harness.py").read_bytes())
        install_file(source, "test_runner.py", Path(__file__).with_name("test_runner.py").read_bytes())
        install_file(source, "limits.json", json.dumps(limits.model_dump()).encode())
        for key, value in request.inputs.items():
            install_file(source / "data", key, decode_file(value))
        for key, value in request.tests.items():
            install_file(source / "tests", key, value.encode())
        # The sandbox UID needs traversal of this one explicitly shared tree.
        for item in [source, *(p for p in source.rglob("*") if p.is_dir())]:
            item.chmod(0o555)
        args = ["run", "--name", name, "--pull=never", "--runtime=runsc", "--network=none",
                "--label=dev.skylee.sandbox=v1", f"--label=dev.skylee.deadline={int(time.time()) + limits.wall_seconds + 20}",
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--user=65532:65532", "--ipc=none", "--pids-limit", str(limits.pids),
                "--memory", f"{limits.memory_mb}m", "--memory-swap", f"{limits.memory_mb}m",
                "--cpus", str(limits.cpu_millis / 1000),
                "--ulimit", f"nproc={limits.pids}:{limits.pids}",
                "--ulimit", "nofile=64:64", "--ulimit", "fsize=8388608:8388608",
                "--ulimit", "core=0:0", "--log-driver=none", "--stop-timeout=1",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
                "--tmpfs", "/out:rw,noexec,nosuid,nodev,size=16m,mode=1777",
                "--mount", f"type=bind,src={source},dst=/input,readonly",
                "--workdir=/out", "--entrypoint=/usr/local/bin/python", image,
                "-I", "-B", "/input/harness.py"]
        try:
            status, stdout, _ = await command(args, limits.wall_seconds + 10, MAX_RESPONSE_BYTES)
            if status:
                raise SandboxUnavailable("Isolated runtime failed; no host fallback is permitted")
            payload = json.loads(stdout)
            # Add identity outside the sandbox. Guest-produced fields never override it.
            payload.update(request_id=str(request.request_id), request_sha256=digest(request.manifest()),
                           runtime="gvisor-runsc", runtime_sha256=runtime, image=image,
                           elapsed_ms=round((time.monotonic() - started) * 1000))
            return validate_response(request, payload).model_dump(mode="json")
        except TimeoutError:
            return {"request_id": str(request.request_id), "request_sha256": digest(request.manifest()),
                    "runtime": "gvisor-runsc", "runtime_sha256": runtime, "image": image,
                    "status": "timeout", "exit_code": None, "test_exit_code": None,
                    "stdout": "", "stderr": "", "output_truncated": False, "artifacts": [],
                    "elapsed_ms": round((time.monotonic() - started) * 1000)}
        finally:
            # The CLI disappearing does not destroy its container: always remove it.
            cleanup = asyncio.create_task(command(["rm", "--force", "--volumes", name], 10))
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                await cleanup
                raise
            finally:
                # TemporaryDirectory must be able to unlink the readonly input tree.
                for item in [source, *(p for p in source.rglob("*") if p.is_dir())]:
                    item.chmod(0o700)


@app.get("/healthz")
async def health():
    try:
        image, runtime = await readiness()
        await reap_expired()
    except (OSError, ValueError, TimeoutError, SandboxUnavailable) as exc:
        raise HTTPException(503, "Isolated execution unavailable") from exc
    return {"ready": True, "runtime": "gvisor-runsc", "runtime_sha256": runtime, "image": image,
            "identity_assurance": "operator-pinned software identity; not hardware attestation"}


@app.post("/execute")
async def execute_endpoint(request: Request):
    try:
        await asyncio.wait_for(admission.acquire(), timeout=0.05)
    except TimeoutError as exc:
        raise HTTPException(429, "Sandbox capacity exhausted") from exc
    try:
        data = bytearray()
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data) > REQUEST_CAP:
                raise HTTPException(413, "Sandbox request exceeds byte limit")
        specification = SandboxRequest.model_validate_json(data)
        return await run(specification)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(422, "Invalid sandbox request or result") from exc
    except (SandboxUnavailable, OSError) as exc:
        raise HTTPException(503, "Isolated execution unavailable") from exc
    finally:
        admission.release()


def main():
    import uvicorn
    settings = {key: os.environ[key] for key in
                ("SKYLEE_SANDBOX_SERVER_CERT", "SKYLEE_SANDBOX_SERVER_KEY", "SKYLEE_SANDBOX_CLIENT_CA")}
    uvicorn.run(app, host=os.environ.get("SKYLEE_SANDBOX_BIND", "127.0.0.1"), port=8443,
                ssl_certfile=settings["SKYLEE_SANDBOX_SERVER_CERT"],
                ssl_keyfile=settings["SKYLEE_SANDBOX_SERVER_KEY"],
                ssl_ca_certs=settings["SKYLEE_SANDBOX_CLIENT_CA"], ssl_cert_reqs=ssl.CERT_REQUIRED,
                access_log=False, log_level="warning", limit_concurrency=8, timeout_keep_alive=5)


if __name__ == "__main__":
    main()
