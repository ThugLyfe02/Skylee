"""Runs INSIDE the gVisor container. Never import/run this on the API host.

All child execution is already inside the sandbox. Results are untrusted content,
not proof of program correctness. The broker enforces outer time/output bounds.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time


def child(argv, deadline, byte_cap):
    process = subprocess.Popen(argv, cwd="/out", stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
                                    "SKYLEE_INPUT": "/input/data", "SKYLEE_OUTPUT": "/out"},
                               start_new_session=True)
    selector = selectors.DefaultSelector()
    for stream in (process.stdout, process.stderr):
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
    captures = {process.stdout: bytearray(), process.stderr: bytearray()}
    status = "completed"
    try:
        while selector.get_map():
            if time.monotonic() >= deadline:
                status = "timeout"
                break
            for key, _ in selector.select(min(0.1, max(0, deadline - time.monotonic()))):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                available = byte_cap - sum(len(x) for x in captures.values())
                captures[key.fileobj].extend(chunk[:max(0, available)])
                if len(chunk) > available:
                    status = "output_limit"
                    break
            if status != "completed":
                break
        if status == "completed":
            try:
                process.wait(timeout=max(0.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                status = "timeout"
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        selector.close()
        process.stdout.close()
        process.stderr.close()
    if status == "completed" and process.returncode != 0:
        status = "failed"
    return status, process.returncode, captures[process.stdout], captures[process.stderr]


def artifacts(byte_cap, file_cap):
    collected, total = [], 0
    root = Path("/out")
    visited = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        visited += len(dirs) + len(files)
        if visited > 512 or len(Path(directory).relative_to(root).parts) > 8:
            raise ValueError("artifact directory bound")
        if any(Path(directory, item).is_symlink() for item in dirs):
            raise ValueError("symlink directory")
        for name in files:
            path = Path(directory, name)
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("non-regular or linked artifact")
                if info.st_size > byte_cap - total or len(collected) >= file_cap:
                    raise ValueError("artifact bounds")
                content = bytearray()
                while True:
                    part = os.read(descriptor, min(65536, byte_cap - total - len(content) + 1))
                    if not part:
                        break
                    content.extend(part)
                    if len(content) + total > byte_cap:
                        raise ValueError("artifact grew beyond bound")
            finally:
                os.close(descriptor)
            total += len(content)
            collected.append({"path": path.relative_to(root).as_posix(),
                              "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content),
                              "content_base64": base64.b64encode(content).decode()})
    return collected


def main():
    limits = json.loads(Path("/input/limits.json").read_text())
    deadline = time.monotonic() + limits["wall_seconds"]
    status, code, stdout, stderr = child([sys.executable, "-I", "-B", "/input/program.py"], deadline,
                                        limits["output_bytes"])
    test_code = None
    if status == "completed" and any(Path("/input/tests").glob("test_*.py")):
        cap = limits["output_bytes"] - len(stdout) - len(stderr)
        if cap <= 0:
            status = "output_limit"
        else:
            status, test_code, extra_out, extra_err = child(
                [sys.executable, "-I", "-B", "/input/test_runner.py"],
                deadline, cap)
            stdout.extend(extra_out)
            stderr.extend(extra_err)
    outputs = []
    if status == "completed":
        try:
            outputs = artifacts(limits["artifact_bytes"], limits["artifact_count"])
        except (OSError, ValueError):
            status = "artifact_limit"
    result = {"status": status, "exit_code": code, "test_exit_code": test_code,
              "stdout": stdout.decode("utf-8", errors="replace"),
              "stderr": stderr.decode("utf-8", errors="replace"),
              "output_truncated": status == "output_limit", "artifacts": outputs}
    print(json.dumps(result, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
