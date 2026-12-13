"""Filesystem and artifact-integrity invariants for the explicitly opted-in agent."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "folder_agent.py"
SPEC = importlib.util.spec_from_file_location("skylee_folder_agent_test", MODULE_PATH)
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class FolderFilesystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "watched"
        self.root.mkdir()
        self.outside = self.base / "private.txt"
        self.outside.write_bytes(b"outside-approved-folder")

    def test_reads_regular_nested_file(self):
        directory = self.root / "documents"
        directory.mkdir()
        (directory / "report.txt").write_bytes(b"approved document")
        self.assertEqual(agent.read_under(self.root, Path("documents/report.txt")), b"approved document")

    def test_rejects_absolute_and_parent_escape_paths(self):
        for relative in (self.outside, Path("../private.txt"), Path("a/../../private.txt")):
            with self.assertRaises((ValueError, OSError), msg=str(relative)):
                agent.read_under(self.root, relative)

    def test_rejects_hidden_paths(self):
        (self.root / ".private").mkdir()
        (self.root / ".private" / "key.txt").write_bytes(b"secret")
        with self.assertRaises(ValueError):
            agent.read_under(self.root, Path(".private/key.txt"))

    def test_rejects_file_and_directory_symlinks(self):
        (self.root / "link.txt").symlink_to(self.outside)
        (self.root / "external").symlink_to(self.base, target_is_directory=True)
        for relative in (Path("link.txt"), Path("external/private.txt")):
            with self.assertRaises((ValueError, OSError)):
                agent.read_under(self.root, relative)

    def test_rejects_symlink_root(self):
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        (self.root / "document.txt").write_text("file")
        with self.assertRaises((ValueError, OSError)):
            agent.read_under(alias, Path("document.txt"))

    def test_rejects_symlink_in_root_ancestors(self):
        alias = self.base / "parent-alias"
        alias.symlink_to(self.base, target_is_directory=True)
        (self.root / "document.txt").write_text("file")
        with self.assertRaises((ValueError, OSError)):
            agent.read_under(alias / "watched", Path("document.txt"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO test")
    def test_rejects_fifo_without_blocking(self):
        os.mkfifo(self.root / "pipe.txt")
        with self.assertRaises(ValueError):
            agent.read_under(self.root, Path("pipe.txt"))

    def test_rejects_directory_as_input_file(self):
        (self.root / "subdirectory").mkdir()
        with self.assertRaises((ValueError, OSError)):
            agent.read_under(self.root, Path("subdirectory"))

    def test_size_limit_is_enforced_before_read(self):
        (self.root / "large.txt").write_bytes(b"12345")
        with patch.object(agent, "LIMIT", 4):
            with self.assertRaises(ValueError):
                agent.read_under(self.root, Path("large.txt"))

    def test_exclusive_write_preserves_existing_content(self):
        path = self.base / "result.txt"
        agent.write_exclusive(path, b"first")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            agent.write_exclusive(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"first")

    def test_exclusive_write_does_not_follow_symlink(self):
        path = self.base / "result.txt"
        path.symlink_to(self.outside)
        with self.assertRaises(OSError):
            agent.write_exclusive(path, b"replacement")
        self.assertEqual(self.outside.read_bytes(), b"outside-approved-folder")


class HTTPFixture:
    """No network; only response fixtures for artifact integrity tests."""
    def __init__(self, record, enabled=True):
        self.record = record
        self.enabled = enabled

    def get(self, path):
        result = ({"consents": [{"scope": "desktop_sync", "enabled": self.enabled}]}
                  if path == "/v1/sovereign/consents" else self.record)
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: result)


class ArtifactDownloadTests(unittest.TestCase):
    def artifact(self, data=b"verified report"):
        return {"kind": "execution_result", "payload": {"result": {
            "status": "completed", "artifacts": [{"path": "report.txt",
            "content_base64": base64.b64encode(data).decode(), "sha256": hashlib.sha256(data).hexdigest()}]}}}

    def test_download_requires_current_desktop_consent(self):
        args = SimpleNamespace(record_id="test-record", artifact="report.txt", output="unused")
        with self.assertRaises(PermissionError):
            agent.download(args, HTTPFixture(self.artifact(), enabled=False))

    def test_tampered_artifact_is_not_written(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.txt"
            record = self.artifact()
            record["payload"]["result"]["artifacts"][0]["sha256"] = "0" * 64
            args = SimpleNamespace(record_id="test-record", artifact="report.txt", output=str(output))
            with self.assertRaises(ValueError):
                agent.download(args, HTTPFixture(record))
            self.assertFalse(output.exists())

    def test_successful_download_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.txt"
            args = SimpleNamespace(record_id="test-record", artifact="report.txt", output=str(output))
            with patch("builtins.print"):
                agent.download(args, HTTPFixture(self.artifact()))
            self.assertEqual(output.read_bytes(), b"verified report")
            with self.assertRaises(FileExistsError):
                agent.download(args, HTTPFixture(self.artifact(b"new report")))
            self.assertEqual(output.read_bytes(), b"verified report")

    def test_symlink_output_parent_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actual = root / "actual"
            actual.mkdir()
            alias = root / "alias"
            alias.symlink_to(actual, target_is_directory=True)
            args = SimpleNamespace(record_id="test-record", artifact="report.txt", output=str(alias / "report.txt"))
            with self.assertRaises(ValueError):
                agent.download(args, HTTPFixture(self.artifact()))
            self.assertFalse((actual / "report.txt").exists())


if __name__ == "__main__":
    unittest.main()
