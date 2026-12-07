"""Offline/no-publish safety and mocked ORAS readback tests for DBP native GHCR."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from dbp.core import GPBError
from dbp.windows_ghcr import preview_ghcr, publish_ghcr


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class WindowsGHCRTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.owner_repo = "NathanVarner27/ProjectShell"
        self.package = "dbp-windows-distribution-test"
        self.tag = "dbp-test-a58c9bef-01"
        self.source_sha = "a58c9bef2e9a29dc481dc6dad4553923ec4fc811"
        self.ref = "ghcr.io/nathanvarner27/" + self.package + ":" + self.tag
        self.digest = "sha256:" + "a" * 64
        exe = bytearray(512)
        exe[:2] = b"MZ"
        struct.pack_into("<I", exe, 0x3c, 128)
        exe[128:132] = b"PE\x00\x00"
        struct.pack_into("<H", exe, 132, 0x8664)
        self.paths = []
        for kind, filename in (
            ("windows-distribution-zip", "ProjectShell.zip"),
            ("reviewed-prebuilt-windows-exe", "ProjectShell.exe"),
            ("unsigned-store-candidate-msix", "ProjectShell-unsigned.msix"),
        ):
            artifact = self.dir / filename
            if kind == "reviewed-prebuilt-windows-exe":
                artifact.write_bytes(exe)
            else:
                with zipfile.ZipFile(artifact, "w") as arc:
                    if kind == "windows-distribution-zip":
                        arc.writestr("ProjectShell.ps1", "test")
                    else:
                        arc.writestr("AppxManifest.xml", "<Package/>")
                        arc.writestr("AppxBlockMap.xml", "<BlockMap/>")
            meta = {
                "schema": "gpb-artifact-v1", "tool_version": "test",
                "repository": str(self.dir), "format": kind,
                "artifact": str(artifact), "sha256": sha(artifact),
                "size_bytes": artifact.stat().st_size,
            }
            manifest = self.dir / (filename + ".manifest.json")
            manifest.write_text(json.dumps(meta))
            self.paths.append(str(manifest))

    def preview(self):
        return preview_ghcr(self.paths, self.owner_repo, self.package,
                            self.tag, self.source_sha)

    def publish(self, confirmation=None):
        return publish_ghcr(self.paths, self.owner_repo, self.package,
                            self.tag, self.source_sha,
                            self.ref if confirmation is None else confirmation)

    def test_offline_preview_never_calls_remote(self):
        with patch("dbp.windows_ghcr._run") as remote:
            p = self.preview()
        remote.assert_not_called()
        self.assertEqual(p["asset_count"], 3)
        self.assertFalse(p["ghcr_published"])
        self.assertFalse(p["source_attestation_verified"])
        self.assertFalse(p["msix_store_ready"])
        self.assertEqual(p["reference"], self.ref)

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_wrong_confirmation_rejected_before_network(self):
        with patch("dbp.windows_ghcr._run") as remote:
            with self.assertRaisesRegex(GPBError, "EXACT"):
                self.publish("WRONG")
        remote.assert_not_called()

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_duplicate_tag_not_overwritten(self):
        calls = []
        def fake(args, **kwargs):
            calls.append(args)
            if args[:3] == ["gh", "api", "user"]:
                return subprocess.CompletedProcess(args, 0, stdout="nathanvarner27\n")
            if args[:3] == ["gh", "auth", "token"]:
                return subprocess.CompletedProcess(args, 0, stdout="SECRET_TOKEN\n")
            if args[:2] == ["oras", "login"]:
                self.assertIn("--password-stdin", args)
                self.assertNotIn("SECRET_TOKEN", " ".join(args))
                self.assertEqual(kwargs["input"], "SECRET_TOKEN\n")
                return subprocess.CompletedProcess(args, 0, stdout="Login Succeeded")
            if args[:2] == ["oras", "resolve"]:
                return subprocess.CompletedProcess(args, 0, stdout=self.digest + "\n")
            return subprocess.CompletedProcess(args, 0, stdout=self.source_sha + "\n")
        with patch("dbp.windows_ghcr.shutil.which", return_value="existing"), \
             patch("dbp.windows_ghcr._run", side_effect=fake):
            with self.assertRaisesRegex(GPBError, "already exists"):
                self.publish()
        self.assertFalse(any(x[:2] == ["oras", "push"] for x in calls))

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_complete_oci_push_and_pull_checks_all_four_files(self):
        calls = []
        stage = None
        def fake(args, **kwargs):
            nonlocal stage
            calls.append(args)
            if args[:3] == ["gh", "api", "user"]:
                return subprocess.CompletedProcess(args, 0, stdout="nathanvarner27\n")
            if args[:3] == ["gh", "auth", "token"]:
                return subprocess.CompletedProcess(args, 0, stdout="SECRET_TOKEN\n")
            if args[:2] == ["oras", "login"]:
                self.assertEqual(kwargs["input"], "SECRET_TOKEN\n")
                self.assertIn("--registry-config", args)
                return subprocess.CompletedProcess(args, 0, stdout="Login Succeeded")
            if args[:2] == ["oras", "resolve"]:
                if not any(x[:2] == ["oras", "push"] for x in calls):
                    return subprocess.CompletedProcess(args, 1, stderr="manifest unknown: not found")
                return subprocess.CompletedProcess(args, 0, stdout=self.digest + "\n")
            if args[:2] == ["oras", "push"]:
                stage = Path(kwargs["cwd"])
                self.assertIn("--format", args)
                self.assertTrue((stage / "dbp-ghcr-metadata.json").is_file())
                self.assertNotIn("SECRET_TOKEN", " ".join(args))
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                    "digest": self.digest, "reference": self.ref
                }))
            if args[:2] == ["oras", "pull"]:
                target = Path(args[args.index("-o") + 1])
                for item in stage.iterdir():
                    shutil.copyfile(item, target / item.name)
                return subprocess.CompletedProcess(args, 0, stdout="Pulled")
            return subprocess.CompletedProcess(args, 0, stdout=self.source_sha + "\n")
        with patch("dbp.windows_ghcr.shutil.which", return_value="existing"), \
             patch("dbp.windows_ghcr._run", side_effect=fake), \
             patch("dbp.windows_ghcr.time.sleep"):
            result = self.publish()
        self.assertEqual(result["status"], "GHCR_WINDOWS_PUBLISHED_AND_VERIFIED")
        self.assertEqual(result["files_verified"], 4)
        self.assertTrue(result["test_only"])
        self.assertFalse(result["github_release_published"])
        self.assertEqual(result["digest"], self.digest)

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_postupload_readback_failure_never_repushes(self):
        count = 0
        def fake(args, **kwargs):
            nonlocal count
            if args[:3] == ["gh", "api", "user"]:
                return subprocess.CompletedProcess(args, 0, stdout="nathanvarner27")
            if args[:3] == ["gh", "auth", "token"]:
                return subprocess.CompletedProcess(args, 0, stdout="SECRET_TOKEN")
            if args[:2] == ["oras", "login"]:
                return subprocess.CompletedProcess(args, 0, stdout="Login Succeeded")
            if args[:2] == ["oras", "push"]:
                count += 1
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps({"digest": self.digest}))
            if args[:2] == ["oras", "resolve"]:
                return subprocess.CompletedProcess(args, 1, stderr="manifest unknown: not found")
            return subprocess.CompletedProcess(args, 0, stdout=self.source_sha)
        with patch("dbp.windows_ghcr.shutil.which", return_value="existing"), \
             patch("dbp.windows_ghcr._run", side_effect=fake), \
             patch("dbp.windows_ghcr.time.sleep"):
            with self.assertRaisesRegex(GPBError, "read-only recovery"):
                self.publish()
        self.assertEqual(count, 1)

    def test_menu_cancel_does_not_publish(self):
        from dbp.cli import guided_windows_ghcr_menu
        with patch("builtins.input", side_effect=["0"]), patch("dbp.cli.publish_ghcr") as pub:
            guided_windows_ghcr_menu()
        pub.assert_not_called()

    def test_main_menu_21_reaches_ghcr_menu(self):
        from dbp.cli import menu
        with patch("builtins.input", side_effect=["21", "0"]), \
             patch("dbp.cli.recent_repo", return_value=None), \
             patch("dbp.cli.guided_windows_ghcr_menu") as submenu:
            self.assertEqual(menu(), 0)
        submenu.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
