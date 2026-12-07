"""Windows multi-asset GitHub Release preview and guarded draft regression tests.

No real GitHub calls, tag writes, publication, signing or installation.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from dbp.core import GPBError
from dbp.windows_release import preview_windows_draft, create_windows_draft


class WindowsDraftReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.repo = "NathanVarner27/ProjectShell"
        self.tag = "dbp-v1.2.0-drafttest"
        self.sha = "a58c9bef2e9a29dc481dc6dad4553923ec4fc811"
        self.notes = self.dir / "notes.md"
        self.notes.write_text("DBP acceptance draft; do not publish.\n", encoding="utf-8")

        exe = bytearray(512)
        exe[:2] = b"MZ"
        struct.pack_into("<I", exe, 0x3c, 128)
        exe[128:132] = b"PE\x00\x00"
        struct.pack_into("<H", exe, 132, 0x8664)
        paths = {}
        for kind, filename in (
            ("windows-distribution-zip", "test.zip"),
            ("reviewed-prebuilt-windows-exe", "test.exe"),
            ("unsigned-store-candidate-msix", "test-unsigned.msix"),
        ):
            artifact = self.dir / filename
            if kind == "reviewed-prebuilt-windows-exe":
                artifact.write_bytes(exe)
            else:
                with zipfile.ZipFile(artifact, "w") as archive:
                    if kind == "windows-distribution-zip":
                        archive.writestr("ProjectShell.ps1", "Write-Host Hello")
                    else:
                        archive.writestr("AppxManifest.xml", "<Package />")
                        archive.writestr("AppxBlockMap.xml", "<BlockMap />")
            meta = {
                "schema": "gpb-artifact-v1",
                "tool_version": "test",
                "repository": str(self.dir),
                "format": kind,
                "artifact": str(artifact),
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "size_bytes": artifact.stat().st_size,
            }
            manifest = self.dir / (filename + ".manifest.json")
            manifest.write_text(json.dumps(meta), encoding="utf-8")
            paths[kind] = str(manifest)
        self.manifests = list(paths.values())

    def preview(self):
        return preview_windows_draft(self.manifests, self.repo, self.tag,
                                     self.sha, str(self.notes))

    def test_preview_verifies_three_local_formats_without_gh(self):
        with patch("dbp.windows_release.call") as call:
            result = self.preview()
        call.assert_not_called()
        self.assertEqual(result["artifact_count"], 3)
        self.assertTrue(result["releases_are_drafts_only"])
        self.assertFalse(result["ghcr_published"])
        self.assertFalse(result["msix_store_ready"])
        self.assertEqual(result["source_sha"], self.sha)

    def test_checksum_tampering_blocks_release(self):
        (self.dir / "test.zip").write_bytes(b"tampered")
        with self.assertRaisesRegex(GPBError, "SHA-256"):
            self.preview()

    def test_signed_msix_is_blocked(self):
        with zipfile.ZipFile(self.dir / "test-unsigned.msix", "a") as archive:
            archive.writestr("AppxSignature.p7x", "not actually signed")
        # Refresh manifest to bypass checksum failure; the structural gate must still reject.
        mpath = self.dir / "test-unsigned.msix.manifest.json"
        meta = json.loads(mpath.read_text())
        artifact = self.dir / "test-unsigned.msix"
        meta["sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
        meta["size_bytes"] = artifact.stat().st_size
        mpath.write_text(json.dumps(meta))
        with self.assertRaisesRegex(GPBError, "unsigned"):
            self.preview()

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_exact_confirmation_required_before_any_remote_check(self):
        with patch("dbp.windows_release.call") as call:
            with self.assertRaisesRegex(GPBError, "confirmation"):
                create_windows_draft(self.manifests, self.repo, self.tag, self.sha,
                                     str(self.notes), "WRONG")
        call.assert_not_called()

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_mismatched_remote_tag_blocks_create(self):
        def fake_call(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                "object": {"type": "commit", "sha": "b" * 40}
            }))
        with patch("dbp.windows_release.shutil.which", return_value="gh"), \
             patch("dbp.windows_release.call", side_effect=fake_call) as calls:
            with self.assertRaisesRegex(GPBError, "does not point"):
                create_windows_draft(self.manifests, self.repo, self.tag, self.sha,
                                     str(self.notes), self.repo + "@" + self.tag)
        self.assertEqual(calls.call_count, 1)

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_creates_draft_then_downloads_all_three_for_hash_verification(self):
        operations = []

        def fake_call(args, **kwargs):
            operations.append(list(args))
            cmd = " ".join(args)
            if "git/ref/tags/" in cmd:
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                    "object": {"type": "commit", "sha": self.sha}
                }))
            if "releases/tags/" in cmd:
                return subprocess.CompletedProcess(args, 1, stderr="HTTP 404: Not Found")
            if "commits/" in cmd:
                return subprocess.CompletedProcess(args, 0, stdout=self.sha + "\n")
            if "release create" in cmd:
                self.assertIn("--verify-tag", args)
                self.assertIn("--draft", args)
                self.assertEqual([x for x in args if x.endswith((".zip", ".exe", ".msix"))].__len__(), 3)
                return subprocess.CompletedProcess(args, 0, stdout="https://github.com/...")
            if "release view" in cmd:
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                    "tagName": self.tag, "isDraft": True,
                    "url": "https://github.com/test/draft",
                    "assets": [{"name": "test.zip"}, {"name": "test.exe"},
                               {"name": "test-unsigned.msix"}],
                }))
            if "release download" in cmd:
                target = Path(args[args.index("--dir") + 1])
                for name in ("test.zip", "test.exe", "test-unsigned.msix"):
                    (target / name).write_bytes((self.dir / name).read_bytes())
                return subprocess.CompletedProcess(args, 0, stdout="done")
            raise AssertionError("Unexpected GitHub request: " + cmd)

        with patch("dbp.windows_release.shutil.which", return_value="gh"), \
             patch("dbp.windows_release.call", side_effect=fake_call):
            result = create_windows_draft(self.manifests, self.repo, self.tag,
                                          self.sha, str(self.notes),
                                          self.repo + "@" + self.tag)
        self.assertEqual(result["status"], "DRAFT_WINDOWS_RELEASE_ASSETS_VERIFIED")
        self.assertTrue(result["draft"])
        self.assertFalse(result["published"])
        self.assertEqual(result["assets_verified"], 3)
        self.assertTrue(any("release download" in " ".join(x) for x in operations))


    def test_guided_menu_cancel_never_uploads(self):
        from dbp.cli import guided_windows_release_menu
        answers = [
            *self.manifests, self.repo, self.tag, self.sha,
            str(self.notes), "CANCEL"
        ]
        with patch("builtins.input", side_effect=answers), \
             patch("dbp.cli.preview_windows_draft", return_value=self.preview()), \
             patch("dbp.cli.create_windows_draft") as draft:
            guided_windows_release_menu()
        draft.assert_not_called()

    def test_numbered_menu_includes_and_routes_windows_draft_option(self):
        from dbp.cli import menu
        with patch("builtins.input", side_effect=["20", "0"]), \
             patch("dbp.cli.recent_repo", return_value=None), \
             patch("dbp.cli.guided_windows_release_menu") as guided:
            self.assertEqual(menu(), 0)
        guided.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
