"""Fail-closed Catalogue alpha.17 preview bridge and numbered CLI integration."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from gpb import catalogue_bridge as broker
from gpb import cli


def good_receipt(request_bytes: bytes):
    return {
        "schema_version": 1,
        "request_sha256": hashlib.sha256(
            json.dumps(json.loads(request_bytes.decode("utf-8")),
                       sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "app_id": "github-package-builder",
        "app_name": "Distribution Package Builder",
        "action_performed": False,
        "steps": [
            {"number": 1, "provider": "winget", "action": "install",
             "target": "chocolatey.chocolatey", "action_performed": False,
             "execution_permitted_from_service": False,
             "recommendation": "skip-already-located"},
            {"number": 2, "provider": "windows-feature", "action": "enable",
             "target": "windows-sandbox", "action_performed": False,
             "execution_permitted_from_service": False,
             "recommendation": "unsupported-windows-edition"},
        ],
    }


class CatalogueBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.root = self.home / "catalogue"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "scripts" / "Invoke-CatalogueDependencyReview.ps1").write_text(
            "# This is a test-only stub; never executed\n", encoding="utf-8")
        self.local = self.home / "appdata"
        self.local.mkdir()
        self.env = patch.dict(os.environ, {"LOCALAPPDATA": str(self.local),
                                             "NATHANS_CATALOGUE_ROOT": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_link_existing_root_and_readback(self):
        chosen = broker.configure_root(self.root)
        self.assertEqual(chosen, self.root.resolve())
        self.assertEqual(broker.locate_catalogue()["status"], "linked")
        self.assertEqual(broker.locate_catalogue()["root"], str(self.root.resolve()))
        self.assertIn("catalogue-bridge.json", str(broker.settings_path()))

    def test_no_bridge_rejected(self):
        other = self.home / "other"
        other.mkdir()
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.configure_root(other)

    def test_corrupt_setting_fails_closed(self):
        broker.settings_path().parent.mkdir(parents=True, exist_ok=True)
        broker.settings_path().write_text('{"schema":"bad","root":"anything"}')
        self.assertEqual(broker.locate_catalogue()["status"], "unverified")
        self.assertIsNone(broker.locate_catalogue()["root"])

    def test_receipt_checks_schema_app_digest_and_non_execution(self):
        raw = json.dumps(broker.REQUEST).encode()
        receipt = good_receipt(raw)
        self.assertIs(broker.validate_receipt(receipt, raw), receipt)
        bad = dict(receipt, app_id="an-unrelated-app")
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(bad, raw)
        bad = dict(receipt, action_performed=True)
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(bad, raw)
        bad = dict(receipt, request_sha256="0" * 64)
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(bad, raw)
        bad = dict(receipt, schema_version=99)
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(bad, raw)

    def test_receipt_no_unknown_or_duplicated_targets(self):
        raw = json.dumps(broker.REQUEST).encode("utf-8")
        good = good_receipt(raw)
        good["steps"][1]["target"] = "arbitrary-program"
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(good, raw)
        good = good_receipt(raw)
        good["steps"][1]["target"] = "chocolatey.chocolatey"
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(good, raw)
        good = good_receipt(raw)
        good["steps"][0]["action_performed"] = True
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(good, raw)

    def test_catalogue_alpha17_fingerprint_is_canonical_not_file_bytes(self):
        request = broker.REQUEST
        pretty = (json.dumps(request, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        compact = json.dumps(request, separators=(",", ":")).encode("utf-8")
        expected = hashlib.sha256(
            json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertNotEqual(hashlib.sha256(pretty).hexdigest(), expected)
        self.assertEqual(broker.canonical_request_sha256(pretty), expected)
        self.assertEqual(broker.canonical_request_sha256(compact), expected)
        self.assertIs(
            broker.validate_receipt(good_receipt(pretty), pretty)["action_performed"], False
        )

    def test_catalogue_alpha17_receipt_rejects_modified_request(self):
        original = (json.dumps(broker.REQUEST, indent=2) + "\n").encode("utf-8")
        receipt = good_receipt(original)
        tampered = json.loads(original)
        tampered["requests"][0]["reason"] = "modified"
        with self.assertRaisesRegex(broker.CatalogueBridgeError, "request changed"):
            broker.validate_receipt(receipt, json.dumps(tampered).encode("utf-8"))
        with self.assertRaises(broker.CatalogueBridgeError):
            broker.validate_receipt(receipt, b'{"schema_version":1,"requests":[]}')

    def test_windows_acceptance_uses_literal_blocked_marker(self):
        script = (Path(__file__).resolve().parent.parent
                  / "scripts" / "Test-GPB-Catalogue-Handoff-Windows.ps1").read_text(
                      encoding="utf-8-sig")
        # A double-escaped PowerShell regex matched innocent paths including
        # An ordinary path and incorrectly failed after an actual verified receipt.
        self.assertIn("if ($message.Contains('[BLOCKED]'))", script)
        self.assertNotIn("if ($message -match", script.split(
            "if ($message.Contains('[BLOCKED]'))")[0])

    def test_manual_fallback_has_no_install_commands(self):
        msg = broker.manual_fallback()
        self.assertIn("Chocolatey", msg)
        self.assertIn("Windows Home", msg)
        self.assertNotIn("winget install", msg)
        self.assertNotIn("Enable-WindowsOptionalFeature", msg)

    def test_menu_roundtrip_receipt_and_exit(self):
        report = {"receipt": good_receipt(json.dumps(broker.REQUEST).encode("utf-8")),
                  "after": [{"id": "chocolatey", "status": "installed", "detail": "Already located"},
                            {"id": "windows-sandbox", "status": "unsupported", "detail": "Windows Home"}]}
        where = {"status": "linked", "root": str(self.root),
                 "bridge": str(self.root / broker.BRIDGE_RELATIVE_PATH)}
        out = StringIO()
        with patch("builtins.input", side_effect=["19", "2", "REVIEW", "0", "0"]), \
             patch.object(cli, "locate_catalogue", return_value=where), \
             patch.object(cli, "review_with_catalogue", return_value=report) as invoked, \
             redirect_stdout(out):
            self.assertEqual(cli.menu(), 0)
        self.assertEqual(invoked.call_count, 1)
        self.assertIn("Catalogue receipt: VERIFIED", out.getvalue())
        self.assertIn("Returning to Dependencies", out.getvalue())
        self.assertIn("Distribution Package Builder", out.getvalue())

    def test_cancel_review_does_not_invoke_bridge(self):
        where = {"status": "linked", "root": str(self.root),
                 "bridge": str(self.root / broker.BRIDGE_RELATIVE_PATH)}
        with patch("builtins.input", side_effect=["CANCEL"]), \
             patch.object(cli, "_ask", side_effect=["2", "CANCEL", "0"]), \
             patch.object(cli, "locate_catalogue", return_value=where), \
             patch.object(cli, "review_with_catalogue") as invoked, \
             redirect_stdout(StringIO()):
            cli.guided_dependencies_menu()
        invoked.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Real Windows-only preview invocation")
    def test_windows_bridge_invoked_without_apply_and_receipt_verified(self):
        calls = []

        def fake_run(argv, timeout=12):
            calls.append(list(argv))
            self.assertIn("-NonInteractive", argv)
            self.assertNotIn("-InteractiveApply", argv)
            self.assertNotIn("-Apply", argv)
            self.assertNotIn("--approve", argv)
            if "-Command" in argv:
                self.assertIn("$PSVersionTable.PSVersion.Major", argv[-1])
                return subprocess.CompletedProcess(argv, 0, "7\n", "")
            self.assertIn("-JsonOut", argv)
            inp = Path(argv[argv.index("-RequestPath") + 1]).read_bytes()
            output = Path(argv[argv.index("-JsonOut") + 1])
            output.write_text(json.dumps(good_receipt(inp)), encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "", "")

        probes = [{"id":"chocolatey","status":"installed","detail":"locally located"},
                  {"id":"windows-sandbox","status":"unsupported","detail":"Windows Home"}]
        with patch.object(broker, "_run_readonly", side_effect=fake_run), \
             patch.object(broker, "dependency_status", return_value=probes), \
             patch.object(broker.shutil, "which", side_effect=lambda name: "pwsh.exe" if name == "pwsh.exe" else None) as which:
            result = broker.review_with_catalogue(self.root)
        self.assertEqual(result["status"], "PREVIEW_VERIFIED")
        self.assertIs(result["receipt"]["action_performed"], False)
        self.assertEqual(result["after"][1]["status"], "unsupported")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(cmd[0] == "pwsh.exe" for cmd in calls))
        self.assertNotIn("powershell.exe", [call.args[0] for call in which.call_args_list])
        self.assertTrue(calls[1][calls[1].index("-File") + 1].endswith(
            "Invoke-CatalogueDependencyReview.ps1"))

    def test_power_shell_requires_elevation_fails_closed_without_admin_prompt(self):
        # Windows CreateProcess WinError 740: launching pwsh.exe requires elevation.
        # Never ShellExecute(runAs) or bypass the policy for a preview-only bridge.
        with patch.object(broker.shutil, "which", return_value="pwsh.exe"), \
             patch.object(broker, "_run_readonly",
                          side_effect=OSError(740, "The requested operation requires elevation")) as runner:
            with self.assertRaisesRegex(broker.CatalogueBridgeError, "requires elevation"):
                broker._catalogue_powershell7()
        self.assertEqual(runner.call_count, 1)

    @unittest.skipUnless(os.name == "nt", "PowerShell 7-only runtime check")
    def test_catalogue_bridge_fails_closed_when_only_powershell5_exists(self):
        with patch.object(broker.shutil, "which",
                          side_effect=lambda name: None) as which, \
             patch.object(broker, "_run_readonly",
                          side_effect=AssertionError("Do not invoke Windows PowerShell 5.1")):
            with self.assertRaisesRegex(broker.CatalogueBridgeError, "PowerShell 7"):
                broker.review_with_catalogue(self.root)
        self.assertNotIn("powershell.exe", [call.args[0] for call in which.call_args_list])

    @unittest.skipUnless(os.name == "nt", "PowerShell 7-only runtime check")
    def test_catalogue_bridge_rejects_pwsh_that_reports_major5(self):
        fake = subprocess.CompletedProcess(["pwsh.exe"], 0, "5\n", "")
        with patch.object(broker.shutil, "which", return_value="pwsh.exe"), \
             patch.object(broker, "_run_readonly", return_value=fake) as runner:
            with self.assertRaisesRegex(broker.CatalogueBridgeError, "PowerShell 7"):
                broker.review_with_catalogue(self.root)
        self.assertEqual(runner.call_count, 1)
        self.assertIn("-Command", runner.call_args.args[0])

    @unittest.skipUnless(os.name == "nt", "Windows Home edition probe")
    def test_home_sandbox_is_blocked_without_feature_query(self):
        with patch.object(broker, "windows_edition", return_value="CoreSingleLanguage"), \
             patch.object(broker, "_run_readonly", side_effect=AssertionError("No feature query")):
            self.assertEqual(broker.check_windows_sandbox()["status"], "unsupported")

    @unittest.skipUnless(os.name == "nt", "Windows Chocolatey probe")
    def test_located_chocolatey_never_installed(self):
        response = subprocess.CompletedProcess(["choco", "--version"], 0, "2.5.0\n", "")
        with patch.object(broker.shutil, "which", return_value=r"C:\ProgramData\chocolatey\bin\choco.exe"), \
             patch.object(broker, "_run_readonly", return_value=response) as run:
            checked = broker.check_chocolatey()
        self.assertEqual(checked["status"], "installed")
        self.assertEqual(run.call_args[0][0][1:], ["--version"])


if __name__ == "__main__":
    unittest.main()
