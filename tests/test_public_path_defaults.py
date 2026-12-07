"""Developer paths are never implicit defaults in public builds."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from dbp import catalogue_bridge, safety_v3, safety_v10


class PublicPathDefaults(unittest.TestCase):
    def test_catalogue_environment_folder_is_detected_but_not_linked(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "custom-catalogue"
            bridge = root / catalogue_bridge.BRIDGE_RELATIVE_PATH
            bridge.parent.mkdir(parents=True)
            bridge.touch()
            env = {"LOCALAPPDATA": folder, "NATHANS_CATALOGUE_ROOT": str(root)}
            with patch.dict(catalogue_bridge.os.environ, env):
                result = catalogue_bridge.locate_catalogue()
            self.assertEqual(result["status"], "detected (not linked)")
            self.assertEqual(result["root"], str(root.resolve()))
            self.assertFalse(result["version_verified"])

    def test_windows_candidate_lookup_uses_only_explicit_workspace(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            programs = root / "program-files"
            user = root / "app-data"
            workspace = root / "custom-tools"
            for setting, include in (("", False), ("relative", False), (str(workspace), True)):
                with self.subTest(setting=setting):
                    env = {"ProgramFiles": str(programs), "LOCALAPPDATA": str(user),
                           "DBP_DEVTOOLS": setting}
                    with patch.object(safety_v3, "os", SimpleNamespace(name="nt", environ=env)), \
                         patch.object(safety_v3.shutil, "which", return_value=None):
                        paths = list(safety_v3.candidates("pwsh"))
                    self.assertEqual(workspace / "pwsh/cmd/pwsh.exe" in paths, include)
                    self.assertIn(programs / "PowerShell/7/pwsh.exe", paths)

    def test_ci_evidence_requires_explicit_repository_selection(self):
        out = StringIO()
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(out), \
             patch("builtins.input", side_effect=["3", "2", "", "3", "2", folder, "3", "0"]), \
             patch.object(safety_v10.prev, "source") as source, \
             patch.object(safety_v10, "inventory", return_value={}) as inventory:
            safety_v10.menu()
        self.assertEqual(out.getvalue().count("Select a repository first"), 2)
        source.assert_called_once_with(folder)
        inventory.assert_called_once_with(folder)
