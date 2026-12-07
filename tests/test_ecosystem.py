"""Distribution Package Builder ecosystem handoff: read-only, opt-in, no live changes."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from gpb.ecosystem import (
    CATALOGUE_NOTICE, FOLDER_SETTINGS_SCHEMA, prepared_folder_default,
    projectshell_profiles, remember_distribution_folder, saved_distribution_folder,
    rename_preview, save_rename_preview, PROJECTSHELL_RELEASES,
)


class EcosystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.app = self.base / "compiled"
        self.app.mkdir()
        self.appdata = self.base / "appdata"
        self.appdata.mkdir()
        self.env = patch.dict(os.environ, {"LOCALAPPDATA": str(self.appdata), "PROJECTSHELL_START_DIRECTORY": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_catalogue_is_placeholder_not_download(self):
        self.assertIn("Coming Soon", CATALOGUE_NOTICE)
        self.assertIn("No installation", CATALOGUE_NOTICE)
        self.assertIn("/releases", PROJECTSHELL_RELEASES)

    def test_saved_folder_reused_without_active_session(self):
        self.assertTrue(remember_distribution_folder(str(self.app)))
        self.assertEqual(saved_distribution_folder(), str(self.app.resolve()))
        self.assertEqual(prepared_folder_default()["path"], str(self.app.resolve()))
        self.assertIn("last selected", prepared_folder_default()["source"])
        saved = json.loads((self.appdata / "DistributionBuilderPilot" / "distribution.json").read_text())
        self.assertEqual(saved["schema"], FOLDER_SETTINGS_SCHEMA)

    def test_active_projectshell_folder_wins(self):
        another = self.base / "active"
        another.mkdir()
        remember_distribution_folder(str(self.app))
        with patch.dict(os.environ, {"PROJECTSHELL_START_DIRECTORY": str(another)}):
            self.assertEqual(prepared_folder_default()["path"], str(another.resolve()))

    def test_invalid_or_missing_folder_is_not_stored(self):
        self.assertFalse(remember_distribution_folder(str(self.base / "missing")))
        self.assertIsNone(saved_distribution_folder())

    def test_projectshelldata_read_only_and_rename_preview(self):
        store = self.appdata / "ProjectShell" / "profiles.json"
        store.parent.mkdir()
        raw = {"Version": 1, "Profiles": [
            {"Id": "profile-1", "Name": "GPB Test", "StartDirectory": str(self.app), "Admin": False},
            {"Id": "profile-2", "Name": "missing", "StartDirectory": str(self.base / "missing")}]}
        store.write_text(json.dumps(raw), encoding="utf-8")
        before = store.read_bytes()
        found = projectshell_profiles()
        self.assertEqual(found["status"], "OK")
        self.assertEqual(len(found["profiles"]), 1)
        plan = rename_preview(found["profiles"][0], "Distribution Package Builder")
        self.assertFalse(plan["applies_changes"])
        output = self.base / "rename-preview.json"
        save_rename_preview(plan, output)
        self.assertEqual(json.loads(output.read_text())["status"], "PREVIEW_ONLY")
        with self.assertRaises(FileExistsError):
            save_rename_preview(plan, output)
        self.assertEqual(store.read_bytes(), before)

    def test_invalid_profile_names_and_store_rejected(self):
        with self.assertRaises(ValueError):
            rename_preview({"id":"1", "name":"old", "folder":str(self.app)}, "bad\nnew")
        self.assertEqual(projectshell_profiles()["status"], "NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
