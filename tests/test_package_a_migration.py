import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from dbp.settings import migrate_legacy_settings, settings_path, legacy_settings_path
class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.env=patch.dict(os.environ, LOCALAPPDATA=self.tmp.name); self.env.start(); self.addCleanup(self.env.stop)
        self.repo=Path(self.tmp.name)/'repo'; self.repo.mkdir()
    def legacy(self, schema='gpb-local-settings-v1'):
        p=legacy_settings_path(); p.parent.mkdir(exist_ok=True)
        p.write_text(json.dumps({'schema':schema,'last_repository':str(self.repo),'unknown':'not copied'})); return p
    def test_preview(self):
        self.legacy(); self.assertEqual(migrate_legacy_settings()['status'],'ready'); self.assertFalse(settings_path().exists())
    def test_migrate(self):
        p=self.legacy(); before=p.read_bytes(); self.assertTrue(migrate_legacy_settings(approve=True)['written']); self.assertEqual(before,p.read_bytes()); self.assertNotIn('unknown',settings_path().read_text())
    def test_no_overwrite(self):
        self.legacy(); migrate_legacy_settings(approve=True); before=settings_path().read_bytes(); self.assertFalse(migrate_legacy_settings(approve=True)['written']); self.assertEqual(before,settings_path().read_bytes())
    def test_missing(self): self.assertEqual(migrate_legacy_settings()['status'],'no-legacy-settings')
    def test_invalid(self):
        self.legacy('unknown'); self.assertRaises(ValueError,migrate_legacy_settings,approve=True); self.assertFalse(settings_path().exists())
