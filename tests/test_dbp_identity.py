"""DBP identity, legacy aliases, settings migration, and launch-file tests."""
import os, tempfile, unittest, json
from pathlib import Path
from unittest.mock import patch
import dbp, gpb
from dbp.cli import BANNER
from dbp.core import VERSION, GPBError
from dbp.settings import recent_repo, remember_repo, settings_path

class DBPIdentityTests(unittest.TestCase):
    def test_title(self):
        self.assertEqual(VERSION, '0.4.3')
        self.assertIn('Distribution Package Builder', BANNER)
        self.assertEqual(dbp.__version__, VERSION)
    def test_legacy_import_alias(self):
        from gpb.core import GPBError as OldError
        from gpb.cli import main as old_main
        from dbp.cli import main as new_main
        self.assertIs(OldError, GPBError)
        self.assertIs(old_main, new_main)
    def test_settings_legacy_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); repo=base/'repo'; repo.mkdir()
            legacy=base/'GitHubPackageBuilder'/'settings.json'; legacy.parent.mkdir()
            original=json.dumps({'schema':'gpb-local-settings-v1','last_repository':str(repo)})
            legacy.write_text(original,encoding='utf-8')
            with patch.dict(os.environ,{'LOCALAPPDATA':str(base)}):
                self.assertTrue(recent_repo().samefile(repo))
                self.assertFalse(settings_path().exists())
                self.assertTrue(remember_repo(repo))
                self.assertTrue(settings_path().exists())
                self.assertTrue(recent_repo().samefile(repo))
                self.assertEqual(legacy.read_text(encoding='utf-8'),original)
    def test_files(self):
        root=Path(__file__).resolve().parents[1]
        self.assertTrue((root/'dbp'/'cli.py').is_file())
        self.assertTrue((root/'Run-DistributionBuilderPilot.ps1').is_file())
        self.assertTrue((root/'Start-DistributionBuilderPilot.cmd').is_file())
        self.assertTrue((root/'Build-DistributionBuilderPilotEXE.ps1').is_file())
        self.assertFalse((root/'gpb'/'cli.py').exists())
if __name__=='__main__':unittest.main()
