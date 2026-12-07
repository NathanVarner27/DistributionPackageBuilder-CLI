"""DBP identity, legacy aliases, settings migration, and launch-file tests."""
import os, tempfile, unittest, json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import dbp, gpb
from dbp import cli
from dbp.cli import BANNER
from dbp.core import VERSION, GPBError
from dbp.settings import recent_repo, remember_repo, settings_path

class DBPIdentityTests(unittest.TestCase):
    def test_title(self):
        self.assertEqual(VERSION, '0.4.4')
        self.assertIn('Distribution Package Builder', BANNER)
        self.assertEqual(dbp.__version__, VERSION)
    def test_legacy_import_alias(self):
        from gpb.core import GPBError as OldError
        from gpb.cli import main as old_main
        from dbp.cli import main as new_main
        self.assertIs(OldError, GPBError)
        self.assertIs(old_main, new_main)
    def test_licenses_from_source_and_the_frozen_reviewed_bundle(self):
        source = StringIO()
        with redirect_stdout(source):
            self.assertEqual(cli.main(['--licenses']), 0)
        self.assertIn('Apache License', source.getvalue())
        self.assertIn('=== LICENSE-MIT.txt ===', source.getvalue())
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder) / 'DPB-RELEASE-LICENSES.txt'
            bundle.write_text('Verified notice fixture', encoding='utf-8')
            output = StringIO()
            with redirect_stdout(output), patch.object(cli.sys, 'frozen', True, create=True), \
                 patch.object(cli.sys, '_MEIPASS', folder, create=True):
                self.assertEqual(cli.main(['--licenses']), 0)
            self.assertEqual(output.getvalue(), 'Verified notice fixture')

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
