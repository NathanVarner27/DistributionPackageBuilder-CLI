"""DBP identity, legacy aliases, settings migration, and launch-file tests."""
import os, tempfile, unittest, json, subprocess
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
        self.assertEqual(VERSION, '0.5.0')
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
        self.assertIn('Prior-release attribution', source.getvalue())
        self.assertIn('Copyright (c) 2026 GitHub Package Builder contributors', source.getvalue())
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
        launcher = root/'Start-DistributionPackageBuilder.cmd'
        self.assertIn('-m dbp', launcher.read_text())
        self.assertNotIn('Start-DistributionBuilderPilot.cmd', launcher.read_text())
        self.assertEqual([p.name for p in root.glob('*.ps1')], ['DistributionPackageBuilder.ps1'])
        self.assertFalse(list(root.glob('*.py')))
        builder = (root/'scripts'/'Build-WindowsEXE.ps1').read_text()
        self.assertIn('DistributionPackageBuilder.exe', builder)
        self.assertIn('dbp_launcher.py', builder)
        self.assertNotIn('gpb_launcher.py', builder)
        self.assertTrue((root/'scripts'/'release_prep'/'dbp_launcher.py').is_file())
        self.assertFalse((root/'gpb'/'cli.py').exists())
    @unittest.skipUnless(os.name == 'nt', 'Windows launcher acceptance')
    def test_windows_launcher_outside_checkout(self):
        root = Path(__file__).resolve().parents[1]
        launchers = [
            ['powershell.exe', '-NoProfile', '-File', str(root/'DistributionPackageBuilder.ps1')],
            ['cmd.exe', '/d', '/c', str(root/'Start-DistributionPackageBuilder.cmd')],
        ]
        with tempfile.TemporaryDirectory(prefix='DPB launcher ') as folder:
            for argv in launchers:
                with self.subTest(launcher=argv[0]):
                    doctor = subprocess.run([*argv, 'doctor'], cwd=folder, capture_output=True,
                                            text=True, timeout=40, check=True)
                    self.assertEqual(json.loads(doctor.stdout)['version'], VERSION)
                    failed = subprocess.run([*argv, '--not-a-dpb-option'], cwd=folder, capture_output=True,
                                            text=True, timeout=40)
                    self.assertEqual(failed.returncode, 2, failed.stderr)
            menu = subprocess.run(launchers[0], cwd=folder, input='0\n', capture_output=True,
                                  text=True, errors='replace', timeout=40, check=True)
            self.assertIn('Distribution Package Builder', menu.stdout)
            self.assertIn('25. Distribution Center', menu.stdout)

if __name__=='__main__':unittest.main()
