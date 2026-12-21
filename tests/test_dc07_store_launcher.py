from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, store_launcher as sl


class StoreLauncherTest(unittest.TestCase):
    def setUp(self):
        self.ident = '9NP5FTG4996Z'
        self.profile = {
            'meta': {'name': 'DPB', 'version': '0.4.7'},
            'channels': {'store': {'id': self.ident, 'version': '0.4.7.0'}},
            'artifacts': [],
        }
        self.channel = self.profile['channels']['store']

    def mark(self):
        with patch('builtins.input', side_effect=['1', 'MARK LIVE ' + self.ident]), redirect_stdout(StringIO()):
            sl.menu(self.profile)

    def test_only_manual_confirmation_unlocks_the_build(self):
        self.channel['private'] = 'Approved'
        with patch.object(sl, 'windows_compiler') as compiler:
            with self.assertRaisesRegex(dc.CenterError, 'Mark this exact'):
                sl.build(self.profile, '.', 'BUILD STORE LAUNCHER')
            self.mark()
            with self.assertRaisesRegex(dc.CenterError, 'not authorized'):
                sl.build(self.profile, '.', 'wrong')
            self.channel['version'] = '0.5.0.0'
            with self.assertRaisesRegex(dc.CenterError, 'Mark this exact'):
                sl.build(self.profile, '.', 'BUILD STORE LAUNCHER')
        compiler.assert_not_called()

    def test_numbered_menu_persists_marks_and_removes_them(self):
        with TemporaryDirectory() as home, patch.object(dc, 'folder_base', return_value=Path(home)), \
                patch.object(dc, 'pick_application', return_value='dpb'):
            dc.save({'dpb': self.profile})
            with patch('builtins.input', side_effect=['23', '1', 'MARK LIVE ' + self.ident, '0']), redirect_stdout(StringIO()):
                dc.menu()
            saved = dc.load()['dpb']
            self.assertTrue(sl.live(sl.listing(saved), saved['channels']['store']))
            with patch('builtins.input', side_effect=['23', '3', 'CLEAR LIVE', '0']), redirect_stdout(StringIO()):
                dc.menu()
            self.assertNotIn('store_live', dc.load()['dpb']['channels']['store'])

    def test_compiler_boundary_and_no_overwrite(self):
        self.mark()
        payload = b'MZ' + bytes(68)
        def compile_stub(args, *, cwd, **kw):
            self.assertEqual(args[0], 'csc.exe')
            self.assertIn('/target:winexe', args)
            source = (cwd / 'Launcher.cs').read_text()
            uri = 'ms-windows-store://pdp/?ProductId=' + self.ident
            web = 'https://apps.microsoft.com/detail/' + self.ident
            self.assertIn(f'!Open("{uri}") && !Open("{web}")', source)
            (cwd / args[-2].removeprefix('/out:')).write_bytes(payload)
            return SimpleNamespace(returncode=0)

        with TemporaryDirectory() as tmp, patch.object(sl, 'windows_compiler', return_value=Path('csc.exe')), \
                patch.object(sl.subprocess, 'run', side_effect=compile_stub) as runner:
            out = sl.build(self.profile, tmp, 'BUILD STORE LAUNCHER')
            self.assertEqual(out.read_bytes(), payload)
            with self.assertRaisesRegex(dc.CenterError, 'already exists'):
                sl.build(self.profile, tmp, 'BUILD STORE LAUNCHER')
            runner.assert_called_once()

    def test_no_custom_urls_or_arguments(self):
        self.channel['link'] = 'https://example.org/'
        source = sl.launcher_source(sl.listing(self.profile))
        self.assertNotIn('example.org', source)
        with self.assertRaises(dc.CenterError):
            sl.launcher_source(sl.StoreListing('Name&bad="true"', '1'))
