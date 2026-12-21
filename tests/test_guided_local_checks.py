from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from dbp import cli, distribution_center as dc, guided_checks, guided_privacy, portable_exe, self_release


class GuidedChecksTests(unittest.TestCase):
    def setUp(self):
        self.context = tempfile.TemporaryDirectory()
        self.addCleanup(self.context.cleanup)
        self.root = Path(self.context.name)
        self.assets = self.root / 'ReleaseAssets'
        self.assets.mkdir()
        self.version = '0.4.7'
        for name in self_release._guided_names(self.version):
            (self.assets / name).write_bytes(name.encode())
        self.expected = self_release._guided_hashes(self.assets, self.version)

    def run_checks(self):
        with patch.object(self_release, 'sys', Mock(platform='win32')), redirect_stdout(StringIO()), \
                patch.object(self_release, 'checked_worker_files', return_value={'guided_privacy.py': b'pinned'}) as verify:
            result = self_release._run_guided_checks(
                self.root, self.root, self.assets, self.version, self.expected, git='git', commit='a' * 40)
            if result:
                verify.assert_called_once_with('git', self.root, 'a' * 40, self.version, 'dbp', ('guided_privacy.py',))
            return result

    def test_cancel_does_not_scan_or_execute(self):
        with patch.object(self_release, 'ask', return_value=''), \
                patch.multiple(guided_checks, scan_private=Mock(), scan_defender=Mock(), smoke_candidate=Mock()):
            self.assertFalse(self.run_checks())
            guided_checks.scan_private.assert_not_called()
            guided_checks.scan_defender.assert_not_called()
            guided_checks.smoke_candidate.assert_not_called()

    def test_checks_run_in_order(self):
        calls = Mock()
        with patch.object(self_release, 'ask', return_value='RUN LOCAL CHECKS'), \
                patch.multiple(guided_checks, scan_private=calls.privacy,
                               scan_defender=calls.defender, smoke_candidate=calls.smoke):
            self.assertTrue(self.run_checks())
        self.assertEqual([call[0] for call in calls.mock_calls], ['privacy', 'defender', 'smoke'])
        calls.privacy.assert_called_once_with(self.assets, self.root, self.root, b'pinned')

    def test_privacy_uses_verified_worker_bytes_and_windows_username(self):
        python = self.root / 'WindowsBuild' / 'BuildTools' / 'Scripts' / 'python.exe'
        python.parent.mkdir(parents=True)
        python.touch()
        paths = []
        def child(args, _error, **kw):
            self.assertEqual(args[0], python)
            self.assertEqual(args[1:3], ('-I', '-B'))
            paths.append(args[3])
            self.assertEqual(args[3].read_bytes(), b'pinned')
            self.assertEqual(kw['env']['USERNAME'], 'review-user')
        with patch.object(guided_checks.getpass, 'getuser', return_value='review-user'), \
                patch.object(guided_checks, '_run', side_effect=child):
            guided_checks.scan_private(self.assets, self.root, self.root, b'pinned')
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

    def test_privacy_is_source_only_for_the_dpb_release_launcher(self):
        names = ['dbp/__init__.py', 'dbp/guided_checks.py', 'dbp/guided_privacy.py']
        plan = [portable_exe.Source(name, 1) for name in names]
        self.assertNotIn('dbp.guided_privacy', portable_exe.local_imports(plan, 'scripts/release_prep/dbp_launcher.py'))
        self.assertIn('dbp.guided_privacy', portable_exe.local_imports(plan, 'other.py'))
        self.assertIn('dbp.guided_checks', portable_exe.local_imports(plan, 'scripts/release_prep/dbp_launcher.py'))

    def test_changed_file_stops_before_candidate_execution(self):
        def detect_change(*_):
            (self.assets / 'SHA256SUMS.txt').write_text('changed', encoding='utf-8')
        with patch.object(self_release, 'ask', return_value='RUN LOCAL CHECKS'), \
                patch.multiple(guided_checks, scan_private=Mock(), scan_defender=Mock(side_effect=detect_change),
                               smoke_candidate=Mock()):
            with self.assertRaisesRegex(dc.CenterError, 'before the next check'):
                self.run_checks()
            guided_checks.smoke_candidate.assert_not_called()

    def test_defender_failure_stops_before_candidate_execution(self):
        with patch.object(self_release, 'ask', return_value='RUN LOCAL CHECKS'), \
                patch.multiple(guided_checks, scan_private=Mock(),
                               scan_defender=Mock(side_effect=dc.CenterError('blocked scan')),
                               smoke_candidate=Mock()):
            with self.assertRaisesRegex(dc.CenterError, 'blocked scan'):
                self.run_checks()
            guided_checks.smoke_candidate.assert_not_called()

    def test_cli_and_numbered_menu_offer_same_checks(self):
        profile = {'meta': {'name': 'Distribution Package Builder', 'version': self.version}}
        with patch.object(self_release, 'resume_local_release', return_value=True) as action, \
                patch('builtins.input', side_effect=['8', '0']), redirect_stdout(StringIO()):
            line = ['self-release', 'prepare', '--resume', str(self.root), '--checks']
            self.assertEqual(cli.main(line), 0)
            dc.dpb_self_release_menu(profile)
        action.assert_any_call(cli.VERSION, str(self.root), checks=True)
        action.assert_any_call(self.version, checks=True)


class GuidedPrivacyTests(unittest.TestCase):
    def test_zip_and_embedded_modules_are_inspected(self):
        with tempfile.TemporaryDirectory() as folder:
            assets = Path(folder)
            (assets / 'candidate.exe').write_bytes(b'fixture')
            zip_path = assets / 'source.zip'
            archive = Mock(toc={'PYZ.pyz': (0, 3, 3, 1, 'z')})
            archive.extract.return_value = b'PYZ'
            pyz = archive.open_embedded_archive.return_value
            pyz.toc = {'sample': None}
            pyz.extract.return_value = b'compiled fixture'
            reader = Mock(return_value=archive)
            with zipfile.ZipFile(zip_path, 'w') as source:
                source.writestr('ok.txt', b'sample')
            _, count = guided_privacy.scan(assets, ('c:/private/',), reader)
            self.assertEqual(count, 1)
            pyz.extract.assert_called_with('sample', raw=True)
            pyz.extract.return_value = 'C:\\PRIVATE\\module.py'.encode('utf-16-le')
            with self.assertRaisesRegex(ValueError, 'Selected private marker'):
                guided_privacy.scan(assets, ('c:/private/',), reader)
            pyz.extract.return_value = b'compiled fixture'
            with zipfile.ZipFile(zip_path, 'w') as source:
                source.writestr('example.txt', b'C:\\private\\a.txt')
            with self.assertRaisesRegex(ValueError, 'Selected private marker'):
                guided_privacy.scan(assets, ('c:/private/',), reader)
