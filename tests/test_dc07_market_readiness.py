from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4
import zipfile

from dbp import cli, market_readiness as review, msix_store, settings


class MarketReadinessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def bundle(self, name, rows):
        file = self.root / name
        with zipfile.ZipFile(file, 'w') as z:
            for path, content in rows:
                z.writestr(path, content)
        return file

    def test_redaction_hash_change_and_opaque_content(self):
        # Generate a dummy credential locally; it is never used to authenticate.
        dummy_credential = uuid4().hex
        p = self.bundle('PrivateProject.zip', [('settings.txt', 'password = ' + json.dumps(dummy_credential)),
                                                ('example.exe', b'fake opaque executable')])
        row = review.evaluate([p])['artifacts'][0]
        self.assertEqual(row['status'], 'Blocked')
        self.assertEqual(row['findings'], {'assigned-secret': 1})
        self.assertEqual(row['entries_not_checked'], 1)
        report = self.root / 'report.json'
        review.export(review.evaluate([p]), report)
        with self.assertRaises(FileExistsError):
            review.export(review.evaluate([p]), report)
        public = report.read_text()
        for marker in ('PrivateProject', 'settings.txt', dummy_credential, str(self.root)):
            self.assertNotIn(marker, public)
        self.bundle(p.name, [('readme.txt', 'Different bytes')])
        self.assertNotEqual(review.evaluate([p])['artifacts'][0]['sha256'], row['sha256'])

    def test_clean_text_is_not_release_clearance(self):
        p = self.bundle('release.zip', [('README.txt', 'Ordinary release contents')])
        r = review.evaluate([p])
        self.assertEqual(r['artifacts'][0]['status'], 'Passed for checked text only')
        self.assertFalse(r['release_ready'])
        self.assertEqual(r['additional_checks']['trivy']['status'], 'Not checked')

    def test_saved_report_for_changed_or_stale_files_does_not_pass(self):
        p = self.bundle('release.zip', [('README.txt', 'Ordinary contents')])
        previous = self.root / 'report.json'
        review.export(review.evaluate([p]), previous)
        current = review.evaluate([p])
        self.assertEqual(review.compare(current, previous)['prior_report'], 'Exact files match')
        stale = review.evaluate([p])
        review.compare(stale, previous, datetime.now(timezone.utc) + timedelta(days=2))
        self.assertEqual(stale['status'], 'Blocked')
        self.bundle('release.zip', [('README.txt', 'Changed contents')])
        fresh = review.evaluate([p])
        self.assertEqual(review.compare(fresh, previous)['prior_report'], 'Files changed')
        self.assertEqual(fresh['status'], 'Blocked')

    def test_malformed_package_is_blocked(self):
        p = self.root / 'release.msix'
        p.write_bytes(b'not an archive')
        self.assertEqual(review.evaluate([p])['status'], 'Blocked')

    def test_source_cli_preview_never_contacts_a_provider(self):
        p = self.bundle('release.zip', [('README.txt', 'Ordinary release contents')])
        out = StringIO()
        with redirect_stdout(out), patch('socket.socket', side_effect=AssertionError('Offline only')), \
                patch('subprocess.run', side_effect=AssertionError('No tool execution')):
            self.assertEqual(cli.main(['market-readiness', str(p)]), 0)
        self.assertFalse(json.loads(out.getvalue())['release_ready'])

    def test_forget_masks_legacy_without_removing_it(self):
        legacy = self.root / 'GitHubPackageBuilder' / 'settings.json'
        legacy.parent.mkdir()
        legacy.write_text(json.dumps({'schema': 'gpb-local-settings-v1', 'last_repository': 'local repo'}))
        with patch.dict('os.environ', {'LOCALAPPDATA': str(self.root)}), \
                patch.object(settings, 'validate_repo', return_value=self.root):
            self.assertEqual(settings.recent_repo(), self.root)
            settings.set_remember_repository(False)
            self.assertIsNone(settings.recent_repo())
            self.assertFalse(settings.remember_repo(self.root))
            settings.set_remember_repository(True)
            self.assertIsNone(settings.recent_repo())
            self.assertTrue(legacy.exists())
            self.assertTrue(settings.remember_repo(self.root))

    def test_store_worksheet_does_not_waive_win32_policy(self):
        summary = msix_store.privacy_review('no','no','no','no', capabilities=[])
        self.assertIn('Win32 products still need a privacy policy', summary)
        self.assertNotIn('may be optional', summary)


if __name__ == '__main__':
    unittest.main()
