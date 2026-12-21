from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, store_launcher as sl


class StoreWebInstallerTest(unittest.TestCase):
    def setUp(self):
        self.ident = '9NP5FTG4996Z'
        self.channel = {'id': self.ident, 'version': '0.4.7.0'}
        self.profile = {
            'meta': {'name': 'DPB', 'version': '0.4.7.0'},
            'channels': {'store': self.channel}, 'artifacts': [],
        }
        self.payload = b'MZ' + bytes(100)
        self.tmp = self.enterContext(TemporaryDirectory())
        self.out = Path(self.tmp)
        self.enterContext(patch.object(sl, 'os', SimpleNamespace(name='nt')))
        self.fetch = self.enterContext(patch.object(sl, 'fetch_web_installer',
            side_effect=lambda item, dest: dest.write_bytes(self.payload)))
        self.verify = self.enterContext(patch.object(sl, 'verify_web_installer'))

    def mark(self):
        self.channel['store_live'] = {
            'product_id': self.ident, 'version': '0.4.7.0', 'checked_at': 'now',
        }

    def test_unmarked_stale_cancelled_and_non_windows_do_not_download(self):
        with self.assertRaises(dc.CenterError):
            sl.save_web_installer(self.profile, self.out, 'SAVE STORE INSTALLER')
        self.mark()
        with self.assertRaises(dc.CenterError):
            sl.save_web_installer(self.profile, self.out, 'CANCEL')
        with patch.object(sl, 'os', SimpleNamespace(name='posix')):
            with self.assertRaises(dc.CenterError):
                sl.save_web_installer(self.profile, self.out, 'SAVE STORE INSTALLER')
        self.channel['version'] = '0.5.0.0'
        with self.assertRaises(dc.CenterError):
            sl.save_web_installer(self.profile, self.out, 'SAVE STORE INSTALLER')
        self.fetch.assert_not_called()

    def test_html_and_bad_signature_leave_no_file(self):
        self.mark()
        self.payload = b'<html>' + bytes(100)
        with self.assertRaisesRegex(dc.CenterError, 'not return a Windows executable'):
            sl.save_web_installer(self.profile, self.out, 'SAVE STORE INSTALLER')
        self.verify.assert_not_called()
        self.payload = b'MZ' + bytes(100)
        self.verify.side_effect = dc.CenterError('Invalid signature')
        with self.assertRaisesRegex(dc.CenterError, 'Invalid signature'):
            sl.save_web_installer(self.profile, self.out, 'SAVE STORE INSTALLER')
        self.assertEqual(list(self.out.iterdir()), [])

    def test_numbered_path_prints_folder_and_keeps_original_bytes(self):
        self.mark()
        prompts = ['4', str(self.out), 'SAVE STORE INSTALLER']
        with patch('builtins.input', side_effect=prompts), redirect_stdout(StringIO()) as stdout:
            sl.menu(self.profile)
        installer = self.out / ('Microsoft-Store-Web-Installer-' + self.ident + '.exe')
        self.assertEqual(installer.read_bytes(), self.payload)
        self.assertIn('Saved to folder: ' + str(self.out.resolve()), stdout.getvalue())
        self.assertIn('Installer file: ' + installer.name, stdout.getvalue())
        self.assertIn('SHA-256:', stdout.getvalue())
        self.verify.assert_called_once()
        with self.assertRaisesRegex(dc.CenterError, 'already exists'):
            sl.save_web_installer(self.profile, self.out, 'SAVE STORE INSTALLER')
        self.fetch.assert_called_once()
        self.assertEqual(installer.read_bytes(), self.payload)

    def test_download_redirects_require_microsoft_https(self):
        for url in ('http://get.microsoft.com/file', 'https://microsoft.com.example.com/x',
                    'https://get.microsoft.com@elsewhere.test/x', 'https://get.microsoft.com:8080/x'):
            with self.subTest(url=url), self.assertRaises(dc.CenterError):
                sl.MicrosoftRedirects().redirect_request(None, None, 302, '', None, url)
        self.assertTrue(sl.microsoft_https('https://get.microsoft.com/file'))
