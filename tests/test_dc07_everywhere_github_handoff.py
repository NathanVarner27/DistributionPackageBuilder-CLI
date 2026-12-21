from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, release_everywhere as rw, release_everywhere_rehearsal as rq
from dbp import everywhere_build_pins as bp, everywhere_github_handoff as gh
from test_dc07_everywhere_build_pins import fake_private_build
from test_dc07_release_everywhere import fixture


class GitHubHandoffTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.profile, old = fixture()
        self.profiles = [self.profile, old]
        self.input, self.exe = fake_private_build(self.root)
        rows = rw.plan(self.profile, self.profiles, 'update')
        self.pin = bp.inspect(self.profile, rows[0], self.input)
        with patch('builtins.input', side_effect=[str(self.root), 'SAVE REHEARSAL']), redirect_stdout(StringIO()):
            rq.show_queue(self.profile, self.profiles, 'update', rows, resume=False, build_pin=self.pin)
        self.out = self.root / gh.FILENAME

    def test_menu_exports_only_a_blocked_receipt_with_exact_hashes(self):
        home = self.root / 'profiles'
        home.mkdir()
        keys = ['25','1','7',str(self.root),'EXPORT GITHUB HANDOFF','0','0']
        with patch.object(dc, 'folder_base', return_value=home), patch.object(dc, 'pick_application', return_value='dpb'):
            dc.save({'dpb':self.profile,'old':self.profiles[1]})
            with patch('builtins.input',side_effect=keys), patch.object(dc, 'verify', side_effect=AssertionError('no network')), \
                    redirect_stdout(StringIO()) as shown:
                dc.menu()
        payload = json.loads(self.out.read_text())
        self.assertEqual(payload['status'], 'BLOCKED_PRIVATE_CANDIDATE')
        self.assertFalse(payload['execution_authorized'])
        self.assertEqual(payload['private_files'], self.pin['files'])
        self.assertIn('No GitHub request made', shown.getvalue())

    def test_handoff_rejects_changed_file_and_cancellation_is_read_only(self):
        with patch('builtins.input', side_effect=[str(self.root), '']), redirect_stdout(StringIO()):
            gh.menu(self.profile,self.profiles,'update')
        self.assertFalse(self.out.exists())
        self.exe.write_bytes(b'tampered')
        with patch('builtins.input', return_value=str(self.root)), self.assertRaisesRegex(dc.CenterError,'failed recheck'):
            gh.menu(self.profile,self.profiles,'update')
        self.assertFalse(self.out.exists())
