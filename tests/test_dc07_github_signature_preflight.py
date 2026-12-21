from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, github_signature_preflight as sig


@unittest.skipUnless(shutil.which('git') and shutil.which('ssh-keygen'), 'Git and OpenSSH are required')
class SignaturePreflightTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory()))
        self.repo = self.base / 'repo'
        self.env = self.enterContext(patch.dict(os.environ, {
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': str(self.base / 'empty.config'),
        }))
        self.git('init', '-q', str(self.repo), cwd=self.base)
        self.git('config', 'user.name', 'Review')
        self.git('config', 'user.email', 'review@example.invalid')
        self.git('commit', '--allow-empty', '-qm', 'unsigned root')
        self.old = self.git('rev-parse', 'HEAD')
        self.git('tag', 'old')

    def git(self, *args, cwd=None):
        return subprocess.check_output(['git', *args], cwd=cwd or self.repo, text=True).strip()

    def sign(self):
        key = self.base / 'review_key'
        # In Windows PowerShell the manual walkthrough reads the passphrase interactively.
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                       capture_output=True, check=True)
        allowed = self.base / 'allowed'
        allowed.write_text('review@example.invalid ' + key.with_suffix('.pub').read_text(), encoding='ascii')
        self.git('config', 'gpg.format', 'ssh')
        self.git('config', 'user.signingkey', key.as_posix())
        self.git('config', 'gpg.ssh.allowedSignersFile', allowed.as_posix())
        self.git('commit', '--allow-empty', '-q', '-S', '-m', 'signed commit')
        self.git('tag', '-s', 'signed', '-m', 'signed tag')

    def test_exact_tag_target_and_local_missing_trust(self):
        self.sign()
        self.assertEqual(sig.inspect(self.repo, 'signed')['tag_status'], 'Verified locally')
        self.assertEqual(sig.inspect(self.repo, 'signed')['commit_status'], 'Verified locally')
        self.assertEqual(sig.inspect(self.repo, 'old')['tag_status'], 'Does not point to the reviewed commit')
        self.assertEqual(sig.inspect(self.repo, 'old', self.old)['commit_status'], 'Unsigned')
        self.assertEqual(sig.inspect(self.repo, 'old', self.old)['tag_status'], 'Unsigned (lightweight tag)')
        self.git('config', '--unset', 'gpg.ssh.allowedSignersFile')
        self.assertEqual(sig.inspect(self.repo, 'signed')['tag_status'], 'Signature not verified locally')

    def test_warn_strict_and_cancel(self):
        for mode, expected in [('1', 'WARNING:'), ('2', 'BLOCKED:')]:
            with patch('builtins.input', side_effect=[str(self.repo), 'old', '', mode]), redirect_stdout(StringIO()) as text:
                sig.menu()
            self.assertIn(expected, text.getvalue())
        with patch('builtins.input', return_value='0'), patch.object(sig, 'inspect') as inspect:
            sig.menu(self.repo)
        inspect.assert_not_called()

    def test_numbered_distribution_center_route(self):
        self.sign()
        profile = {'meta': {'name': 'DPB test', 'version': '0.5.0'}, 'channels': {}, 'artifacts': []}
        with patch.object(dc, 'folder_base', return_value=self.base), patch.object(dc, 'pick_application', return_value='dpb'):
            dc.save({'dpb': profile})
            with patch('builtins.input', side_effect=['24', str(self.repo), 'signed', '', '2', '0']), redirect_stdout(StringIO()) as text:
                dc.menu()
            self.assertEqual(dc.load(), {'dpb': profile})
        self.assertIn('PASS: Both local signatures verified.', text.getvalue())
        self.assertIn('GitHub verification was not checked.', text.getvalue())
        self.assertEqual(self.git('remote'), '')
