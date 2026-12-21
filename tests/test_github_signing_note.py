"""GitHub signing guidance appears on the CLI without invoking a signer."""
from contextlib import redirect_stdout
from io import StringIO
import subprocess
import sys
import unittest
from unittest.mock import patch

from dbp import cli, self_release
from dbp.core import GPBError


class GithubSigningNoteTests(unittest.TestCase):
    def test_cli_help_contains_signing_guidance(self):
        for command in ('release', 'windows-release', 'actions'):
            with self.subTest(command=command):
                result = subprocess.run(
                    [sys.executable, '-m', 'dbp', command, '--help'],
                    capture_output=True, text=True, check=True, timeout=15,
                )
                note = ' '.join(result.stdout.split())
                for text in ('does not sign commits or tags', 'git commit -S',
                             'git tag -s', 'Vigilant Mode', 'MSIX signing'):
                    self.assertIn(text, note)

    def test_windows_draft_shows_note_before_asking_for_inputs(self):
        out = StringIO()
        with redirect_stdout(out), patch.object(cli, '_required', side_effect=GPBError('Cancel')), \
                patch.object(cli, 'create_windows_draft') as create:
            with self.assertRaisesRegex(GPBError, 'Cancel'):
                cli.guided_windows_release_menu()
        self.assertIn("GitHub signature verification", out.getvalue())
        create.assert_not_called()

    def test_self_release_note_does_not_bypass_cancellation(self):
        out = StringIO()
        with redirect_stdout(out), patch.object(self_release, '_review_checkout', return_value='review'), \
                patch.object(self_release, 'choose', return_value=None), \
                patch.object(self_release, '_run_draft_worker') as worker:
            self_release.github_draft_release('0.4.7')
        self.assertIn('Vigilant Mode', out.getvalue())
        worker.assert_not_called()
