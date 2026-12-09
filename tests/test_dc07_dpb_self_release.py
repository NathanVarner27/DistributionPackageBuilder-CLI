"""Exercise DPB's dedicated local release path without provider activity."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc


class DPBSelfReleaseTests(unittest.TestCase):
    def setUp(self):
        self.profile = {'meta': {'name': 'Distribution Package Builder', 'version': '0.4.3'},
                        'channels': {}, 'artifacts': []}

    def render(self, profile, approval):
        with patch('builtins.input', return_value=approval) as ask, redirect_stdout(StringIO()) as out:
            candidate = dc.dpb_release_path(profile)
        return candidate, ask, out.getvalue()

    def test_preview_and_cancel_do_not_modify_profile(self):
        original = deepcopy(self.profile)
        candidate, ask, out = self.render(self.profile, '')
        self.assertIsNone(candidate)
        self.assertEqual(self.profile, original)
        ask.assert_called_once()
        for label in ('GitHub Release', 'GitHub Packages (GHCR)', 'WinGet',
                      'Chocolatey', 'Scoop', 'Microsoft Store'):
            self.assertIn(label, out)

    def test_adds_only_missing_channels_with_no_evidence_or_provider_identity(self):
        existing = {'id': 'owner/bucket', 'package': 'dpb', 'check': {'status': 'Public manifest confirmed'}}
        self.profile['channels']['scoop'] = existing
        candidate, _, _ = self.render(self.profile, 'PLAN DPB RELEASE')
        self.assertEqual(set(candidate['channels']), {'github', 'ghcr', 'winget', 'choco', 'scoop', 'store'})
        self.assertEqual(candidate['channels']['github'], {'version': 'v0.4.3'})
        self.assertEqual(candidate['channels']['winget'], {'version': '0.4.3'})
        self.assertEqual(candidate['channels']['store'], {})
        self.assertEqual(candidate['channels']['scoop'], existing)
        self.assertEqual(self.profile['channels'], {'scoop': existing})
        self.assertIsNone(self.render(candidate, 'PLAN DPB RELEASE')[0])

    def test_rejects_wrong_application_and_version(self):
        other = {**self.profile, 'meta': {'name': 'ProjectShell', 'version': '1.2.0'}}
        candidate, ask, out = self.render(other, 'PLAN DPB RELEASE')
        self.assertIsNone(candidate)
        ask.assert_not_called()
        self.assertIn('option 11', out)
        self.profile['meta']['version'] = 'latest'
        with self.assertRaisesRegex(dc.CenterError, 'three-part'):
            self.render(self.profile, 'PLAN DPB RELEASE')

    def test_menu_saves_only_dpb_profile_after_explicit_confirmation(self):
        other = {'meta': {'name': 'ProjectShell', 'version': '1.2.0'}, 'channels': {}, 'artifacts': []}
        data = {'dpb': self.profile, 'other': other}
        with patch.object(dc, 'load', return_value=data), patch.object(dc, 'save') as save, \
                patch.object(dc, 'fetch') as fetch, \
                patch('builtins.input', side_effect=['1', '22', '1', 'PLAN DPB RELEASE', '0']), \
                redirect_stdout(StringIO()):
            dc.menu()
        fetch.assert_not_called()
        save.assert_called_once()
        saved = save.call_args.args[0]
        self.assertEqual(saved['other'], other)
        self.assertEqual(len(saved['dpb']['channels']), 6)
        self.assertFalse(data['dpb']['channels'])

    def test_unreviewed_version_has_no_github_packages_action(self):
        self.profile['meta']['version'] = '0.4.8'
        with patch('builtins.input', return_value='0'), redirect_stdout(StringIO()) as out:
            dc.dpb_self_release_menu(self.profile)
        text = out.getvalue()
        self.assertIn('no reviewed workflow is configured for this version', text)
        self.assertIn('Windows source checkout', text)
        self.assertNotIn('Upload the reviewed', text)

    def test_v046_menu_dispatches_only_selected_version(self):
        self.profile['meta']['version'] = '0.4.6'
        with patch('builtins.input', side_effect=['5', '0']), \
                patch('dbp.self_release.github_packages_release') as upload, \
                redirect_stdout(StringIO()) as out:
            dc.dpb_self_release_menu(self.profile)
        upload.assert_called_once_with('0.4.6')
        self.assertIn('Upload the reviewed v0.4.6 files to GitHub Packages', out.getvalue())

    def test_v047_menu_dispatches_only_selected_version(self):
        self.profile['meta']['version'] = '0.4.7'
        with patch('builtins.input', side_effect=['5', '0']), \
                patch('dbp.self_release.github_packages_release') as upload, \
                redirect_stdout(StringIO()) as out:
            dc.dpb_self_release_menu(self.profile)
        upload.assert_called_once_with('0.4.7')
        self.assertIn('Upload the reviewed v0.4.7 files to GitHub Packages', out.getvalue())
