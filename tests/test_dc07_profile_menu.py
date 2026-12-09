"""Exercise profile entry and selection against temporary on-disk settings."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc


class ProfileMenuTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.settings = Path(temp.name) / 'Applications.json'
        config = patch.object(dc, 'config_path', return_value=self.settings)
        config.start()
        self.addCleanup(config.stop)

    def run_menu(self, *answers):
        with patch('builtins.input', side_effect=answers) as ask, redirect_stdout(StringIO()) as out:
            dc.menu()
        self.assertEqual(ask.call_count, len(answers))
        return out.getvalue()

    def seed_projectshell(self):
        dc.save({'projectshell | 1.2.0': {
            'meta': {'name': 'ProjectShell', 'version': '1.2.0'},
            'channels': {}, 'artifacts': []}})
        return self.settings.read_bytes()

    def test_menu_numbers_do_not_create_a_profile(self):
        out = self.run_menu('4', '9', '')
        self.assertIn('looks like a menu number', out)
        self.assertIn('No release was saved', out)
        self.assertFalse(self.settings.exists())

    def test_real_numeric_name_can_be_confirmed(self):
        self.run_menu('2048', '1', 'SAVE RELEASE', '0')
        self.assertEqual(dc.load()['2048 | 1']['meta'], {'name': '2048', 'version': '1'})

    def test_invalid_version_reprompts_and_accepts_exact_tag(self):
        out = self.run_menu('7-Zip', 'two words', 'v1.0.0-rc1', '0')
        self.assertIn('without spaces', out)
        self.assertIn('7-zip | v1.0.0-rc1', dc.load())

    def test_blank_version_cancels_without_creating_settings(self):
        self.run_menu('Demo', '')
        self.assertFalse(self.settings.exists())

    def test_wrong_profile_selection_retries_without_saving(self):
        before = self.seed_projectshell()
        out = self.run_menu('4', '1', '0')
        self.assertIn('Choose one of the displayed numbers', out)
        self.assertIn('DBP Distribution Center | ProjectShell 1.2.0', out)
        self.assertNotIn('saved application details could not be opened', out)
        self.assertEqual(self.settings.read_bytes(), before)

    def test_cancelled_switch_does_not_rewrite_saved_settings(self):
        before = self.seed_projectshell()
        with patch.object(dc, 'save', wraps=dc.save) as save:
            self.run_menu('1', '11', '2', 'Demo', '', '0')
        save.assert_not_called()
        self.assertEqual(self.settings.read_bytes(), before)

    def seed_dpb(self):
        source = {
            'meta': {
                'name': 'Distribution Package Builder', 'version': '0.4.6',
                'summary': 'Prepare release files.', 'license': 'Apache-2.0',
                'homepage': 'https://example.com/project', 'notes': 'Old release notes.',
                'unknown': 'Not a known listing field',
            },
            'channels': {
                'github': {'id': 'owner/repo', 'version': 'v0.4.6',
                           'link': 'https://github.com/owner/repo/releases/tag/v0.4.6',
                           'check': {'status': 'Public listing confirmed'}},
                'ghcr': {'id': 'owner/repo', 'version': '0.4.6'},
                'scoop': {'id': 'owner/repo', 'version': '0.4.6', 'package': 'dpb', 'ref': 'main'},
                'winget': {'id': 'Owner.Tool', 'version': '0.4.6', 'review': '123',
                           'private': 'Approved', 'private_time': 'earlier'},
                'store': {'id': '123456789AB', 'version': '0.4.6.0', 'private': 'Submitted'},
                'file': {'link': 'https://example.com/old.zip'},
            },
            'artifacts': [{'path': 'old.zip'}],
        }
        dc.save({'distribution package builder | 0.4.6': source})
        return source

    def test_copy_from_switch_previews_exact_versions_and_resets_release_state(self):
        original = self.seed_dpb()
        with patch.object(dc, 'fetch', side_effect=AssertionError('No network on copy')) as fetch:
            out = self.run_menu('1', '11', '2', 'Distribution Package Builder', '0.4.7',
                                '2', 'COPY SETUP', '0')
        fetch.assert_not_called()
        self.assertIn('GitHub Releases: owner/repo | v0.4.7', out)
        self.assertIn('Scoop bucket: owner/repo | 0.4.7 | dpb on main', out)
        self.assertIn('Microsoft Store: 123456789AB | 0.4.7.0', out)
        self.assertIn('DBP Distribution Center | Distribution Package Builder 0.4.7', out)
        data = dc.load()
        self.assertEqual(data['distribution package builder | 0.4.6'], original)
        self.assertEqual(data['distribution package builder | 0.4.7'], {
            'meta': {'name': 'Distribution Package Builder', 'version': '0.4.7',
                     'summary': 'Prepare release files.', 'license': 'Apache-2.0',
                     'homepage': 'https://example.com/project'},
            'channels': {
                'github': {'id': 'owner/repo', 'version': 'v0.4.7'},
                'ghcr': {'id': 'owner/repo', 'version': '0.4.7'},
                'scoop': {'id': 'owner/repo', 'version': '0.4.7', 'package': 'dpb', 'ref': 'main'},
                'winget': {'id': 'Owner.Tool', 'version': '0.4.7'},
                'store': {'id': '123456789AB', 'version': '0.4.7.0'},
            },
            'artifacts': [],
        })

    def test_cancel_copy_preview_keeps_settings_byte_for_byte(self):
        self.seed_dpb()
        before = self.settings.read_bytes()
        out = self.run_menu('2', 'Distribution Package Builder', '0.4.7', '2', '')
        self.assertIn('No release was saved', out)
        self.assertEqual(self.settings.read_bytes(), before)

    def test_same_application_can_still_start_blank(self):
        self.seed_dpb()
        self.run_menu('2', 'Distribution Package Builder', '0.4.7', '1', '0')
        self.assertEqual(dc.load()['distribution package builder | 0.4.7'], {
            'meta': {'name': 'Distribution Package Builder', 'version': '0.4.7'},
            'channels': {}, 'artifacts': [],
        })

    def test_custom_tag_and_scoop_ref_are_not_guessed(self):
        source = self.seed_dpb()
        source['channels']['github']['version'] = 'release-0.4.6-windows'
        source['channels']['scoop']['ref'] = 'v0.4.6'
        dc.save({'distribution package builder | 0.4.6': source})
        out = self.run_menu('2', 'Distribution Package Builder', '0.4.7', '2',
                            'release-0.4.7-windows', '', 'COPY SETUP', '0')
        channels = dc.load()['distribution package builder | 0.4.7']['channels']
        self.assertNotIn('scoop', channels)
        self.assertEqual(channels['github']['version'], 'release-0.4.7-windows')
        self.assertNotIn('release-0.4.6-windows', out)

    def test_concurrent_settings_change_is_not_overwritten(self):
        original = self.seed_dpb()
        updated = {'distribution package builder | 0.4.6': original}
        updated['distribution package builder | 0.4.6']['meta']['publisher'] = 'Another window'
        with patch.object(dc, 'load', side_effect=[
            {'distribution package builder | 0.4.6': {
                **original, 'meta': {k: v for k, v in original['meta'].items() if k != 'publisher'}
            }},
            updated,
        ]), patch.object(dc, 'save', wraps=dc.save) as save:
            self.run_menu('2', 'Distribution Package Builder', '0.4.7', '2', 'COPY SETUP')
        save.assert_not_called()
