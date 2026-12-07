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
