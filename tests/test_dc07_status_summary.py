"""Distribution Center status summaries use saved evidence without changing it."""
from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc


class StatusSummaryTests(unittest.TestCase):
    def render(self, channels):
        profile = {'meta': {'name': 'Demo', 'version': '1.0.0'}, 'channels': channels, 'artifacts': []}
        with redirect_stdout(StringIO()) as output:
            dc.dashboard(profile)
        return output.getvalue()

    def test_groups_evidence_before_details_without_claiming_install(self):
        out = self.render({
            'github': {'check': {'status': 'Public listing confirmed'}},
            'winget': {'check': {'status': 'Pending approval'}},
            'choco': {'private': 'Submitted', 'check': {'status': 'Exact version not found'}},
            'file': {},
        })
        summary, details = out.split('Channel details:', 1)
        self.assertIn('Check or follow up: Chocolatey', summary)
        self.assertIn('Pending public review: WinGet', summary)
        self.assertIn('Public evidence recorded: GitHub Releases', summary)
        self.assertIn('No separate public listing: Standalone files', summary)
        self.assertIn('not proof of rejection', summary)
        self.assertIn('does not verify downloads or installation', summary)
        self.assertIn('Submission: Submitted', details)
        self.assertNotIn('Submitted', summary)

    def test_unchecked_and_manual_channels_need_follow_up(self):
        out = self.render({'store': {'check': {'status': 'Manual check needed'}}, 'npm': {}})
        self.assertIn('Check or follow up: Microsoft Store, npm', out)
        self.assertNotIn('Public evidence recorded:', out)

    def test_empty_profile_points_to_add_channel_option(self):
        out = self.render({})
        self.assertIn('Choose option 3', out)
        self.assertNotIn('At a glance', out)

    def test_menu_option_one_never_fetches_or_saves(self):
        profile = {'meta': {'name': 'Demo', 'version': '1.0.0'},
                   'channels': {'github': {}}, 'artifacts': []}
        with patch.object(dc, 'load', return_value={'demo': profile}), \
                patch.object(dc, 'save') as save, patch.object(dc, 'fetch') as fetch, \
                patch('builtins.input', side_effect=['1', '1', '0']), \
                redirect_stdout(StringIO()) as output:
            dc.menu()
        self.assertIn('Check or follow up: GitHub Releases', output.getvalue())
        save.assert_not_called()
        fetch.assert_not_called()
