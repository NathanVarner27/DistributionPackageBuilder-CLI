"""On-demand status updates never install or conflate discovery with approval."""
from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc


class ChannelStatusUpdatesTests(unittest.TestCase):
    def setUp(self):
        self.previous = {'status': 'Pending approval', 'time': 'previous'}
        self.profile = {
            'meta': {'name': 'Demo', 'version': '1.2.0'},
            'channels': {
                'winget': {'id': 'Owner.App', 'check': dict(self.previous)},
                'choco': {'id': 'demo.portable', 'private': 'Awaiting approval',
                          'check': dict(self.previous)},
                'store': {'id': '9N6ZWW792GSS', 'private': 'Awaiting approval'},
            },
            'artifacts': [],
        }

    def group(self, provider, approval='CHECK'):
        with patch.object(dc, 'fetch', side_effect=provider) as fetch, \
                patch('builtins.input', return_value=approval), redirect_stdout(io.StringIO()) as out:
            saved = dc.check_all(self.profile)
        return out.getvalue(), fetch, saved

    def test_public_approval_and_catalog_transitions(self):
        xml = b'''<entry xmlns="http://www.w3.org/2005/Atom"
                      xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices">
          <title>demo.portable</title><d:Version>1.2.0</d:Version>
          <d:PackageStatus>Approved</d:PackageStatus><d:IsLatestVersion>true</d:IsLatestVersion>
        </entry>'''

        def provider(url):
            if 'api.github.com' in url:
                self.assertIn('/1.2.0', url)
                return 200, json.dumps([{'name': 'Owner.App.yaml'}]).encode()
            self.assertIn("Version='1.2.0'", url)
            return 200, xml

        out, fetch, saved = self.group(provider)
        self.assertTrue(saved)
        self.assertEqual(fetch.call_count, 2)
        self.assertIn('Changed: WinGet: Pending approval -> Listed in catalog source', out)
        self.assertIn('Changed: Chocolatey: Pending approval -> Public listing confirmed', out)
        self.assertIn('Microsoft Store is not checked automatically', out)
        self.assertIn('does not prove the client can install', out)
        self.assertNotIn('check', self.profile['channels']['store'])
        self.assertEqual(self.profile['channels']['choco']['private'], 'Awaiting approval')

    def test_timestamp_changes_are_not_status_changes(self):
        with patch.object(dc, 'verify', return_value=dc.result('Pending approval', 'Still pending')):
            out, _, saved = self.group(None)
        self.assertTrue(saved)
        self.assertIn('No status changes among channels with comparable results.', out)
        self.assertIn('Unchanged: 2', out)
        self.assertNotIn('Changed:', out)
        self.assertNotEqual(self.profile['channels']['winget']['check']['time'], 'previous')

    def test_incomplete_check_keeps_last_saved_result(self):
        out, _, saved = self.group(lambda url: (503, b''))
        self.assertFalse(saved)
        self.assertIn('Check incomplete: WinGet: could not verify; saved result kept.', out)
        self.assertNotIn('Changed:', out)
        self.assertEqual(self.profile['channels']['winget']['check'], self.previous)
        self.assertEqual(self.profile['channels']['choco']['check'], self.previous)

    def test_first_result_is_not_a_change(self):
        self.profile['channels']['winget'].pop('check')
        with patch.object(dc, 'verify', return_value=dc.result('Pending approval', 'Still pending')):
            out, _, saved = self.group(None)
        self.assertTrue(saved)
        self.assertIn('First result: WinGet: Pending approval', out)
        self.assertNotIn('Changed:', out)

    def test_cancelling_option_16_does_not_fetch_or_save(self):
        with patch.object(dc, 'load', return_value={'demo': self.profile}), \
                patch.object(dc, 'fetch') as fetch, patch.object(dc, 'save') as save, \
                patch('builtins.input', side_effect=['1', '16', '', '0']), redirect_stdout(io.StringIO()) as out:
            dc.menu()
        self.assertIn('Cancelled. No checks run.', out.getvalue())
        fetch.assert_not_called()
        save.assert_not_called()
