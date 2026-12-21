from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, release_everywhere as rw


def fixture():
    saved = {
        'meta': {'name': 'Distribution Package Builder', 'version': '0.4.7'},
        'channels': {
            'github': {'id': 'NathanVarner27/DistributionPackageBuilder-CLI', 'version': 'v0.4.7'},
            'ghcr': {'id': 'nathanvarner27/distributionpackagebuilder-cli', 'version': '0.4.7'},
            'scoop': {'id': 'NathanVarner27/DistributionPackageBuilder-CLI', 'version': '0.4.7', 'package': 'dpb'},
            'winget': {'id': 'NathanVarner27.DistributionPackageBuilder', 'version': '0.4.7'},
            'choco': {'id': 'dpb.portable', 'version': '0.4.7'},
            'store': {'id': '9NP5FTG4996Z', 'version': '0.4.7.0'},
        },
        'artifacts': [],
    }
    profile = deepcopy(saved)
    profile['meta']['version'] = '0.5.0'
    for key, channel in profile['channels'].items():
        channel['version'] = {'store': '0.5.0.0', 'github': 'v0.5.0'}.get(key, '0.5.0')
    for key, channel in saved['channels'].items():
        if key == 'winget':
            channel['private'] = 'Awaiting approval'
        else:
            channel['check'] = {'status': 'Public listing confirmed', 'time': '2026-01-01T00:00:00Z'}
    return profile, saved


class ReleaseEverywhereTests(unittest.TestCase):
    def test_default_order_and_update_never_promotes_pending_to_public(self):
        profile, saved = fixture()
        rows = rw.plan(profile, [saved], 'update')
        self.assertEqual([r['key'] for r in rows], list(rw.DEFAULT_ORDER[:6]))
        self.assertEqual(rows[0]['version'], 'v0.5.0')
        self.assertEqual(rows[-1]['version'], '0.5.0.0')
        self.assertIn('earlier submission pending', rows[3]['step'])
        self.assertTrue(rows[0]['step'].startswith('UPDATE candidate'))
        self.assertEqual(rows[1]['depends_on'], ('github',))
        self.assertEqual(rows[-1]['depends_on'], ())

    def test_reorder_accepts_independence_and_rejects_inversion_or_duplicates(self):
        profile, saved = fixture()
        good = ['store', 'github', 'choco', 'winget', 'scoop', 'ghcr']
        self.assertEqual([r['key'] for r in rw.plan(profile, [saved], 'update', good)], good)
        with self.assertRaisesRegex(dc.CenterError, 'must precede'):
            rw.plan(profile, [saved], 'update', ['ghcr', 'github', *good[2:-1], 'store'])
        with self.assertRaisesRegex(dc.CenterError, 'exactly once'):
            rw.plan(profile, [saved], 'update', [*good[:-1], 'store'])

    def test_publish_separates_first_pending_existing_and_different_listings(self):
        profile, saved = fixture()
        profile['channels']['scoop']['package'] = 'different'
        profile['channels']['store']['version'] = ''
        rows = {r['key']: r for r in rw.plan(profile, [saved], 'publish')}
        self.assertIn('use Update Everywhere', rows['github']['step'])
        self.assertIn('FIRST RELEASE candidate', rows['scoop']['step'])
        self.assertIn('earlier submission pending', rows['winget']['step'])
        self.assertIn('missing listing ID or exact version', rows['store']['step'])
        self.assertNotIn('prior', {k: v for k, v in rows['scoop'].items() if v is not None})

    def test_actual_distribution_center_route_is_offline_and_read_only(self):
        profile, saved = fixture()
        profiles = {'target': profile, 'prior': saved}
        with TemporaryDirectory() as home, patch.object(dc, 'folder_base', return_value=Path(home)), \
                patch.object(dc, 'pick_application', return_value='target'):
            dc.save(profiles)
            with patch.object(dc, 'save', side_effect=AssertionError('write forbidden')), \
                    patch.object(dc, 'verify', side_effect=AssertionError('network forbidden')), \
                    patch('builtins.input', side_effect=['25', '1', '1', '2 1 3 4 5 6',
                                                         '1', '6 1 2 3 4 5', '0', '0']), \
                    redirect_stdout(StringIO()) as text:
                dc.menu()
            self.assertEqual(dc.load(), profiles)
        self.assertIn('Order not changed: GitHub Releases must precede', text.getvalue())
        self.assertIn('1. Microsoft Store', text.getvalue())
        self.assertIn('No channel contacted', text.getvalue())
