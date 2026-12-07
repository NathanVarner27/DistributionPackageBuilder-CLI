import unittest
from unittest.mock import patch
from dbp.core import GPBError
from dbp import actions, publisher, windows_ghcr, windows_release
class RealGuards(unittest.TestCase):
    def test_actions_dispatch_locked(self):
        with patch.object(actions, 'call') as remote:
            with self.assertRaisesRegex(GPBError, 'remote publication suspended'):
                actions.trigger_workflow(None, '', '', '')
            remote.assert_not_called()
    def test_actions_push_locked(self):
        with patch.object(actions, 'call') as remote:
            with self.assertRaisesRegex(GPBError, 'remote publication suspended'):
                actions.push_actions_review(None, '', '')
            remote.assert_not_called()
    def test_ghcr_locked(self):
        with patch.object(windows_ghcr, '_run') as remote:
            with self.assertRaisesRegex(GPBError, 'remote publication suspended'):
                windows_ghcr.publish_ghcr([], '', '', '', '', '')
            remote.assert_not_called()
    def test_windows_draft_locked(self):
        with patch.object(windows_release, 'call') as remote:
            with self.assertRaisesRegex(GPBError, 'remote publication suspended'):
                windows_release.create_windows_draft([], '', '', '', '', '')
            remote.assert_not_called()
    def test_npm_locked(self):
        with self.assertRaisesRegex(GPBError, 'remote publication suspended'):
            publisher.publish_npm(None, '', '', '')
