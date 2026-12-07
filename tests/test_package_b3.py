import unittest
from unittest.mock import patch, Mock
from dbp.ndlog_integration import Activity
from dbp.cli import main

class ActivityTests(unittest.TestCase):
    @patch('dbp.ndlog_integration.RequiredNDlog')
    def test_session(self, factory):
        factory.return_value.is_recording = True
        a = Activity()
        self.assertTrue(a.recording)
        self.assertTrue(a.event('APP_STARTED', 'DBP session started'))
        factory.return_value.log.assert_called_once_with('DBP session started', source='dbp-cli', code='APP_STARTED')
        self.assertTrue(factory.call_args.kwargs['open_app_mirror'])
        a.close()
        factory.return_value.close.assert_called_once()
    @patch('dbp.ndlog_integration.RequiredNDlog', side_effect=RuntimeError('unavailable'))
    def test_missing(self, factory):
        a = Activity()
        self.assertFalse(a.recording)
        self.assertFalse(a.event('APP_STARTED', 'test'))
        a.close()
    @patch('dbp.ndlog_integration.RequiredNDlog')
    def test_failure(self, factory):
        factory.return_value.log.side_effect = OSError('offline')
        a = Activity()
        self.assertFalse(a.event('APP_STARTED', 'test'))
    @patch('dbp.ndlog_integration.Activity')
    def test_probe(self, factory):
        factory.return_value.recording = True
        factory.return_value.event.return_value = True
        self.assertEqual(main(['ndlog-check']), 0)
        factory.return_value.close.assert_called_once()
    @patch('dbp.ndlog_integration.Activity')
    def test_discovery_inert(self, factory):
        self.assertEqual(main(['ecosystem-status']), 0)
        factory.assert_not_called()
    @patch('dbp.ndlog_integration.Activity')
    @patch('dbp.cli.menu', return_value=0)
    def test_menu_closes(self, menu, factory):
        self.assertEqual(main([]), 0)
        menu.assert_called_once_with(factory.return_value)
        factory.return_value.close.assert_called_once()
