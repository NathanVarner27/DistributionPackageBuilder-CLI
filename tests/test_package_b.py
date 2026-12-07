import unittest
from unittest.mock import patch
from dbp.ecosystem_status import readiness
from dbp.cli import parser, run_args

class EcosystemStatusTests(unittest.TestCase):
    def test_missing_services(self):
        with patch('dbp.ecosystem_status.locate_catalogue', return_value={'status':'missing','version_verified':False}), patch('dbp.ecosystem_status.projectshell_profiles', return_value={'status':'NOT_FOUND','profiles':[]}):
            result = readiness()
        self.assertTrue(result['standalone_supported'])
        self.assertEqual(result['actions_performed'], [])
        self.assertEqual(result['ndlog']['status'], 'adapter-present')
    def test_no_profile_details(self):
        with patch('dbp.ecosystem_status.locate_catalogue', return_value={'status':'linked','version_verified':False,'root':'private'}), patch('dbp.ecosystem_status.projectshell_profiles', return_value={'status':'OK','profiles':[{'name':'private'}]}):
            result = readiness()
        self.assertEqual(result['projectshell']['profile_count'],1)
        self.assertNotIn('private',str(result))
    def test_cli(self):
        with patch('dbp.ecosystem_status.readiness', return_value={'ok':True}):
            self.assertEqual(run_args(parser().parse_args(['ecosystem-status'])), {'ok':True})
