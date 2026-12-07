import unittest
from unittest.mock import patch
from dbp import safety_v44 as m
from dbp.distribution_safety import SafetyError

class Unified(unittest.TestCase):
    def test_requires_approval(self):
        with self.assertRaises(SafetyError):m.batch('p','f',['local'],'yes')
    def test_duplicate(self):
        with self.assertRaises(SafetyError):m.batch('p','f',['local','local'],'PREPARE SELECTED DESTINATIONS')
    def test_bad_destination(self):
        with self.assertRaises(SafetyError):m.batch('p','f',['other'],'PREPARE SELECTED DESTINATIONS')
    @patch.object(m.v,'save',return_value='record')
    @patch.object(m.profiles,'prepare_saved',return_value={'record':'general'})
    @patch.object(m.ghcr,'prepare',return_value={'x':1})
    @patch.object(m.ghcr,'template',return_value={})
    @patch.object(m.github,'prepare',return_value={'x':2})
    @patch.object(m.github,'template',return_value={})
    def test_batch(self,gt,gp,ct,cp,ps,save):
        r=m.batch('p','f',['local','github-release','ghcr','winget'],'PREPARE SELECTED DESTINATIONS',12)
        self.assertTrue(r['all_prepared']);self.assertFalse(r['execution_authorized']);self.assertFalse(r['public_mutations']);self.assertEqual(len(r['completed']),4)
        gp.assert_called_once_with('p','f',12,'REVIEW GENERAL GITHUB RELEASE');cp.assert_called_once()
    @patch.object(m.v,'save',return_value='record')
    @patch.object(m.profiles,'prepare_saved',return_value={'record':'general'})
    @patch.object(m.ghcr,'prepare')
    def test_stop(self,cp,ps,save):
        r=m.batch('p','f',['local','github-release','ghcr'],'PREPARE SELECTED DESTINATIONS')
        self.assertFalse(r['all_prepared']);self.assertEqual(r['blocked']['destination'],'github-release');self.assertEqual(len(r['completed']),1);cp.assert_not_called()
    def test_no_submission(self):
        with self.assertRaises(SafetyError):m.execute('p','f','winget')
    @patch.object(m.github,'prepare',return_value={'target':'t'})
    @patch.object(m.github,'authorize',side_effect=SafetyError('missing review'))
    @patch.object(m.github,'publish')
    @patch('builtins.input',return_value='x')
    def test_no_publish_without_review(self,i,pub,auth,prep):
        with self.assertRaises(SafetyError):m.execute('p','f','github-release',12)
        pub.assert_not_called()
