import unittest
from unittest.mock import patch
from dbp import safety_v32 as m
from dbp.distribution_safety import SafetyError
class Tests(unittest.TestCase):
    def test_empty(self):
        r=m.trivy_counts({'SchemaVersion':2});self.assertTrue(r['empty_results_require_review']);self.assertFalse(r['coverage_verified'])
    def test_schema(self):
        with self.assertRaises(SafetyError):m.trivy_counts({'SchemaVersion':1})
    def test_target(self):
        with self.assertRaises(SafetyError):m.trivy_counts({'SchemaVersion':2,'Results':[{}]})
    def test_counts(self):
        r=m.trivy_counts({'SchemaVersion':2,'Results':[{'Target':'private/path','Class':'lang-pkgs','Vulnerabilities':[{'Severity':'HIGH'},{'Severity':'LOW'}],'Secrets':[{'Match':'private'}]}]});self.assertEqual(r['high_or_critical'],1);self.assertEqual(r['vulnerabilities'],2);self.assertEqual(r['secrets'],1);self.assertNotIn('private',str(r))
    def test_bad_severity(self):
        with self.assertRaises(SafetyError):m.trivy_counts({'SchemaVersion':2,'Results':[{'Target':'a','Vulnerabilities':[{'Severity':'unexpected'}]}]})
    def test_bad_list(self):
        with self.assertRaises(SafetyError):m.trivy_counts({'SchemaVersion':2,'Results':[{'Target':'a','Secrets':'bad'}]})
    def test_scan_approval(self):
        with patch.object(m.pub,'preview') as f:
            with self.assertRaises(SafetyError):m.current_scans(None,[], '')
            f.assert_not_called()
    def test_review_approval(self):
        with patch.object(m.pub,'preview') as f:
            with self.assertRaises(SafetyError):m.review_index(None,[],None,None,'')
            f.assert_not_called()
    def test_stale(self):
        with patch.object(m.v,'root_path'),patch.object(m.v,'inventory',return_value={'x':'hash'}),patch.object(m.old,'scanner_metadata',return_value={'database':{'freshness_within_local_policy':False}}),patch.object(m.v,'scanners') as scan:
            with self.assertRaises(SafetyError):m.scanner_scope('unused')
            scan.assert_not_called()
