import unittest,tempfile,json
from pathlib import Path
from datetime import datetime,timezone
from unittest.mock import patch
from dbp import safety_v31 as m
from dbp.distribution_safety import SafetyError,digest
class Tests(unittest.TestCase):
    def test_export(self):
        with tempfile.TemporaryDirectory() as t,patch.object(m.v,'state',return_value=Path(t)):
            f=Path(t)/'a.json';f.write_text(json.dumps({'path':r'C:\Users\Example\file','private_text':'do not export'}));h=digest(f)
            r=m.export_summary([f],'EXPORT PORTABLE SUMMARY');s=Path(r['record']).read_text();self.assertNotIn('Example',s);self.assertNotIn('private_text',s);self.assertIn(h,s);self.assertEqual(digest(f),h)
    def test_secret(self):
        with tempfile.TemporaryDirectory() as t,patch.object(m.v,'state',return_value=Path(t)):
            f=Path(t)/'a.json';f.write_text(json.dumps({'token':'sample'}))
            with self.assertRaises(SafetyError):m.portable_evidence([f])
    def test_no_approval(self):
        with self.assertRaises(SafetyError):m.export_summary([],'')
    def test_empty(self):
        with self.assertRaises(SafetyError):m.portable_evidence([])
    def db(self):return {'UpdatedAt':'2026-11-27T00:00:00Z','DownloadedAt':'2026-11-27T01:00:00Z','NextUpdate':'2026-11-28T00:00:00Z'}
    def now(self):return datetime(2026,11,27,12,tzinfo=timezone.utc)
    def test_fresh(self):self.assertTrue(m.database_status(self.db(),self.now())['freshness_within_local_policy'])
    def test_expired(self):self.assertFalse(m.database_status(self.db(),datetime(2026,11,29,tzinfo=timezone.utc))['freshness_within_local_policy'])
    def test_future(self):
        d=self.db();d['DownloadedAt']='2026-11-28T00:00:00Z';self.assertFalse(m.database_status(d,self.now())['freshness_within_local_policy'])
    def test_naive(self):
        d=self.db();d['UpdatedAt']='2026-11-27T00:00:00'
        with self.assertRaises(SafetyError):m.database_status(d,self.now())
    def test_missing(self):
        with self.assertRaises(SafetyError):m.database_status({},self.now())
    def test_scanner_unapproved(self):
        with self.assertRaises(SafetyError):m.scanner_metadata('')
