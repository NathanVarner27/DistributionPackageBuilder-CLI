import unittest
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
from dbp import safety_v46 as m
from dbp.distribution_safety import SafetyError
class SecurityTests(unittest.TestCase):
    def test_approval(self):
        with self.assertRaises(SafetyError):m.collect('p','f','yes')
        with self.assertRaises(SafetyError):m.recheck('p','f','r','yes')
    def test_freshness(self):
        now=datetime.now(timezone.utc)
        self.assertTrue(m.freshness((now-timedelta(hours=23)).isoformat(),now))
        self.assertFalse(m.freshness((now-timedelta(hours=25)).isoformat(),now))
        self.assertFalse(m.freshness((now+timedelta(seconds=1)).isoformat(),now))
        self.assertFalse(m.freshness(now.replace(tzinfo=None).isoformat(),now))
    def test_scan_status(self):
        row={'scanner_exits_ok':True,'structured_trivy_exit':0,'structured_counts':{'high_or_critical':0,'secrets':0},'database':{'freshness_within_local_policy':True}}
        self.assertTrue(m.scan_pass(row));row['structured_counts']['secrets']=1;self.assertFalse(m.scan_pass(row))
    @patch.object(m.profiles,'load_profile',return_value=({},{}))
    @patch.object(m.profiles,'exact_folder',return_value=False)
    def test_artifact_drift(self,*args):
        with self.assertRaises(SafetyError):m.identity('p','f')
    @patch.object(m,'identity')
    @patch.object(m.profiles,'prepare_saved')
    def test_plan_mismatch(self,prepare,identity):
        p=dict(repository='a/b',source_sha='a'*40,version='1',git_tag='v1',workflow='a.yml',artifacts=[],checksum_file=None)
        identity.return_value=('root',p);prepare.return_value={'plan':dict(p,source_sha='b'*40)}
        with self.assertRaises(SafetyError):m.collect('p','f','RUN PROFILE SECURITY EXAMINATION')
