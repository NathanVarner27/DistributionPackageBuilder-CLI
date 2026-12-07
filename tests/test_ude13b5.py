import unittest
from unittest.mock import patch
from dbp import safety_v53 as m
from dbp.distribution_safety import SafetyError

class Readiness(unittest.TestCase):
    def setUp(self):
        self.p={'repository':'a/b','source_sha':'a'*40,'version':'1','artifacts':[{'name':'a.exe'}]}
        for obj,name,value in [(m.profiles,'load_profile',({},self.p)),(m.profiles,'exact_folder',True),(m.v,'save','receipt.json'),(m.profiles,'prepare_saved',{'plan':self.p,'record':'local.json'})]:
            p=patch.object(obj,name,return_value=value);p.start();self.addCleanup(p.stop)
    def test_scope(self):
        for s in [[],['local','local'],['invalid']]:
            with self.assertRaises(SafetyError):m.review('p','f',s,'REVIEW DESTINATION READINESS')
    def test_approval(self):
        with self.assertRaises(SafetyError):m.review('p','f',['local'],'YES')
    def test_local_store(self):
        r=m.review('p','f',['local','microsoft-store'],'REVIEW DESTINATION READINESS');self.assertEqual([x['status'] for x in r['destinations']],['verified-export-candidate','external-evidence-required']);self.assertFalse(r['execution_authorized']);self.assertFalse(r['remote_mutations'])
    def test_blocked_independent(self):
        r=m.review('p','f',['github-release','local'],'REVIEW DESTINATION READINESS');self.assertEqual([x['status'] for x in r['destinations']],['blocked','verified-export-candidate'])
    def test_winget_unavailable(self):
        with patch.object(m.handoff.lookup,'winget_lookup',return_value={'identifier_uniqueness_verified':False}),patch.object(m.handoff,'installer_url',return_value='https://github.com/a'),patch.object(m.handoff,'public_readback',return_value={'verified':False}):
            r=m.review('p','f',['winget'],'REVIEW DESTINATION READINESS',identifier='A.B',installer='a.exe');self.assertIn('Exact installer not publicly available',r['destinations'][0]['blockers']);self.assertFalse(r['destinations'][0]['submission_authorized'])
    def test_github(self):
        with patch.object(m.assets,'review',return_value={'complete':True,'bytes_verified':3,'record':'review.json'}):
            r=m.review('p','f',['github-release'],'REVIEW DESTINATION READINESS',draft_id=5);self.assertEqual(r['destinations'][0]['bytes_verified'],3);self.assertFalse(r['execution_authorized'])
