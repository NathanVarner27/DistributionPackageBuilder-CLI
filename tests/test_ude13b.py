import unittest
from unittest.mock import patch
from dbp import safety_v49 as m
from dbp.distribution_safety import SafetyError
P={'repository':'owner/repo','source_sha':'a'*40,'git_tag':'v1','artifacts':[{'name':'a.zip','size':1,'sha256':'b'*64}],'checksum_file':None}
A={'name':'a.zip','id':2,'status':'exact-metadata-match'}
class Tests(unittest.TestCase):
    def setUp(self):
        self.s={'distribution':P,'matches':[{'id':1,'assets':[A.copy()],'missing':[]}],'tag_target':None}
        for obj,name,value in [(m.prior,'inspect',self.s),(m.gh,'api',{}),(m.gh,'identity',{'title':'draft'}),(m.gh,'readback',None),(m.v,'save','receipt.json')]:
            p=patch.object(obj,name,return_value=value);p.start();self.addCleanup(p.stop)
    def test_readback(self):
        self.assertEqual(m.review('p','f',1)['bytes_verified'],1);m.gh.readback.assert_called_once()
    def test_wrong_id(self):self.assertRaises(SafetyError,m.snapshot,'p','f',2)
    def test_wrong_asset(self):
        self.s['matches'][0]['assets'][0]['status']='different';self.assertRaises(SafetyError,m.snapshot,'p','f',1)
    def test_readback_failure(self):
        m.gh.readback.side_effect=SafetyError('bad bytes');self.assertRaises(SafetyError,m.review,'p','f',1)
    def test_no_approval(self):
        with patch.object(m.v,'run') as run:self.assertRaises(SafetyError,m.upload,'p','f',1,'NO');run.assert_not_called()
    def test_complete_no_mutation(self):
        with patch.object(m.v,'run') as run:self.assertEqual(m.upload('p','f',1,'UPLOAD MISSING DRAFT ASSETS 1')['status'],'already-complete');run.assert_not_called()
    def test_missing_security_block(self):
        self.s['matches'][0].update(assets=[],missing=['a.zip'])
        with patch.object(m.prior.security,'publication_gate',side_effect=SafetyError('blocked')),patch.object(m.v,'run') as run:self.assertRaises(SafetyError,m.upload,'p','f',1,'UPLOAD MISSING DRAFT ASSETS 1');run.assert_not_called()
