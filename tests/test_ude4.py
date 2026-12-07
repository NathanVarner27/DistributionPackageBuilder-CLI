import unittest,hashlib
from unittest.mock import patch
from dbp import safety_v42 as m
from dbp.distribution_safety import SafetyError

class TestUDE4(unittest.TestCase):
    def setUp(self):
        self.p={'repository':'example/demo','git_tag':'v2.0','source_sha':'a'*40,'artifacts':[{'name':'test.exe','size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}],'checksum_file':{'name':'SHA256SUMS.txt','size':4,'sha256':'b'*64}}
        self.rows=[dict(name=x['name'],size=x['size'],digest='sha256:'+x['sha256'],id=i+1,state='uploaded') for i,x in enumerate([*self.p['artifacts'],self.p['checksum_file']])]
        self.release=dict(id=12,draft=True,tag_name='v2.0',target_commitish='a'*40,prerelease=False,name='Test',body='Notes')
    def test_exact_identity(self):
        self.assertEqual(m.identity(self.p,self.release,12)['title'],'Test')
    def test_wrong_draft(self):
        with self.assertRaises(SafetyError):m.identity(self.p,self.release,13)
    def test_wrong_commit(self):
        with self.assertRaises(SafetyError):m.identity(self.p,dict(self.release,target_commitish='main'),12)
    def test_wrong_tag(self):
        with self.assertRaises(SafetyError):m.identity(self.p,dict(self.release,tag_name='v3'),12)
    def test_inventory(self):
        self.assertEqual(len(m.inventory(self.p,self.rows)),2)
    def test_extra(self):
        with self.assertRaises(SafetyError):m.inventory(self.p,self.rows+[dict(self.rows[0],name='extra')])
    def test_missing(self):
        with self.assertRaises(SafetyError):m.inventory(self.p,self.rows[:1])
    def test_changed_digest(self):
        with self.assertRaises(SafetyError):m.inventory(self.p,[dict(self.rows[0],digest='sha256:'+'c'*64),self.rows[1]])
    def test_duplicate(self):
        with self.assertRaises(SafetyError):m.inventory(self.p,self.rows+[self.rows[0]])
    def test_readback(self):
        with patch.object(m,'api',return_value=b'abc'):m.readback('example/demo',{'test.exe':{'id':1,'size':3,'sha256':self.p['artifacts'][0]['sha256']}})
    def test_readback_wrong(self):
        with patch.object(m,'api',return_value=b'abd'):
            with self.assertRaises(SafetyError):m.readback('example/demo',{'test.exe':{'id':1,'size':3,'sha256':self.p['artifacts'][0]['sha256']}})
    def test_no_approval_no_mutation(self):
        with patch.object(m,'api') as api:
            with self.assertRaises(SafetyError):m.publish('p','f',(),'', 'NO',{'target':'example/demo@v2.0'}, {})
            api.assert_not_called()
    def test_changed_plan_no_mutation(self):
        with patch.object(m,'prepare',return_value={}),patch.object(m,'api') as api:
            with self.assertRaises(SafetyError):m.publish('p','f',(),'', 'PUBLISH example/demo@v2.0',{'target':'example/demo@v2.0','draft_id':12}, {})
            api.assert_not_called()
    def test_template_locked(self):
        t=m.template({'target':'example/demo@v2.0','runtime_sha256':'a'*64,'signatures':{'test.exe':False}})
        self.assertFalse(t['notes_reviewed']);self.assertFalse(t['concurrent_mutation_risk_reviewed']);self.assertEqual(t['unsigned_policy'],'require-signed');self.assertTrue(all(not x['accepted'] for x in t['controls'].values()))
    def test_wrong_destination_review(self):
        plan={'target':'example/demo@v2.0','runtime_sha256':'a'*64}
        with patch.object(m.auth,'verified_report',return_value=({'schema':'dbp-independent-ghcr-review-v2'},'x','y')):
            with self.assertRaises(SafetyError):m.authorize(plan,(), '')
