import hashlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v52 as m
from dbp.distribution_safety import SafetyError
class ReplacementTests(unittest.TestCase):
    def setUp(self):
        self.h='a'*64;self.n='a.zip';self.r='dbp-retained-'+self.h[:16]+'-2.asset';self.q='dbp-rollback-'+self.h[:16]+'-2.asset'
        self.data=b'new';self.target={'name':self.n,'size':3,'sha256':hashlib.sha256(self.data).hexdigest()};self.original={'id':2,'size':3,'sha256':'b'*64};self.new={'id':3,'size':3,'sha256':self.target['sha256']}
        self.before={'distribution':{'repository':'owner/repo'},'draft_id':1,'identity':{},'assets':{self.n:self.original}}
        self.c={'schema':'dbp-replace-checkpoint-v1','before':self.before,'name':self.n,'retained':self.r,'target':self.target,'plan_sha256':self.h,'publication_authorized':False}
    def test_noop_and_approval(self):
        with patch.object(m,'checked_plan',return_value=({'status':'already-complete'},self.h)),patch.object(m,'rename') as rename,patch.object(m,'upload') as upload:
            with self.assertRaises(SafetyError):m.execute('p','f',1,'receipt','NONE','')
            self.assertEqual(m.execute('p','f',1,'receipt','NONE','REPLACE DRAFT ASSET 1 NONE '+self.h)['status'],'already-complete');rename.assert_not_called();upload.assert_not_called()
    def test_classification(self):
        mid=m.moved(self.before,self.n,self.r);after=dict(mid,assets=dict(mid['assets'],**{self.n:self.new}));inter=m.moved(after,self.n,self.q);done=m.moved(inter,self.r,self.n)
        for s,label in [(self.before,'original-intact'),(mid,'original-retained-only'),(after,'replacement-retained'),(inter,'rollback-intermediate'),(done,'rolled-back-new-retained')]:self.assertEqual(m.classify(self.c,s)[0],label)
        with self.assertRaises(SafetyError):m.classify(self.c,dict(after,assets=dict(after['assets'],unexpected=self.new)))
    def test_replacement(self):
        mid=m.moved(self.before,self.n,self.r);after=dict(mid,assets=dict(mid['assets'],**{self.n:self.new}))
        p=dict(self.before,status='replacement-plan-only',unexpected=[],missing=[],changes=[{'name':self.n,'old':self.original,'new':self.target}],backup_receipt='backup')
        with tempfile.TemporaryDirectory() as td:
            (Path(td)/self.n).write_bytes(self.data)
            with patch.object(m,'checked_plan',return_value=(p,self.h)),patch.object(m,'state',side_effect=[self.before,self.before,self.before,mid,after]),patch.object(m.old.profiles,'private_record',return_value=({'assets':self.before['assets']},None)),patch.object(m.old.profiles,'exact_folder',return_value=True),patch.object(m.old.prior.security,'publication_gate',return_value={'record':'security.json'}),patch.object(m.v,'save',return_value='checkpoint.json'),patch.object(m,'rename') as ren,patch.object(m,'upload') as up:
                out=m.execute('p',td,1,'receipt',self.n,'REPLACE DRAFT ASSET 1 '+self.n+' '+self.h)
                self.assertEqual(out['status'],'replaced-original-retained');ren.assert_called_once_with('owner/repo',2,self.r);up.assert_called_once()
    def test_rollback(self):
        mid=m.moved(self.before,self.n,self.r);after=dict(mid,assets=dict(mid['assets'],**{self.n:self.new}));inter=m.moved(after,self.n,self.q);done=m.moved(inter,self.r,self.n)
        with patch.object(m.old.profiles,'private_record',return_value=(self.c,Path('checkpoint'))),patch.object(m,'digest',return_value=self.h),patch.object(m,'state',side_effect=[after,after,inter,done]),patch.object(m,'rename') as ren,patch.object(m.v,'save',return_value='rollback.json'):
            out=m.recover('p','f',1,'receipt','ROLL BACK DRAFT 1 '+self.h);self.assertEqual(out['status'],'rolled-back-new-retained');self.assertEqual(ren.call_count,2)
    def test_reject_changed_remote(self):
        with patch.object(m.old.profiles,'private_record',return_value=(self.c,Path('checkpoint'))),patch.object(m,'digest',return_value=self.h),patch.object(m,'state',return_value=dict(self.before,identity={'title':'changed'})),patch.object(m,'rename') as ren:
            with self.assertRaises(SafetyError):m.recover('p','f',1,'receipt','ROLL BACK DRAFT 1 '+self.h)
            ren.assert_not_called()
