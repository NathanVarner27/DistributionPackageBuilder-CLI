import unittest,tempfile,hashlib
from pathlib import Path
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
from types import SimpleNamespace
from dbp import safety_v41 as m
from dbp.distribution_safety import SafetyError
class IndependentGHCR(unittest.TestCase):
    def setUp(self):
        self.p={'repository':'Owner/Project','version':'1.2.0','git_tag':'v1.2.0','source_sha':'a'*40,'artifacts':[{'name':'a.exe','sha256':'b'*64,'size':3}],'checksum_file':{'name':'SHA256SUMS.txt','sha256':'c'*64,'size':80}}
        self.plan={'distribution':self.p,'target':m.reference(self.p),'signatures':{'a.exe':False},'runtime_sha256':'d'*64}
        self.now=datetime.now(timezone.utc);self.r=m.template(self.plan);self.r.update(reviewer='reviewer',issued_utc=(self.now-timedelta(minutes=1)).isoformat(),expires_utc=(self.now+timedelta(hours=1)).isoformat(),unsigned_policy='allow-unsigned-ghcr')
        for k in ('binary_review_completed','scanner_freshness_and_coverage_reviewed','destination_adapter_reviewed','shared_execution_gate_reviewed','non_atomic_tag_creation_reviewed','unsigned_disclosure_reviewed'):self.r[k]=True
        for row in self.r['controls'].values():row.update(accepted=True,evidence='Reviewed exact evidence and verified results.')
        for k in m.auth.REPORTS:self.r[k].update(sha256='e'*64,methodology='Independent review of exact artifact and source evidence.')
        p=patch.object(m.auth,'runtime_identity',return_value='d'*64);p.start();self.addCleanup(p.stop)
    def test_target(self):self.assertEqual(self.plan['target'],'ghcr.io/owner/project:1.2.0')
    def test_latest(self):
        with self.assertRaises(SafetyError):m.reference(dict(self.p,version='latest'))
    def test_signed_review_declarations(self):self.assertTrue(m.validate(self.plan,self.r,self.now))
    def test_blank_template(self):
        with self.assertRaises(SafetyError):m.validate(self.plan,m.template(self.plan),self.now)
    def test_control(self):
        self.r['controls']['S03']['accepted']=False
        with self.assertRaises(SafetyError):m.validate(self.plan,self.r,self.now)
    def test_unsigned(self):
        self.r['unsigned_disclosure_reviewed']=False
        with self.assertRaises(SafetyError):m.validate(self.plan,self.r,self.now)
    def test_expired(self):
        with self.assertRaises(SafetyError):m.validate(self.plan,self.r,self.now+timedelta(days=1))
    def test_changed_plan(self):
        with self.assertRaises(SafetyError):m.validate(dict(self.plan,target='ghcr.io/other/project:1.2.0'),self.r,self.now)
    def test_absent(self):m.absent(SimpleNamespace(returncode=1,stderr='manifest unknown'))
    def test_ambiguous(self):
        for msg in ('404','unauthorized manifest unknown','connection failed'):
            with self.assertRaises(SafetyError):m.absent(SimpleNamespace(returncode=1,stderr=msg))
    def test_existing(self):
        with self.assertRaises(SafetyError):m.absent(SimpleNamespace(returncode=0,stderr=''))
    def test_no_approval(self):
        with patch.object(m,'prepare') as p:
            with self.assertRaises(SafetyError):m.publish('', '', (), '', '', self.plan,{})
            p.assert_not_called()
    def test_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);src=root/'src';src.mkdir();dst=root/'dst';dst.mkdir();(src/'a.exe').write_bytes(b'abc');h=hashlib.sha256(b'abc').hexdigest();(src/'SHA256SUMS.txt').write_text(h+'  a.exe\n',encoding='ascii');rows=m.m.inventory(src);self.plan['distribution'].update(artifacts=rows,checksum_file=m.m.checksum_file(src,rows));self.assertEqual(m.stage(self.plan,src,dst),m.hashes(self.plan))
    def test_no_draft_dependency(self):
        with patch.object(m.profiles,'load_profile',return_value=({},self.p)),patch.object(m.profiles,'prepare_saved',return_value={'plan':self.p}),patch.object(m.v,'signature',return_value={'sha256':'b'*64,'signature_verified':False}),patch.object(m.profiles,'exact_folder',return_value=True):
            self.assertEqual(m.prepare('profile','folder','REVIEW INDEPENDENT GHCR PLAN')['target'],self.plan['target'])
    def test_readback(self):
        import json
        h='sha256:'+'f'*64; desc='disclosed'; calls=[]
        def cmd(exe,args,**kwargs):
            calls.append(args[0]);return SimpleNamespace(returncode=0,stdout=h if args[0]=='resolve' else json.dumps({'artifactType':m.ARTIFACT_TYPE,'annotations':{'org.opencontainers.image.source':'https://github.com/Owner/Project','org.opencontainers.image.revision':'a'*40,'org.opencontainers.image.description':desc}}) if args[0]=='manifest' else '')
        with patch.object(m.v,'inventory',return_value={'a.exe':'b'*64}):m.verify_registry(cmd,'oras',[],self.plan,{'a.exe':'b'*64},h,desc,Path('.'))
        self.assertEqual(calls,['resolve','pull','manifest','resolve'])
    def test_readback_rejects_changed_tag(self):
        with self.assertRaises(SafetyError):m.verify_registry(lambda *a,**k:SimpleNamespace(returncode=0,stdout='wrong'),'oras',[],self.plan,{},'sha256:'+'f'*64,'desc',Path('.'))
