import unittest, tempfile, json, shutil, subprocess, hashlib, base64
from types import SimpleNamespace
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v37 as m
from dbp.distribution_safety import SafetyError

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.plan={'repository':m.pub.repo,'source_sha':'a'*40,'assets':{'test.zip':{'sha256':hashlib.sha256(b'x').hexdigest(),'size':1,'id':1}},'signature_verified':False,'draft_id':1,'tag':'v1.2.0','title':'Example','notes_sha256':hashlib.sha256(b'example').hexdigest()}
        self.row=m.template(self.plan);now=datetime.now(timezone.utc)
        self.row.update(issued_utc=(now-timedelta(minutes=1)).isoformat(),expires_utc=(now+timedelta(hours=1)).isoformat(),reviewer='Independent reviewer',binary_review_completed=True,scanner_freshness_and_coverage_reviewed=True,notes_reviewed=True,unsigned_policy='allow-unsigned-github-release',destination_adapter_reviewed=True,shared_execution_gate_reviewed=True,unsigned_disclosure_reviewed=True)
        for k in self.row['controls']:self.row['controls'][k]={'accepted':True,'evidence':'Test only: controlled evidence declaration for '+k}
        for k in ('binary_report','scanner_provenance_and_coverage','missing_dependency_test','receipt_access_and_history','execution_acceptance'):self.row[k]={'sha256':hashlib.sha256(b'test evidence').hexdigest(),'methodology':'Test only: synthetic methodological description for validation','filename':k+'.txt'}
    def test_template_not_accepted(self):
        with self.assertRaises(SafetyError):m.validate(self.plan,m.template(self.plan))
    def test_valid_declarations(self):self.assertTrue(m.validate(self.plan,self.row))
    def test_changed_assets(self):
        self.row['assets']={}
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
    def test_expired(self):
        self.row['expires_utc']=(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
    def test_wrong_destination(self):
        self.row['destination']='ghcr'
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
    def test_duplicate(self):
        with self.assertRaises(SafetyError):m.unique([('a',1),('a',2)])
    def test_gate_review(self):
        self.row['shared_execution_gate_reviewed']=False
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
    def test_unsigned_policy(self):
        self.row['unsigned_policy']='require-signed'
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
    def test_no_approval(self):
        with patch.object(m,'current') as current:
            with self.assertRaises(SafetyError):m.publish(None,[],[],None,'NO',self.plan,{})
            current.assert_not_called()
    def test_changed_display(self):
        with patch.object(m,'current',return_value=self.plan),patch.object(m,'authorize',return_value={'x':1}),patch.object(m.pub.stage.meta,'gh') as gh:
            with self.assertRaises(SafetyError):m.publish(None,[],[],None,m.PHRASE,self.plan,{'x':2})
            gh.assert_not_called()
    def test_execution_mock(self):
        auth={'x':1}
        with patch.object(m,'current',return_value=self.plan),patch.object(m,'authorize',return_value=auth),patch.object(m.old.v,'save',return_value='checkpoint'),patch.object(m.pub.stage.meta,'gh') as gh,patch.object(m,'verify_github',return_value={'public_readback_verified':1}):
            out=m.publish(None,[],[],None,m.PHRASE,self.plan,auth);self.assertTrue(out['published']);gh.assert_called_once()
    def test_recheck_blocks(self):
        auth={'x':1}
        with patch.object(m,'current',return_value=self.plan),patch.object(m,'authorize',side_effect=[auth,{'x':2}]),patch.object(m.old.v,'save',return_value='checkpoint'),patch.object(m.pub.stage.meta,'gh') as gh:
            with self.assertRaises(SafetyError):m.publish(None,[],[],None,m.PHRASE,self.plan,auth)
            gh.assert_not_called()
    @unittest.skipUnless(m.signer_tool(),'OpenSSH ssh-keygen unavailable; real signature fixture not exercised')
    def test_signature_real_if_available(self):
        exe=m.signer_tool()
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);key=p/'key';report=p/'report.json';report.write_text(json.dumps(self.row),encoding='utf8')
            subprocess.run([exe,'-q','-t','ed25519','-N','','-f',str(key)],check=True,capture_output=True)
            subprocess.run([exe,'-Y','sign','-f',str(key),'-n',m.NAMESPACE,str(report)],check=True,capture_output=True)
            public=key.with_suffix('.pub');sig=report.with_suffix('.json.sig');blob=base64.b64decode(public.read_text().split()[1]);fp='SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
            self.assertEqual(m.verified_report(report,sig,public,fp)[0],self.row)
            with self.assertRaises(SafetyError):m.verified_report(report,sig,public,'SHA256:wrong')
            report.write_text('{}')
            with self.assertRaises(SafetyError):m.verified_report(report,sig,public,fp)

    def test_runtime_mismatch(self):
        self.row['dbp_runtime_sha256']='0'*64
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
    def test_ghcr_review_is_destination_bound(self):
        self.row.update(destination='ghcr',target=m.ghcr_ref(self.plan),unsigned_policy='allow-unsigned-ghcr')
        self.assertTrue(m.validate(self.plan,self.row,destination='ghcr'))
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row)
        self.row['target']='ghcr.io/other/repo:1.2.0'
        with self.assertRaises(SafetyError):m.validate(self.plan,self.row,destination='ghcr')
    def test_attachment_hashes_and_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);report=p/'review.json';report.write_text('{}')
            for k in m.REPORTS:(p/(k+'.txt')).write_bytes(b'test evidence')
            self.assertEqual(len(m.attachment_hashes(report,self.row)),5)
            (p/'binary_report.txt').write_bytes(b'changed')
            with self.assertRaises(SafetyError):m.attachment_hashes(report,self.row)
    def test_signer_command_mock(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);key=p/'key.pub';sig=p/'review.sig';report=p/'review.json';data=json.dumps(self.row).encode();report.write_bytes(data);sig.write_bytes(b'test signature')
            blob=b'test blob';key.write_text('ssh-ed25519 '+base64.b64encode(blob).decode());fp='SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
            with patch.object(m,'signer_tool',return_value='test-ssh-keygen'),patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0)) as verify:
                self.assertEqual(m.verified_report(report,sig,key,fp)[0],self.row)
                self.assertEqual(verify.call_args.kwargs['input'],data)
                self.assertIn(m.NAMESPACE,verify.call_args.args[0])
                with self.assertRaises(SafetyError):m.verified_report(report,sig,key,'SHA256:wrong')
            with patch.object(m,'signer_tool',return_value='test-ssh-keygen'),patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=1)):
                with self.assertRaises(SafetyError):m.verified_report(report,sig,key,fp)
    def test_no_ghcr_approval(self):
        with patch.object(m,'current') as current:
            with self.assertRaises(SafetyError):m.publish_ghcr(None,[],[],None,'NO',self.plan,{})
            current.assert_not_called()
    def ghcr_fixture(self,mode):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d);(folder/'test.zip').write_bytes(b'x');auth={'destination':'ghcr'};ref=m.ghcr_ref(self.plan);sha='sha256:'+'a'*64;seen=[];source=self.plan['source_sha'];repo=self.plan['repository'];count=0
            def cmd(exe,args,**kwargs):
                nonlocal count
                seen.append(args[0]);op=args[0]
                if op=='auth':return SimpleNamespace(returncode=0,stdout='fake-token',stderr='')
                if op=='login':self.assertEqual(kwargs['input'],'fake-token\n');return SimpleNamespace(returncode=0,stdout='',stderr='')
                if op=='resolve':
                    count+=1
                    if mode=='existing':return SimpleNamespace(returncode=0,stdout=sha,stderr='')
                    if mode=='unauthorized':return SimpleNamespace(returncode=1,stdout='',stderr='unauthorized')
                    if count<=2:return SimpleNamespace(returncode=1,stdout='',stderr='manifest unknown')
                    return SimpleNamespace(returncode=0,stdout=sha,stderr='')
                if op=='push':return SimpleNamespace(returncode=0,stdout=json.dumps({'digest':sha}),stderr='')
                if op=='pull':
                    (Path(args[args.index('-o')+1])/'test.zip').write_bytes(b'y' if mode=='bad-pull' else b'x');return SimpleNamespace(returncode=0,stdout='',stderr='')
                if op=='manifest':return SimpleNamespace(returncode=0,stdout=json.dumps({'annotations':{'org.opencontainers.image.source':'https://github.com/'+repo,'org.opencontainers.image.revision':source,'org.opencontainers.image.description':'Windows file distribution, not a runnable container; ZIP and EXE attested; MSIX excluded; installer unsigned'}}),stderr='')
                self.fail('Unexpected operation')
            with patch.object(m,'current',return_value=self.plan),patch.object(m,'authorize',return_value=auth),patch.object(m.old.discovery.p.receipts,'receipt',return_value={'folder':str(folder),'hashes':{}}),patch.object(m.old.discovery.p,'verify_folder',return_value=folder),patch.object(m.old.v,'resolve',side_effect=lambda x:x),patch.object(m.pub.stage.meta,'gh',return_value=json.dumps({'login':repo.split('/')[0]})),patch.object(m,'ghcr_command',side_effect=cmd),patch.object(m.old.v,'save',return_value='receipt'):
                if mode=='success':self.assertTrue(m.publish_ghcr(None,['assembly'],[],None,'PUBLISH '+ref,self.plan,auth)['authenticated_remote_readback_verified']);self.assertEqual(seen.count('push'),1)
                else:
                    with self.assertRaises(SafetyError):m.publish_ghcr(None,['assembly'],[],None,'PUBLISH '+ref,self.plan,auth)
                    self.assertEqual(seen.count('push'),1 if mode=='bad-pull' else 0)
    def test_ghcr_success_mock(self):self.ghcr_fixture('success')
    def test_ghcr_existing_tag_blocked(self):self.ghcr_fixture('existing')
    def test_ghcr_unauthorized_blocked(self):self.ghcr_fixture('unauthorized')
    def test_ghcr_bad_pull_no_retry(self):self.ghcr_fixture('bad-pull')
    def test_cli_requires_preview_hashes(self):
        with patch.object(m,'current') as current:
            with self.assertRaises(SafetyError):m.cli(SimpleNamespace(action='publish',repo='test',expected_plan_sha256=None,expected_report_sha256=None,confirm='yes'))
            current.assert_not_called()
