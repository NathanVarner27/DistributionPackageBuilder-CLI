import json, tempfile, unittest, hashlib, struct
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v28 as m
from dbp import safety_v26 as pub, safety_v29 as repair
from dbp.distribution_safety import SafetyError, digest
from dbp.core import GPBError

class NotesTransition(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.a=self.root/'du05int6-assembly-x.json';self.b=self.root/'du05int6r1-draft-backup-x.json';self.a.write_text('{}');self.b.write_text('{}');self.args=[self.a,self.b,'s','p','c']
        self.body='# ProjectShell v1.2.0\n\n## Downloads\n\nBuilt from main commit '+m.STALE_SOURCE+'.\n\n## Important release limitations\n\nUnsigned.\n'
        self.original={'id':457723590,'title':'ProjectShell v1.2.0','body':self.body,'assets':[]}
        self.current=dict(self.original,assets=[{'name':n,'id':i+1,'size':100,'digest':'sha256:'+str(i+1)*64} for i,n in enumerate(pub.stage.FILES)])
        self.r={'repository':pub.repo,'source_sha':m.REVIEWED_SOURCE}
        self.state=patch.object(m.v,'state',return_value=self.root);self.state.start();self.addCleanup(self.state.stop)
    def plan(self):
        return {'repository':pub.repo,'source_sha':m.REVIEWED_SOURCE,'draft_id':self.current['id'],'tag':pub.tag,'tag_target':None,'assets':{x['name']:{'id':x['id'],'size':x['size'],'sha256':x['digest'][7:]} for x in self.current['assets']},'title':self.current['title'],'notes_sha256':m.sha_text(self.current['body']),'signature_verified':False,'canonical_readback_verified':3,'scanner_exit_evidence':True}
    def context(self,*a):return self.r,self.root,self.original,self.current
    def observed(self,rid):
        return {'id':rid,'draft':True,'tag':pub.tag,'target':m.REVIEWED_SOURCE,'prerelease':False,'title':self.current['title'],'notes_sha256':m.sha_text(self.current['body']),'assets':m.asset_identity(self.current)}
    def test_proposal(self):
        new=m.desired_notes(self.body,m.REVIEWED_SOURCE)
        self.assertIn(m.REVIEWED_SOURCE,new);self.assertNotIn(m.STALE_SOURCE,new);self.assertIn('--silent-with-progress',new);self.assertIn('Unsigned.',new)
    def test_unrecognized_body_and_source(self):
        for body,sha in [(self.body,'a'*40),('unrecognized',m.REVIEWED_SOURCE),(self.body+self.body,m.REVIEWED_SOURCE)]:
            with self.assertRaises(SafetyError):m.desired_notes(body,sha)
    def test_no_approval_no_write(self):
        with patch.object(pub.stage.meta,'gh') as gh:
            with self.assertRaises(SafetyError):m.apply_notes(None,[],{},'')
            gh.assert_not_called()
    def test_drift_before_write(self):
        with patch.object(m,'notes_plan',return_value={'changed':True}),patch.object(pub.stage.meta,'gh') as gh:
            with self.assertRaises(SafetyError):m.apply_notes(None,[],{},m.APPROVAL)
            gh.assert_not_called()
    def test_metadata_requires_exact_journal(self):
        self.current['body']=m.desired_notes(self.body,m.REVIEWED_SOURCE)
        self.assertFalse(m.authorized_metadata(self.r,self.original,self.current,self.a,self.b))
        binding=m.binding(self.r,self.original,self.current,self.a,self.b)
        j=m.v.save(m.PREFIX,{'transition':binding,'approval':m.APPROVAL,'public_mutations':False})
        self.assertTrue(m.authorized_metadata(self.r,self.original,self.current,self.a,self.b))
        self.current['body']+='changed';self.assertFalse(m.authorized_metadata(self.r,self.original,self.current,self.a,self.b))
        self.current['body']=m.desired_notes(self.body,m.REVIEWED_SOURCE)
        self.current['assets'][0]['size']+=1;self.assertFalse(m.authorized_metadata(self.r,self.original,self.current,self.a,self.b))
    def test_draft_identity_change(self):
        self.current['title']='Different title'
        with self.assertRaises(SafetyError):m.binding(self.r,self.original,self.current,self.a,self.b)
    def test_exact_body_patch_and_recovery(self):
        def patch_body(args):
            self.assertEqual(args[:4],['api','repos/'+pub.repo+'/releases/457723590','--method','PATCH']);self.assertIn('draft=true',args);self.assertIn('tag_name='+pub.tag,args);self.assertIn('target_commitish='+m.REVIEWED_SOURCE,args)
            self.assertTrue(args[-1].startswith('body='));self.current['body']=args[-1][5:]
            self.assertTrue(m.authorized_metadata(self.r,self.original,self.current,self.a,self.b))
            return json.dumps({'id':457723590,'draft':True,'tag_name':pub.tag,'name':self.current['title'],'body':self.current['body']})
        with patch.object(pub,'preview',side_effect=lambda *a:self.plan()),patch.object(pub.stage,'context',side_effect=self.context),patch.object(pub.stage.meta,'gh',side_effect=patch_body) as gh,patch.object(repair,'exact_draft',side_effect=self.observed):
            reviewed=m.notes_plan(self.root,self.args);before=reviewed['publication_plan'];after=m.apply_notes(self.root,self.args,reviewed,m.APPROVAL)
            self.assertEqual(after['before_plan_sha256'],pub.fingerprint(before));self.assertEqual(after['assets_verified'],3);self.assertFalse(after['release_ready']);self.assertTrue(after['draft_only']);gh.assert_called_once()
            recovered=m.reconcile_notes(self.root,self.args);self.assertEqual(after['after_plan_sha256'],recovered['after_plan_sha256']);gh.assert_called_once()
            self.assertEqual(self.original['body'],self.body)
    def test_interrupted_patch_recovery(self):
        def fail_after_write(args):
            self.current['body']=args[-1][5:];raise SafetyError('response lost')
        with patch.object(pub,'preview',side_effect=lambda *a:self.plan()),patch.object(pub.stage,'context',side_effect=self.context),patch.object(pub.stage.meta,'gh',side_effect=fail_after_write) as gh,patch.object(repair,'exact_draft',side_effect=self.observed):
            reviewed=m.notes_plan(self.root,self.args)
            with self.assertRaises(SafetyError):m.apply_notes(self.root,self.args,reviewed,m.APPROVAL)
            self.assertTrue(m.reconcile_notes(self.root,self.args)['draft_only']);gh.assert_called_once()
    def test_regression_integrity(self):
        log=self.root/'du05int8r1-full-regression-test.txt';log.write_text('Ran 413 tests in 1s\nOK (skipped=5)\n')
        rec={'log':str(log),'log_sha256':digest(log),'passed':True,'exit':0,'tests':413,'successful_tests':408,'skipped':5,'errors':0,'failures':0,'unexpected_successes':0,'expected_failures':0,'scope':'test fixture'}
        path=m.v.save('du05int8r1-regression',rec);self.assertEqual(m.regression_evidence(path)['successful_tests'],408);log.write_text('tampered')
        with self.assertRaises(SafetyError):m.regression_evidence(path)
    def test_real_publication_guard(self):
        plan=self.plan();review=pub.acceptance_template(plan);review.update(binary_review_completed=True,scanner_freshness_and_coverage_reviewed=True,notes_reviewed=True,reviewer='Test reviewer',unsigned_policy='allow-unsigned-github-release')
        for x in review['controls'].values():x.update(accepted=True,evidence='Mock review declaration only; not actual evidence')
        f=self.root/'review.json';f.write_text(json.dumps(review))
        with patch.object(pub,'preview',return_value=plan),patch.object(pub.stage.meta,'gh') as gh:
            with self.assertRaisesRegex(GPBError,'remote publication suspended'):pub.publish(self.root,[],str(f),'PUBLISH REVIEWED PROJECTSHELL V1.2.0')
            gh.assert_not_called()

class GenericPreview(unittest.TestCase):
    def test_no_approval(self):
        with patch.object(m.v.v2,'audit') as audit:
            with self.assertRaises(SafetyError):m.generic_preview(None,'a/b','1','x.yml',[],'')
            audit.assert_not_called()
    def test_generic_attested_exe(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);source=root/'src';source.mkdir();exe=root/'AnotherApp.exe';data=bytearray(512);data[:2]=b'MZ';struct.pack_into('<I',data,60,128);data[128:132]=b'PE\x00\x00';struct.pack_into('<H',data,132,0x8664);exe.write_bytes(data)
            audit={'repository':'example/another','head':'a'*40,'dirty':False,'head_matches_remote':True}
            with patch.object(m.v.v2,'audit',return_value=audit),patch.object(m.v,'verify_attestation',return_value={'attestation_verified':True,'source_sha':'a'*40,'sha256':digest(exe)}),patch.object(m.v,'state',return_value=root):
                r=m.generic_preview(source,'example/another','v2.0','build.yml',[exe],'REVIEW ATTESTED DISTRIBUTION');self.assertEqual(r['artifacts'][0]['name'],'AnotherApp.exe');self.assertFalse(r['release_ready']);self.assertFalse(any(x['eligible'] for x in r['destination_status']))
    def test_catalogue_no_approval(self):
        with self.assertRaises(SafetyError):m.catalogue_probe(None,'')
