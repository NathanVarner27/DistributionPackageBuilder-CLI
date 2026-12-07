import unittest
from unittest.mock import patch
from dbp import safety_v9 as s
from dbp.distribution_safety import SafetyError

class V9(unittest.TestCase):
    def rows(self): return [{'__typename':'CheckRun','status':'COMPLETED','conclusion':'SUCCESS','name':n} for n in s.EXPECTED]
    def test_checks(self): self.assertTrue(s.checks(self.rows()))
    def test_missing(self): self.assertFalse(s.checks(self.rows()[:-1]))
    def test_failed(self):
        r=self.rows(); r[0]['conclusion']='FAILURE'; self.assertFalse(s.checks(r))
    def test_pending(self):
        r=self.rows(); r[0]['status']='IN_PROGRESS'; self.assertFalse(s.checks(r))
    def test_unknown(self): self.assertFalse(s.checks(self.rows()+[{'__typename':'StatusContext'}]))
    def test_ready_approval(self):
        with patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError): s.ready('root',{},'')
            gh.assert_not_called()
    def test_merge_approval(self):
        with patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError): s.merge('root',{},'')
            gh.assert_not_called()
    def test_merge_draft(self):
        p={'pull_request':{'draft':True},'github_status':{'mergeStateStatus':'CLEAN'}}
        with patch.object(s,'preview',return_value=p),patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError): s.merge('root',p,'MERGE REVIEWED PR 14')
            gh.assert_not_called()
    def test_merge_base_drift(self):
        p={'pull_request':{'draft':False},'github_status':{'mergeStateStatus':'CLEAN'}}
        with patch.object(s,'preview',return_value=p),patch.object(s.s,'txt',return_value='wrong'),patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError): s.merge('root',p,'MERGE REVIEWED PR 14')
            gh.assert_not_called()
    def test_merge_success(self):
        p={'pull_request':{'draft':False},'github_status':{'mergeStateStatus':'CLEAN'}}
        with patch.object(s,'preview',return_value=p),patch.object(s.s,'txt',return_value=s.BASE+' refs/heads/main'),patch.object(s.m,'gh',return_value='{"merged":true,"sha":"'+'a'*40+'"}') as gh,patch.object(s.v,'save',return_value='receipt'):
            self.assertEqual(s.merge('root',p,'MERGE REVIEWED PR 14')['status'],'remote_merge_reported'); self.assertIn('sha='+s.HEAD,gh.call_args.args[0])
    def test_tree(self):
        sha='a'*40
        with patch.object(s.s,'txt',side_effect=[' '.join([sha,s.BASE,s.HEAD]),'tree','tree','README.md']): s.verify_tree('root',sha)
    def test_tree_drift(self):
        sha='a'*40
        with patch.object(s.s,'txt',side_effect=[' '.join([sha,s.BASE,s.HEAD]),'tree','wrong']):
            with self.assertRaises(SafetyError): s.verify_tree('root',sha)
    def test_sync_approval(self):
        with patch.object(s.s,'git') as git:
            with self.assertRaises(SafetyError): s.sync('root','')
            git.assert_not_called()
    def test_rebuild_approval(self):
        with patch.object(s.b,'stage') as stage:
            with self.assertRaises(SafetyError): s.rebuild('root','stage','out','')
            stage.assert_not_called()
    def test_export_approval(self):
        with patch.object(s.export_tools,'export') as export:
            with self.assertRaises(SafetyError): s.export_current('root','record','dest','')
            export.assert_not_called()
    def test_real_git_merge_tree(self):
        import tempfile, subprocess
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            def git(*args): return subprocess.check_output(['git','-C',td,*args],stderr=subprocess.DEVNULL).decode().strip()
            git('init','-b','main'); git('config','user.email','test@example.invalid'); git('config','user.name','Fixture')
            p=Path(td)/'README.md'; p.write_text('base\n'); git('add','README.md'); git('commit','-m','base'); base=git('rev-parse','HEAD')
            git('checkout','-b','review'); p.write_text('review\n'); git('commit','-am','review'); head=git('rev-parse','HEAD'); git('checkout','main'); git('merge','--no-ff','review','-m','merge'); merged=git('rev-parse','HEAD')
            with patch.object(s,'BASE',base),patch.object(s,'HEAD',head): s.verify_tree(td,merged)
