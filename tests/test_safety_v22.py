import unittest, tempfile, hashlib
from pathlib import Path
from unittest.mock import patch, Mock
from dbp import safety_v22 as m
from dbp.distribution_safety import SafetyError

class CurrentDraft(unittest.TestCase):
    def fixture(self, sha):
        a={'name':'asset.zip','id':11,'size':3,'digest':'sha256:'+hashlib.sha256(b'abc').hexdigest()}
        def api(path):
            if path=='releases?per_page=100': return [{'tag_name':'v1.2.0','draft':True,'id':1},{'tag_name':'dbp-v1.2.0-acceptance-01','draft':True,'id':2}]
            return [dict(a)]
        return api
    def test_consecutive_merges(self):
        for sha in ('a'*40,'b'*40):
            with patch.object(m.native,'verified_assets',return_value={'source_sha':sha}) as verify, patch.object(m.native.life,'api',side_effect=self.fixture(sha)), patch.object(m.drafts.life,'source',side_effect=AssertionError('historical gate called')):
                r=m.draft_inventory('repo','repair','evidence'); self.assertEqual(r['source_sha'],sha); self.assertEqual(verify.call_count,2); self.assertEqual(len(r['drafts']),2)
    def test_drift(self):
        with patch.object(m.native,'verified_assets',side_effect=[{'source_sha':'a'*40},{'source_sha':'b'*40}]), patch.object(m.native.life,'api',side_effect=self.fixture('a'*40)):
            with self.assertRaisesRegex(SafetyError,'changed'): m.draft_inventory('repo','repair','evidence')
    def test_stale(self):
        with patch.object(m.native,'verified_assets',side_effect=SafetyError('Stale artifact')), patch.object(m.native.life,'api') as api:
            with self.assertRaises(SafetyError): m.draft_inventory('repo','repair','evidence')
            api.assert_not_called()
    def test_backup(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); root=p/'repo';root.mkdir()
            with patch.object(m.native,'verified_assets',return_value={'source_sha':'a'*40}), patch.object(m.native.life,'api',side_effect=self.fixture('a'*40)), patch.object(m.v,'run',return_value=Mock(returncode=0,stdout=b'abc')) as run, patch.object(m.v,'save',return_value='receipt'):
                r=m.backup_drafts(root,'repair','evidence',p,'BACK UP BOTH REVIEWED DRAFTS');self.assertEqual(r['assets_verified'],2); self.assertFalse(r['remote_mutations']); self.assertEqual(run.call_count,2)
                for c in run.call_args_list: self.assertIn('GET',c.args[1])
    def test_approvals(self):
        for f,args in [(m.resume,(None,)*6),(m.recover_stage,(None,)*5),(m.backup_drafts,(None,)*5)]:
            with self.assertRaises(SafetyError): f(*args)
    def test_resume_new_output(self):
        with tempfile.TemporaryDirectory() as d, patch.object(m,'finish',return_value={'ok':True}) as finish:
            self.assertTrue(m.resume('root','repair','evidence','build',d,'RESUME REVIEWED DISTRIBUTION')['ok']);self.assertEqual(finish.call_args.args[:4],('root','repair','evidence','build'));self.assertFalse(finish.call_args.args[4].exists())
    def test_recover_exact(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo';root.mkdir();stage=Path(d)/'stage';stage.mkdir()
            with patch.object(m.native,'verified_assets',return_value={'source_sha':'a'*40}), patch.object(m.build,'validate',return_value={'file':'hash'}), patch.object(m.v,'local_scan',return_value={'findings':[]}), patch.object(m.v,'save',return_value='receipt'):
                self.assertEqual(m.recover_stage(root,'repair','evidence',stage,'RECOVER EXACT SOURCE STAGE')['inventory'],{'file':'hash'})
    def test_recover_changed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo';root.mkdir();stage=Path(d)/'stage';stage.mkdir()
            with patch.object(m.native,'verified_assets',return_value={'source_sha':'a'*40}), patch.object(m.build,'validate',side_effect=[{'a':'x'},{'a':'y'}]), patch.object(m.v,'local_scan',return_value={'findings':[]}), patch.object(m.v,'save') as save:
                with self.assertRaises(SafetyError): m.recover_stage(root,'repair','evidence',stage,'RECOVER EXACT SOURCE STAGE')
                save.assert_not_called()
