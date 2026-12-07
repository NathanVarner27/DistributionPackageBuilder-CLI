import unittest
from unittest.mock import patch,Mock
from dbp import safety_v35 as m
from dbp.distribution_safety import SafetyError

class ConsolidatedTests(unittest.TestCase):
    def row(self,name='one',flag=True):return {'receipt':name,'decisions':dict.fromkeys(m.review.CONTROLS,flag)}
    def test_empty(self):self.assertEqual(m.reconcile([])['scoped_accepted'],0)
    def test_duplicate(self):
        r=m.reconcile([self.row(),self.row('two')]);self.assertEqual(r['scoped_accepted'],5);self.assertEqual(r['matching_records'],2)
    def test_conflict(self):
        r=m.reconcile([self.row(),self.row('two',False)]);self.assertTrue(r['conflict']);self.assertEqual(r['scoped_accepted'],0)
    def test_invalid(self):
        with self.assertRaises(SafetyError):m.reconcile([{'receipt':'x','decisions':{'S01':True}}])
    def test_no_authority(self):
        plan={'repository':'Owner/Repo','source_sha':'x','assets':{},'signature_verified':False,'draft_id':1,'tag':'v1.2.0','notes_sha256':'y'}
        with patch.object(m.review,'prepare',return_value=([],plan,{})),patch.object(m.review,'status',return_value={'matching_reviews':[self.row()]}):
            r=m.destinations(None);self.assertEqual(len(r['destinations']),5);self.assertTrue(all(not x['eligible'] and not x['execution_authorized'] for x in r['destinations']));self.assertEqual(r['formal_accepted'],0)
    def test_selection(self):
        with self.assertRaises(SafetyError):m.run_selected(None,[1,1])
    def test_continue_after_block(self):
        d={'repository':'a','plan_sha256':'b'}
        with patch.object(m,'destinations',return_value=d),patch.object(m,'history',side_effect=SafetyError('bad')),patch.object(m,'tools',return_value={'tools':{}}),patch.object(m.v,'save',return_value='record'):
            r=m.run_selected(None,[1,2]);self.assertEqual(r['results']['1']['status'],'blocked');self.assertEqual(r['results']['2']['status'],'evidence collected');self.assertFalse(r['release_ready'])
    def test_binary_not_certified(self):
        with patch.object(m.discovery,'foundation',return_value=[]),patch.object(m.binary,'binary_evidence',return_value={'binaries':[]}):self.assertFalse(m.binary_dossier(None)['independent_review_completed'])
    def test_selection_ranges(self):
        self.assertEqual(m.parse_selection('1-3,10,2'),[1,2,3,10]);self.assertEqual(len(m.parse_selection('ALL')),10)
        for x in ('','0','3-1','11','1,,2'):
            with self.assertRaises(SafetyError):m.parse_selection(x)
    def test_copy_candidates_and_tamper(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as t:
            base=Path(t);src=base/'src';src.mkdir();out=base/'out';out.mkdir()
            (src/'a.exe').write_bytes(b'fixture');(src/'b.zip').write_bytes(b'archive')
            hashes={n:m.digest(src/n) for n in ('a.exe','b.zip')}
            sums=''.join(h+'  '+n+'\n' for n,h in sorted(hashes.items())).encode('ascii');hashes['SHA256SUMS.txt']=m.hashlib.sha256(sums).hexdigest()
            plan={'assets':{n:{'sha256':h} for n,h in hashes.items()}}
            self.assertEqual(m.copy_candidates(plan,src,out),hashes);self.assertEqual((out/'SHA256SUMS.txt').read_bytes(),sums)
            (src/'a.exe').write_bytes(b'changed')
            with self.assertRaises(SafetyError):m.copy_candidates(plan,src,out)
    def test_plan_drift(self):
        with patch.object(m,'destinations',return_value={'repository':'a','plan_sha256':'b'}),patch.object(m,'history',return_value={'plan_sha256':'different'}),patch.object(m.v,'save',return_value='record'):
            self.assertEqual(m.run_selected(None,[1])['results']['1']['status'],'blocked')
    def test_catalogue_synthetic_not_actual(self):
        with patch.object(m.binary,'live_dependencies',return_value={'actual_missing_dependency_preview':False}),patch.object(m.lifecycle,'catalogue_probe',return_value={'synthetic_request':True}):
            r=m.catalogue_evidence('folder');self.assertFalse(r['actual_missing_dependency_test']);self.assertFalse(r['installation_authorized'])
    def test_catalogue_live(self):
        with patch.object(m.binary,'live_dependencies',return_value={'actual_missing_dependency_preview':True}),patch.object(m.lifecycle,'catalogue_probe') as p:
            self.assertIsNone(m.catalogue_evidence('folder')['controlled_preview']);p.assert_not_called()
    def test_cli_requires_explicit_approval(self):
        from dbp import cli
        with patch.object(m,'run_selected') as run:
            self.assertEqual(cli.main(['consolidated','--steps','1','--confirm','wrong']),2);run.assert_not_called()
