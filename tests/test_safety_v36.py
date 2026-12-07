import unittest,tempfile,json,hashlib
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v36 as m
from dbp.distribution_safety import SafetyError

class FinalizationTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.base=Path(self.t.name)
        self.plan={'repository':'owner/repo','source_sha':'a'*40,'assets':{}}
        self.ident={'repository':'owner/repo','plan_sha256':m.old.pub.fingerprint(self.plan)}
        self.row=dict(self.ident,results={'1':{'status':'evidence collected','data':{}},'2':{'status':'blocked'}},formal_accepted=0,release_ready=False,public_mutations=False)
        self.f=self.base/'du05consolidated-evidence-test.json';self.write()
        p=patch.object(m.old.v,'state',return_value=self.base);p.start();self.addCleanup(p.stop)
    def write(self):self.f.write_text(json.dumps(self.row))
    def test_historical(self):
        r=m.historical(self.f);self.assertEqual(r['recorded_evidence_count'],1);self.assertFalse(r['release_ready']);self.assertEqual(r['receipt_sha256'],hashlib.sha256(self.f.read_bytes()).hexdigest())
    def test_latest(self):self.assertEqual(m.latest(),self.f)
    def test_reject_authority(self):
        self.row['release_ready']=True;self.write()
        with self.assertRaises(SafetyError):m.checked_receipt(self.f)
    def test_reject_identity(self):
        self.row['results']['1']['data']['plan_sha256']='b'*64;self.write()
        with self.assertRaises(SafetyError):m.checked_receipt(self.f)
    def test_reject_bad_step(self):
        self.row['results']['11']={'status':'blocked'};self.write()
        with self.assertRaises(SafetyError):m.checked_receipt(self.f)
    def test_resume(self):
        with patch.object(m.old.discovery,'foundation',return_value=[]),patch.object(m.old.pub,'preview',return_value=self.plan),patch.object(m.old,'tools',return_value={'tools':{}}),patch.object(m.old.v,'save',return_value='record'):
            r=m.run_selected(None,[2],resume=self.f);self.assertEqual(r['results']['1']['status'],'historical evidence');self.assertEqual(r['results']['2']['status'],'evidence collected');self.assertFalse(r['release_ready'])
    def test_mismatched_resume(self):
        with patch.object(m.old.discovery,'foundation',return_value=[]),patch.object(m.old.pub,'preview',return_value=dict(self.plan,source_sha='b'*40)):
            with self.assertRaises(SafetyError):m.run_selected(None,[2],resume=self.f)
    def test_block_and_continue(self):
        with patch.object(m.old.discovery,'foundation',return_value=[]),patch.object(m.old.pub,'preview',return_value=self.plan),patch.object(m.old,'history',side_effect=SafetyError('private path')),patch.object(m.old,'tools',return_value={}),patch.object(m.old.v,'save',return_value='record'):
            r=m.run_selected(None,[1,2]);self.assertEqual(r['results']['1']['status'],'blocked');self.assertNotIn('private path',str(r));self.assertEqual(r['results']['2']['status'],'evidence collected')
    def test_packet(self):
        plan=dict(self.plan,signature_verified=False);self.row['plan_sha256']=m.old.pub.fingerprint(plan);self.write()
        with patch.object(m.old.discovery,'foundation',return_value=[]),patch.object(m.old.pub,'preview',return_value=plan),patch.object(m.old.v,'save',return_value='record'):
            r=m.review_packet(None,self.f);self.assertFalse(r['release_ready']);self.assertTrue(all(not x['accepted'] for x in r['acceptance_template']['controls'].values()))
    def test_selection(self):
        for selection in ([],[1,1],[11],[True]):
            with self.assertRaises(SafetyError):m.run_selected(None,selection)
