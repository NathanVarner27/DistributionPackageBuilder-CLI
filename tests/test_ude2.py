import tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v40 as m
from dbp.distribution_safety import SafetyError
class Profiles(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.state=self.p/'state';self.state.mkdir();self.src=self.p/'src';self.src.mkdir();self.search=self.p/'search';self.search.mkdir();self.art=self.search/'good';self.art.mkdir();(self.art/'a.zip').write_bytes(b'abc');rows=m.m.inventory(self.art);self.plan={'repository':'A/B','version':'1.2.0','git_tag':'v1.2.0','workflow':'ci.yml','source_sha':'a'*40,'artifacts':rows,'checksum_file':None,'selected':['local']};self.name='du05completion-general-plan-test.json';self.receipt=self.state/self.name;self.receipt.write_text(json.dumps({'plan':self.plan,'plan_sha256':m.m.previous.pub.fingerprint(self.plan),'release_ready':False,'public_mutations':False}));self.patch=patch.object(m.m.v,'state',return_value=self.state);self.patch.start();self.addCleanup(self.patch.stop)
    def save(self):return Path(m.save_profile('Example',self.name,self.src,self.search,'SAVE DEVELOPMENT PROFILE')['record']).name
    def test_discovery(self):
        bad=self.search/'bad';bad.mkdir();(bad/'a.zip').write_bytes(b'xyz');self.assertEqual(m.discover(self.search,self.plan)['matches'],[str(self.art)])
    def test_profile(self):
        n=self.save();r,p=m.load_profile(n);self.assertEqual(p,self.plan);self.assertFalse(r['execution_authorized']);self.assertEqual(m.profiles()[0]['receipt'],n)
    def test_tamper(self):
        n=self.save();self.receipt.write_text(self.receipt.read_text()+' ')
        with self.assertRaises(SafetyError):m.load_profile(n)
    def test_approval(self):
        with self.assertRaises(SafetyError):m.save_profile('Example',self.name,self.src,self.search,'')
    def test_path(self):
        with self.assertRaises(SafetyError):m.load_profile('../anything.json')
    def test_prepare(self):
        n=self.save()
        with patch.object(m.m,'prepare',return_value={'release_ready':False}) as f:
            m.prepare_saved(n,str(self.art),['local'],'REVIEW SAVED DISTRIBUTION');self.assertEqual(f.call_args.kwargs['expected_source'],'a'*40)
    def test_changed_artifact(self):
        n=self.save();(self.art/'a.zip').write_bytes(b'xyz')
        with self.assertRaises(SafetyError):m.prepare_saved(n,str(self.art),['local'],'REVIEW SAVED DISTRIBUTION')
    def test_unselected_folder(self):
        n=self.save()
        with self.assertRaises(SafetyError):m.prepare_saved(n,str(self.src),['local'],'REVIEW SAVED DISTRIBUTION')
    def test_inventory_pin(self):
        with self.assertRaises(SafetyError):m.m.prepare(self.src,'A/B','1.2.0','ci.yml',self.art,['local'],'REVIEW GENERAL DISTRIBUTION',tag='v1.2.0',expected_inventory=([],None))
