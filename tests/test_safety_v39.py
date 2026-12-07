import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v39 as m
from dbp.distribution_safety import SafetyError
class CompletionTests(unittest.TestCase):
    def test_all(self):self.assertEqual(m.select('ALL'),list(m.DESTINATIONS))
    def test_ranges(self):self.assertEqual(m.select('2-4,2'),list(m.DESTINATIONS[1:4]))
    def test_bad_ranges(self):
        for value in ('','6','3-2','1,,2'):
            with self.assertRaises(SafetyError):m.select(value)
    def test_identity(self):m.identity('Example/Repo','v1.2.0','ci.yml')
    def test_bad_identity(self):
        for args in (('../Repo','v1','ci.yml'),('Example/Repo','../v1','ci.yml'),('Example/Repo','v1','../ci.yml')):
            with self.assertRaises(SafetyError):m.identity(*args)
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'a.zip';f.write_bytes(b'abc');self.assertEqual(m.inventory(d),[{'name':'a.zip','size':3,'sha256':m.digest(f)}])
    def test_extra_file(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'a.txt').write_text('x')
            with self.assertRaises(SafetyError):m.inventory(d)
    def test_approval(self):
        with self.assertRaises(SafetyError):m.prepare('x','A/B','v1','ci.yml','y',['local'],'NO')
    def test_general_plan(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';root.mkdir();folder=Path(d)/'artifacts';folder.mkdir();f=folder/'a.zip';f.write_bytes(b'abc');rows=m.inventory(folder)
            report={'repository':'A/B','source_sha':'a'*40,'artifacts':[rows[0]|{'inspection':{'findings':[]}}],'record':'receipt.json'}
            with patch.object(m.generic,'generic_preview',return_value=report),patch.object(m.v,'save',return_value='plan.json'),patch.dict(m.os.environ,{},clear=True):
                result=m.prepare(root,'A/B','v1','ci.yml',folder,list(m.DESTINATIONS),'REVIEW GENERAL DISTRIBUTION')
            self.assertEqual(len(result['destinations']),5);self.assertFalse(result['public_mutations']);self.assertTrue(all(not x['eligible'] and not x['execution_authorized'] for x in result['destinations']))
    def test_store_preview(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'a.msix';f.write_bytes(b'abc');h=m.digest(f);row={'identity':{'Name':'A.Preview','Publisher':'CN=A','Version':'1.0.0.0','ProcessorArchitecture':'x64'},'sha256':h}
            with patch.object(m.v,'inspect_archive',return_value={'findings':[]}),patch.object(m.store,'msix_identity',return_value=row),patch.object(m.v,'signature',return_value={'sha256':h,'signature_verified':False}),patch.object(m.v,'save',return_value='receipt.json'):
                r=m.store_handoff(f,'A.Production','CN=A')
            self.assertFalse(r['matches_entered_identity']);self.assertTrue(r['preview_identity_detected']);self.assertFalse(r['submission_authorized'])
