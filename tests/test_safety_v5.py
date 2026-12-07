import tempfile, unittest, json
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v5 as v
from dbp.distribution_safety import SafetyError, digest
class V5(unittest.TestCase):
    def test_selection(self):
        self.assertEqual(v.selection('all'),list(range(1,8)))
        self.assertEqual(v.selection('1-3,5,7,2'),[1,2,3,5,7])
    def test_bad_selection(self):
        for bad in ('','0','8','5-2','1;2','1,,2','all,1'):
            with self.assertRaises(SafetyError): v.selection(bad)
    def test_export(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); source=root/'source'; source.mkdir(); a=source/'a.zip'; m=source/'a.zip.manifest.json'; a.write_bytes(b'abc'); m.write_bytes(b'{}'); rows=[(a,m,digest(a),digest(m))]
            d=root/'export'; self.assertEqual(v.export(rows,d)['files'],2); self.assertEqual((d/a.name).read_bytes(),b'abc')
            with self.assertRaises(SafetyError): v.export(rows,d)
            with self.assertRaises(SafetyError): v.export(rows,source/'nested')
            a.write_bytes(b'tampered')
            with self.assertRaises(SafetyError): v.export(rows,root/'other')
    def test_approval(self):
        with patch.object(v,'reviewed_assets') as read:
            with self.assertRaises(SafetyError): v.plans([1],None,None,None,'','','v1.2.0','YES')
            read.assert_not_called()
    def test_plan_no_remote_writes(self):
        with patch.object(v,'reviewed_assets',return_value=({},[])),patch.object(v.v2,'audit',return_value={'repository':v.b.REPO,'dirty':False,'head':v.b.REV,'head_matches_remote':True}),patch.object(v.v,'save',return_value='local'),patch.object(v.v,'run') as run:
            result=v.plans([4,5,6,7],str(Path.cwd()),'receipt','','','','v1.2.0','PREPARE SELECTED')
            self.assertFalse(result['remote_mutations']); self.assertFalse(result['release_ready']); run.assert_not_called()
            self.assertTrue(all(x['status']=='plan only' for x in result['results'].values()))
    def test_receipt_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); out=root/'output'; out.mkdir(); names=['ProjectShell-v1.2.0-Windows-x64.zip','ProjectShell-v1.2.0-Windows-x64-Setup.exe','ProjectShell-v1.2.0-Windows-x64-DU04-UNSIGNED.msix']; hashes={}
            for name in names:
                a=out/name; a.write_bytes(b'candidate'); hashes[name]=digest(a); (out/(name+'.manifest.json')).write_text(json.dumps({'artifact':name,'size':a.stat().st_size,'sha256':hashes[name],'source_sha_claim':v.b.REV}))
            receipt=root/'projectshell-build-test.json'; receipt.write_text(json.dumps({'repository':v.b.REPO,'source_sha_claim':v.b.REV,'release_ready':False,'output_folder':str(out),'artifacts':hashes}))
            with patch.object(v.v,'state',return_value=root):
                self.assertEqual(len(v.reviewed_assets(receipt)[1]),3); (out/names[0]).write_bytes(b'changed')
                with self.assertRaises(SafetyError): v.reviewed_assets(receipt)
