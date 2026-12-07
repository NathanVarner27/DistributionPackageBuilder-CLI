import tempfile, subprocess, unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v4 as v
class V4(unittest.TestCase):
    def test_exact_crlf(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d)/'repo'; r.mkdir()
            def g(*a): return subprocess.check_output(['git','-C',str(r),*a])
            g('init');g('config','user.name','Test');g('config','user.email','test@example.invalid');g('config','core.autocrlf','true')
            (r/'a.txt').write_bytes(b'alpha\r\nbeta\r\n');(r/'.gitattributes').write_bytes(b'* text=auto\n');g('add','.');g('commit','-m','fixture')
            head=g('rev-parse','HEAD').decode().strip(); dst=Path(d)/'stage'; inv=v.extract(r,head,dst)
            self.assertEqual(len(inv),2);self.assertEqual((dst/'a.txt').read_bytes(),g('show','HEAD:a.txt'));self.assertEqual((dst/'a.txt').read_bytes(),b'alpha\nbeta\n')
            (dst/'a.txt').write_bytes(b'alpha\r\nbeta\r\n');self.assertRaisesRegex(v.SafetyError,'a.txt',v.validate,dst,r,head)
    def test_paths(self):
        for names in [['../a'],['a/../b'],['a\\b'],['A/x','a/y'],['a','a/b'],['CON.txt'],['.git/config'],['x:stream'],['a.']]:
            with self.subTest(names=names): self.assertRaises(v.SafetyError,v.safe_names,names)
    def test_remote_mismatch(self):
        with tempfile.TemporaryDirectory() as d,patch.object(v.v2,'audit',return_value={'repository':'a/b','dirty':False,'head_matches_remote':False}): self.assertRaises(v.SafetyError,v.stage,d,Path(d)/'new','a/b')
    def test_build_refusal(self): self.assertRaises(v.SafetyError,v.project_build,'missing','missing','NO')
    def test_menu_blank(self):
        with patch('builtins.input',side_effect=['2','','0']),patch.object(v.v,'local_scan') as scan: v.menu();scan.assert_not_called()
    def test_manifest_cancel(self):
        with patch('builtins.input',side_effect=['1','1','8','0']),patch.object(v.v2,'locate',side_effect=[['a','b','c'],None]),patch('builtins.print') as pr:
            v.menu(); self.assertTrue(any('"a"' in str(x) and '"c"' in str(x) for x in pr.call_args_list))
