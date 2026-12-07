import tempfile,unittest
from pathlib import Path
from dbp import safety_v21 as m
from dbp.distribution_safety import SafetyError,digest
class INT6(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);h={}
            for n in m.NAMES-{'SHA256SUMS.txt'}:
                (p/n).write_bytes(n.encode());h[n]=digest(p/n)
            (p/'SHA256SUMS.txt').write_bytes(m.checksums(h));h['SHA256SUMS.txt']=digest(p/'SHA256SUMS.txt')
            self.assertEqual(m.verify_folder(p,h),p)
            (p/m.ci.EXE).write_bytes(b'changed')
            with self.assertRaises(SafetyError):m.verify_folder(p,h)
    def test_missing(self):
        with self.assertRaises(SafetyError):m.checksums({})
    def test_scanners(self):
        x={'tools':{n:{'exit':0,'status':'completed'} for n in ('gitleaks','trivy','syft','MpCmdRun')}}
        self.assertTrue(m.scan_ok(x));x['tools']['trivy']['exit']=1;self.assertFalse(m.scan_ok(x))
    def test_approval(self):
        with self.assertRaises(SafetyError):m.assemble(None,None,None,None,'')
    def test_extra(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'unexpected').touch()
            with self.assertRaises(SafetyError):m.verify_folder(p,{n:'x' for n in m.NAMES})
