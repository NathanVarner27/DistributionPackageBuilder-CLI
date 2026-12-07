import tempfile, unittest, zipfile, subprocess, os
from pathlib import Path
from unittest.mock import patch
from dbp.safety_v2 import choose, inspect, stage, SafetyError, remember, locations, audit

def rows():
    return [dict(kind=k,valid=True,artifact='App-v1.2.0-Windows-x64.'+k,manifest=k) for k in ('exe','msix','zip')]
class V2(unittest.TestCase):
    def test_group(self): self.assertEqual(choose(rows(),lambda _: '1',lambda _:None),['zip','exe','msix'])
    def test_retry(self):
        seq=iter(['2','9','1','1','1']); self.assertEqual(choose(rows(),lambda _:next(seq),lambda _:None),['zip','exe','msix'])
    def test_conflict(self):
        r=rows(); r[0]['artifact']='App-v0.1-Windows-x64.exe'; seq=iter(['1','0']); self.assertIsNone(choose(r,lambda _:next(seq),lambda _:None))
    def test_history(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{'LOCALAPPDATA':d}):
            remember(d); remember(d); self.assertEqual(locations(),[str(Path(d).resolve())])
    def test_archive_secret(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.zip'
            with zipfile.ZipFile(p,'w') as z:z.writestr('normal.txt','ghp_'+'X'*36)
            self.assertEqual(inspect(p)['findings'][0]['rule'],'github-token')
    def test_archive_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.zip'
            with zipfile.ZipFile(p,'w') as z:z.writestr('../bad','x')
            with self.assertRaises(SafetyError):inspect(p)
    def test_stage(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'repo'; p.mkdir()
            def g(*a):subprocess.run(['git','-C',str(p),*a],check=True,capture_output=True)
            g('init');g('config','user.email','test@example.invalid');g('config','user.name','Test');(p/'a.txt').write_text('hello');g('add','.');g('commit','-m','initial'); dest=Path(d)/'stage'; self.assertFalse(stage(p,dest)['release_ready']);self.assertEqual((dest/'a.txt').read_text(),'hello');(p/'new.txt').write_text('new')
            with self.assertRaises(SafetyError):stage(p,Path(d)/'stage2')
    def test_missing_format(self): self.assertIsNone(choose(rows()[:2],lambda _:self.fail(),lambda _:None))
