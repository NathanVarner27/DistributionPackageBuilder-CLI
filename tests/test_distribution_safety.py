import tempfile
import unittest
import json
from pathlib import Path
from dbp.distribution_safety import discover, digest, scan, SafetyError, files

class SafetyTests(unittest.TestCase):
    def test_discover_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'app.zip'; p.write_bytes(b'fixture')
            m=p.with_name(p.name+'.manifest.json'); m.write_text(json.dumps({'artifact':str(p),'sha256':digest(p)}))
            self.assertTrue(discover(d)[0]['valid']); p.write_bytes(b'changed'); self.assertFalse(discover(d)[0]['valid'])
    def test_external_artifact(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as e:
            p=Path(e)/'a.exe'; p.write_bytes(b'fixture')
            (Path(d)/'a.manifest.json').write_text(json.dumps({'artifact':str(p),'sha256':digest(p)}))
            self.assertFalse(discover(d)[0]['valid'])
    def test_secret(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'normal.txt').write_text('ghp_'+'X'*36)
            r=scan(d); self.assertIn('github-token',[x['rule'] for x in r['findings']]); self.assertNotIn('X'*36,str(r)); self.assertFalse(r['release_ready'])
    def test_old(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'old.exe').write_bytes(b'fixture')
            self.assertIn('existing-build-or-review-material',[x['rule'] for x in scan(d)['findings']])
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as e:
            try: (Path(d)/'link').symlink_to(e,target_is_directory=True)
            except OSError: self.skipTest('Symlink creation unavailable')
            with self.assertRaises(SafetyError): list(files(d))
    def test_sensitive_filename(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'.env').write_text('fixture'); self.assertIn('sensitive-filename',[x['rule'] for x in scan(d)['findings']])
if __name__=='__main__': unittest.main()
