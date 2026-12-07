import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v39 as m
from dbp.distribution_safety import SafetyError
class UDETests(unittest.TestCase):
    def setup_files(self,d):
        p=Path(d); f=p/'a.zip';f.write_bytes(b'abc');s=p/'SHA256SUMS.txt';s.write_text(m.digest(f)+'  a.zip\n');return f,s
    def test_checksum(self):
        with tempfile.TemporaryDirectory() as d:
            f,s=self.setup_files(d);self.assertEqual(len(m.inventory(d)),1);self.assertEqual(m.checksum_file(Path(d),m.inventory(d))['sha256'],m.digest(s))
    def test_bad_checksums(self):
        with tempfile.TemporaryDirectory() as d:
            f,s=self.setup_files(d);good=s.read_text()
            for text in ('0'*64+'  a.zip\n',good+good,good.replace('a.zip','../a.zip'),good+'\n',good.replace('a.zip','b.zip')):
                s.write_text(text)
                with self.assertRaises(SafetyError):m.inventory(d)
    def test_extra_still_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            self.setup_files(d);(Path(d)/'x.txt').write_text('x')
            with self.assertRaises(SafetyError):m.inventory(d)
    def test_workflow(self):
        self.assertEqual(m.normalize_workflow('.github/workflows/ci.yml'),'ci.yml')
        with self.assertRaises(SafetyError):m.normalize_workflow('.github/workflows/../ci.yml')
    def test_export(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);root=p/'repo';root.mkdir();src=p/'src';src.mkdir();self.setup_files(src);rows=m.inventory(src)
            report={'repository':'A/B','source_sha':'a'*40,'artifacts':[rows[0]|{'inspection':{'findings':[]}}],'record':'attestation.json'}
            with patch.object(m.generic,'generic_preview',return_value=report),patch.object(m.v,'save',return_value='receipt.json'),patch.dict(m.os.environ,{},clear=True):
                r=m.development_export(root,'A/B','1.2.0','.github/workflows/ci.yml',src,'v1.2.0',p/'export','EXPORT ATTESTED DEVELOPMENT FILES')
                self.assertFalse(r['release_ready']);self.assertEqual(m.inventory(p/'export'),rows)
                with self.assertRaises(SafetyError):m.development_export(root,'A/B','1.2.0','ci.yml',src,'v1.2.0',p/'export','EXPORT ATTESTED DEVELOPMENT FILES')
    def test_tag(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);root=p/'repo';root.mkdir();src=p/'src';src.mkdir();self.setup_files(src);rows=m.inventory(src)
            report={'repository':'A/B','source_sha':'a'*40,'artifacts':[rows[0]|{'inspection':{'findings':[]}}],'record':'attestation.json'}
            with patch.object(m.generic,'generic_preview',return_value=report),patch.object(m.v,'save',return_value='receipt.json'),patch.dict(m.os.environ,{},clear=True):
                r=m.prepare(root,'A/B','1.2.0','ci.yml',src,['github-release'],'REVIEW GENERAL DISTRIBUTION',tag='v1.2.0')
            self.assertEqual(r['destinations'][0]['proposed_target'],'A/B@v1.2.0');self.assertFalse(r['release_ready'])
