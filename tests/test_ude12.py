import tempfile, unittest, zipfile, stat
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v47 as m
from dbp.distribution_safety import SafetyError
class UDE12Tests(unittest.TestCase):
    def archive(self, entries):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);p=Path(t.name);z=p/'a.zip'
        with zipfile.ZipFile(z,'w') as f:
            for name,data in entries:
                if isinstance(name,str):
                    info=zipfile.ZipInfo(name)
                    # Force raw member bytes even when Windows ZipInfo normalizes separators.
                    info.filename=name
                    f.writestr(info,data)
                else:f.writestr(name,data)
        return z,p/'out'
    def test_expand(self):
        z,d=self.archive([('nested/a.txt','hello')]);self.assertEqual(set(m.expand(z,d)),{'nested/a.txt'})
    def test_unsafe_paths(self):
        for name in ('../x','/x','C:/x','dir/CON.txt','dir/x.','a\\b','a//b','a\x00b'):
            with self.subTest(name=name):
                z,d=self.archive([(name,'x')])
                with zipfile.ZipFile(z) as raw:self.assertEqual(raw.infolist()[0].orig_filename,name)
                self.assertRaises(SafetyError,m.expand,z,d)
    def test_case_collision(self):
        z,d=self.archive([('A.txt','x'),('a.txt','y')]);self.assertRaises(SafetyError,m.expand,z,d)
    def test_symlink(self):
        i=zipfile.ZipInfo('link');i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777)<<16
        z,d=self.archive([(i,'target')]);self.assertRaises(SafetyError,m.expand,z,d)
    def test_file_directory_collision(self):
        z,d=self.archive([('a','x'),('a/b','y')]);self.assertRaises(SafetyError,m.expand,z,d)
    def test_preference(self):
        with tempfile.TemporaryDirectory() as t,patch.object(m,'preference_path',return_value=Path(t)/'p.json'),patch.object(m,'validate_selection',side_effect=lambda *a:a):
            self.assertIsNone(m.restore());self.assertEqual(m.remember(('p','f')),('p','f'));self.assertEqual(m.restore(),('p','f'));m.clear();self.assertIsNone(m.restore())
    def test_changed_preference(self):
        with tempfile.TemporaryDirectory() as t,patch.object(m,'preference_path',return_value=Path(t)/'p.json'),patch.object(m,'validate_selection',return_value=('p','f')) as val:
            m.remember(('p','f'));val.side_effect=SafetyError('changed');self.assertRaises(SafetyError,m.restore)
    def test_gate_failure(self):
        p={k:None for k in ('repository','source_sha','version','git_tag','workflow','artifacts','checksum_file')}
        with patch.object(m,'expanded_scan',return_value={'binding':p,'scanner_execution_clean':False}):self.assertRaises(SafetyError,m.publication_gate,'p','f',{'distribution':p})
    def test_gate_binding(self):
        p={k:None for k in ('repository','source_sha','version','git_tag','workflow','artifacts','checksum_file')}
        with patch.object(m,'expanded_scan',return_value={'binding':{},'scanner_execution_clean':True}):self.assertRaises(SafetyError,m.publication_gate,'p','f',{'distribution':p})
    def test_explicit_scan_approval(self):self.assertRaises(SafetyError,m.expanded_scan,'p','f','NO')
