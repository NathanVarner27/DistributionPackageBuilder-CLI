import tempfile, unittest, zipfile
from pathlib import Path
from dbp import safety_v4 as v
class V4R1(unittest.TestCase):
    def test_verifier_uses_repository(self):
        stage=Path('stage'); repo=Path('repository'); zip_path=Path('output.zip')
        cmd=v.zip_verifier_command(stage,repo,zip_path)
        self.assertEqual(cmd[-2:],['--source',repo]); self.assertEqual(cmd[1],stage/'tests/verify_windows_installer_package.py')
    def test_exact_zip_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); installer=root/'native.exe'; installer.write_bytes(b'MZfixture')
            for name in v.ZIP_FILES:
                if name!='Install-ProjectShell.exe': (root/name).write_bytes(b'fixture\n')
            p=root/'test.zip'
            def make(tamper=False):
                with zipfile.ZipFile(p,'w') as z:
                    for n in v.ZIP_FILES: z.writestr(n,installer.read_bytes() if n=='Install-ProjectShell.exe' else (b'fixture\r\n' if tamper and n=='SECURITY.md' else (root/n).read_bytes()))
            make(); v.verify_zip_inputs(p,root,installer)
            make(True); self.assertRaisesRegex(v.SafetyError,'SECURITY.md',v.verify_zip_inputs,p,root,installer)
    def test_extra_member(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.zip'
            with zipfile.ZipFile(p,'w') as z: z.writestr('unexpected','x')
            self.assertRaises(v.SafetyError,v.verify_zip_inputs,p,Path(d),Path(d)/'native.exe')
