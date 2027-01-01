"""Exact source, path safety, and deterministic package writer regressions."""
from pathlib import Path
import importlib.util
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

SPEC = importlib.util.spec_from_file_location("app_only", Path(__file__).resolve().parents[1] / "scripts/release_prep/Prepare-DPB-AppOnlyRelease.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

class AppOnlyBuildTest(unittest.TestCase):
    def test_unsafe_names_rejected(self):
        for name in ('../x', '/x', 'a/../b', 'a\\b', 'CON', 'NUL.txt', 'a/COM1', 'file.', 'x/y ', 'a:b'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                mod.safe_name(name)
        mod.safe_name('Source/dbp/core.py')

    def test_zip_deterministic_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            entries = {'b': b'b', 'a': b'a'}
            first = mod.write_zip(root/'a.zip', entries)
            second = mod.write_zip(root/'b.zip', dict(reversed(list(entries.items()))))
            self.assertEqual(first, second)
            with ZipFile(root/'a.zip') as z:
                self.assertEqual(z.namelist(), ['a', 'b'])
            with self.assertRaises(ValueError):
                mod.write_zip(root/'a.zip', entries)

    def test_source_exactly_committed_and_version_bound(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            def git(*a):
                return subprocess.check_output(['git','-C',str(root),*a],stderr=subprocess.STDOUT).decode().strip()
            git('init','-q')
            git('config','user.name','Fixture')
            git('config','user.email','fixture@example.invalid')
            git('config','core.autocrlf','false')
            (root/'dbp').mkdir()
            (root/'dbp/core.py').write_bytes(b'VERSION = "1.2.3"\n')
            (root/'pyproject.toml').write_bytes(b'[project]\nversion="1.2.3"\n')
            for name in ('LICENSE','NOTICE','THIRD_PARTY_NOTICES.txt','PRIVACY.md','README.md'):
                (root/name).write_text(name)
            (root/'.gitattributes').write_text('*.cmd text eol=crlf\n')
            (root/'test.cmd').write_bytes(b'@echo off\n')
            git('add','.')
            git('-c','commit.gpgsign=false','commit','-qm','fixture')
            commit = git('rev-parse','HEAD')
            (root/'README.md').write_text('uncommitted edit')
            (root/'private.txt').write_text('untracked fixture')
            source = mod.archive_source(root, commit, '1.2.3')
            self.assertEqual(source['README.md'], b'README.md')
            self.assertEqual(source['test.cmd'], b'@echo off\n')
            self.assertNotIn('private.txt',source)
            with self.assertRaises(ValueError):
                mod.archive_source(root,commit,'1.2.4')

if __name__ == '__main__':
    unittest.main()
