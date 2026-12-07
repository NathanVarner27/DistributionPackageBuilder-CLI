import unittest
from unittest.mock import patch
from dbp import safety_v20 as r
from dbp.distribution_safety import SafetyError
class ArchiveRepair(unittest.TestCase):
    def test_bootstrap(self):
        src=b'BOOTSTRAP = r"""\n$ErrorActionPreference = \'Stop\'\n    Expand-Archive -LiteralPath $bundle -DestinationPath $extract -Force\n"""\n'
        out=r.archive_edit(r.BUILDER,src).decode()
        self.assertNotIn('Expand-Archive',out)
        self.assertIn('ZipFile]::OpenRead',out)
        self.assertIn('ExtractToFile($entry, $target, $false)',out)
    def test_allowlist(self):
        self.assertIn('$name -cnotin $allowed',r.EXTRACT)
        self.assertIn('$seen.ContainsKey($name)',r.EXTRACT)
        self.assertIn('$archive.Entries.Count -ne $allowed.Count',r.EXTRACT)
        self.assertIn('$archive.Dispose()',r.EXTRACT)
    def test_modules(self):
        src=b"$ErrorActionPreference = 'Stop'\n$ErrorActionPreference = 'Stop'\n"
        self.assertEqual(r.archive_edit(r.ip.FILE,src).decode().count("$env:PSModulePath = Join-Path $PSHOME 'Modules'"),2)
    def test_drift(self):
        with self.assertRaises(SafetyError):r.archive_edit(r.BUILDER,b'bad')
    def test_approval(self):
        with self.assertRaises(SafetyError):r.repair_commit(None,None,None,'')
        with self.assertRaises(SafetyError):r.push(None,None,None,'')
    def test_remote_drift(self):
        p={'commit':'a'*40,'branch':r.BRANCH}
        with patch.object(r,'reviewed',return_value=p),patch.object(r.git,'txt',return_value='unexpected'),patch.object(r.git,'git') as g:
            with self.assertRaises(SafetyError):r.push(None,None,p,'PUSH REVIEWED ARCHIVE REPAIR')
            g.assert_not_called()
