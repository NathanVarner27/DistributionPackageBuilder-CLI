import unittest
from unittest.mock import patch
from dbp import safety_v19 as r
from dbp.distribution_safety import SafetyError

class HashRepair(unittest.TestCase):
    def test_installer_and_uninstaller(self):
        source=("$ErrorActionPreference = 'Stop'\n"+r.REGISTER_PRE+r.REGISTER_POST).encode()
        text=r.hash_edit(r.ip.FILE,source).decode()
        self.assertEqual(text.count('function Get-ProjectShellSha256'),2)
        self.assertEqual(text.count('(Get-ProjectShellSha256 $path)'),2)
        self.assertIn('(Get-ProjectShellSha256 $file)',text)
        self.assertNotIn('Get-FileHash',text)
        self.assertIn('Managed file changed:',text)
        self.assertIn('Installed file missing or changed:',text)
    def test_bootstrap(self):
        source=b'BOOTSTRAP = r"""\n$ErrorActionPreference = \'Stop\'\nif ((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ne $expected) { throw "bad" }\n"""\n'
        text=r.hash_edit(r.BUILDER,source).decode()
        self.assertIn('(Get-ProjectShellSha256 $bundle) -ne $expected',text)
        self.assertNotIn('Get-FileHash',text)
    def test_anchor_drift(self):
        with self.assertRaises(SafetyError):r.hash_edit(r.ip.FILE,b'bad')
    def test_resource_disposal(self):
        self.assertIn('SHA256]::Create()',r.HASH_FUNCTION)
        self.assertIn('ComputeHash($stream)',r.HASH_FUNCTION)
        self.assertIn('$sha.Dispose()',r.HASH_FUNCTION)
        self.assertIn('$stream.Dispose()',r.HASH_FUNCTION)
    def test_approval(self):
        with self.assertRaises(SafetyError):r.repair_commit(None,None,None,'')
        with self.assertRaises(SafetyError):r.push(None,None,None,'')
    def test_remote_drift(self):
        p={'commit':'a'*40,'branch':r.BRANCH}
        with patch.object(r,'reviewed',return_value=p),patch.object(r.git,'txt',return_value='unexpected'),patch.object(r.git,'git') as g:
            with self.assertRaises(SafetyError):r.push(None,None,p,'PUSH REVIEWED HASH REPAIR')
            g.assert_not_called()
