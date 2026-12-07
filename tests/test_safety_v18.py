import unittest
from unittest.mock import patch
from dbp import safety_v18 as r
from dbp.distribution_safety import SafetyError

class Repair(unittest.TestCase):
    def test_install_diagnostics_and_ancestors(self):
        installer=("$ErrorActionPreference = 'Stop'\nif ($Unattended -and $Guided) { throw 'Choose Guided or Unattended, not both.' }\n"+r.REGISTER_PRE+r.REGISTER_POST).encode()
        builder=("x = r'''\n$ErrorActionPreference = 'Stop'\n$bundle\ncatch {\n    Write-Host ('PROJECTSHELL ERROR: x')\n}\n'''\n").encode()
        data={r.ip.FILE:installer,r.BUILDER:builder,r.TEST:r.CI_TEST.encode()}
        with patch.object(r.exact,'raw',side_effect=lambda root,*a:data[a[-1].split(':',1)[1]]):
            edits=r.repair_edits(None)
        ps=edits[r.ip.FILE].decode(); self.assertEqual(ps.count('trap { Write-CINativeDiagnostic $_; break }'),2);self.assertEqual(ps.count('[IO.Directory]::GetParent($current)'),2)
        self.assertIn('if (-not (Test-Path -LiteralPath $managedKey))',ps)
        test=edits[r.TEST].decode();self.assertIn('Get-Content -LiteralPath $diagnostic',test);self.assertIn('::ParseFile',test);self.assertIn('PROJECTSHELL_NATIVE_INSTALL_REINSTALL_UNINSTALL_PASSED',test)
        self.assertIn("Invoke-Bounded $launcher '--silent'",test);self.assertIn("Invoke-Bounded $launcher '--silent-with-progress'",test)
    def test_anchor_refusal(self):
        with patch.object(r.exact,'raw',return_value=b'bad'):
            with self.assertRaises(SafetyError):r.repair_edits(None)
    def test_commit_approval(self):
        with self.assertRaises(SafetyError):r.repair_commit(None,None,None,'')
    def test_push_approval(self):
        with self.assertRaises(SafetyError):r.push(None,None,None,'')
    def test_ci_guard(self):
        self.assertIn("$env:RUNNER_ENVIRONMENT -eq 'github-hosted'",r.DIAG);self.assertIn('$folder.StartsWith($runner',r.DIAG)
    def test_remote_drift(self):
        plan={'commit':'a'*40,'branch':r.BRANCH}
        with patch.object(r,'reviewed',return_value=plan),patch.object(r.git,'txt',return_value='unexpected'),patch.object(r.git,'git') as g:
            with self.assertRaises(SafetyError):r.push(None,None,plan,'PUSH REVIEWED NATIVE REPAIR')
            g.assert_not_called()
