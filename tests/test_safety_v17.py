import hashlib, os, subprocess, tempfile, unittest, shutil
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v17 as n
from dbp.distribution_safety import SafetyError

NATIVE_FIXTURE=r'''DLLIMPORT void WINAPI ExitProcess(UINT code);
static void fail(LPCWSTR message, UINT exitCode) {
    MessageBoxW(0, message, L"Project Shell Installer", MB_OK | MB_ICONERROR);
}
void WINAPI InstallEntry(void) {
    DWORD code = 1;
    if (!append(command, 32768, L"\" -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"") ||
        !append(command, 32768, L"\" -Guided")) {}
    CreateProcessW(powershell, command, 0, 0, 0, CREATE_NEW_CONSOLE, 0, 0, &si, &pi);
}
'''
STANDALONE_FIXTURE=r'''DLLIMPORT void WINAPI ExitProcess(UINT);
static void fail(LPCWSTR message, UINT code){
 MessageBoxW(0,message,L"ProjectShell standalone installer",MB_OK|MB_ICONERROR);ExitProcess(code);
}
void WINAPI InstallEntry(void){
 DWORD code=1,len=GetTempPathW(512,temp);
 if(!append(cmd,4096,L"\" -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"")){}
 si.cb=(DWORD)sizeof(si);
 CreateProcessW(shell,cmd,0,0,0,CREATE_NEW_CONSOLE,0,0,&si,&pi);
 if(code)fail(L"Installer failed. Review the PowerShell window for details.",12);
}
param([Parameter(Mandatory=$true)][string]$Stage)
    & (Join-Path $extract 'Install-ProjectShell.ps1') -Guided
'''
class V17(unittest.TestCase):
    def test_native_source(self):
        s=n.native_edit(NATIVE_FIXTURE); self.assertIn('GetCommandLineW()',s); self.assertIn('dbp_mode?L"\\" -Unattended"',s); self.assertIn('ExitProcess(87)',s);self.assertIn('0x08000000u',s)
    def test_standalone_source(self):
        s=n.native_edit(STANDALONE_FIXTURE,True);self.assertIn('[switch]$Unattended',s);self.assertIn('if ($Unattended)',s);self.assertIn('if(dbp_mode)ExitProcess(code)',s);self.assertIn(' -NonInteractive ',s)
    def test_anchor_drift(self):
        with self.assertRaises(SafetyError): n.native_edit('not expected')
        with self.assertRaises(SafetyError): n.replace_once('xx','x','y')
    def test_installer_source(self):
        s=n.installer_edit("if ($Unattended -and [string]::IsNullOrWhiteSpace($InstallRoot)) {\n}\n$sourceRoot = $PSScriptRoot\nWrite-Host 'Project Shell updated successfully.' -ForegroundColor Green")
        self.assertIn('$registerManagedInstall',s);self.assertIn('QuietUninstallString',s);self.assertIn('Unowned managed filename already exists',s);self.assertIn('Use managed unattended setup',s)
    def test_uninstaller_invariants(self):
        self.assertIn('Get-FileHash',n.UNINSTALL);self.assertIn('ReparsePoint',n.UNINSTALL);self.assertIn('Invalid uninstall inventory',n.UNINSTALL);self.assertIn('Directory]::Delete($root,$false)',n.UNINSTALL);self.assertNotIn('-Recurse',n.UNINSTALL);self.assertNotIn('profiles.json',n.UNINSTALL)
    def test_ci_disposable_guard(self):
        self.assertIn("$env:RUNNER_ENVIRONMENT -ne 'github-hosted'",n.CI_TEST);self.assertIn("'--unknown' 87",n.CI_TEST);self.assertIn("'--silent-with-progress'",n.CI_TEST);self.assertIn('unrelated-user-file.txt',n.CI_TEST);self.assertIn('QuietUninstallString',n.CI_TEST)
    def test_commit_refusal(self):
        with patch.object(n,'prior') as p:
            with self.assertRaises(SafetyError): n.commit(None,None,{},'')
            p.assert_not_called()
    def test_push_refusal(self):
        with patch.object(n.git,'git') as g:
            with self.assertRaises(SafetyError): n.push(None,None,{},'')
            g.assert_not_called()
    def test_push_drift(self):
        with patch.object(n,'reviewed',return_value={'different':True}),patch.object(n.git,'git') as g:
            with self.assertRaises(SafetyError): n.push(None,None,{},'PUSH REVIEWED NATIVE BRANCH')
            g.assert_not_called()
    def test_draft_refusal(self):
        with patch.object(n.meta,'gh') as gh:
            with self.assertRaises(SafetyError): n.draft(None,None,{},'')
            gh.assert_not_called()
    def test_draft_requires_native_ci(self):
        review={'ci':{'passed':True},'native_ci':{'passed':False},'existing_pr':None}
        with patch.object(n,'status',return_value=review),patch.object(n.meta,'gh') as gh:
            with self.assertRaises(SafetyError): n.draft(None,None,review,'CREATE REVIEWED NATIVE DRAFT PR')
            gh.assert_not_called()
    def test_native_ci(self):
        c={'passed':True,'commit':'a'*40,'workflows':[{'workflow':'installer-build.yml','passed':True,'run':{'databaseId':5,'headSha':'a'*40}}]}
        job={'name':'verify-windows-release-zip','head_sha':'a'*40,'run_id':5,'id':6,'status':'completed','conclusion':'success','steps':[{'name':'Test native unattended installation and registered uninstall','status':'completed','conclusion':'success'}]}
        with patch.object(n.life,'api',return_value={'total_count':1,'jobs':[job]}):self.assertTrue(n.native_ci(c)['passed'])
        job['steps'][0]['conclusion']='skipped'
        with patch.object(n.life,'api',return_value={'total_count':1,'jobs':[job]}):self.assertFalse(n.native_ci(c)['passed'])
        job['head_sha']='b'*40
        with patch.object(n.life,'api',return_value={'total_count':1,'jobs':[job]}):
            with self.assertRaises(SafetyError):n.native_ci(c)
    def test_merge_approval(self):
        p={'existing_pr':{'number':1},'source':{'commit':'a'*40}}
        with patch.object(n.meta,'gh') as g:
            with self.assertRaises(SafetyError):n.merge(None,None,p,'')
            g.assert_not_called()
    def test_ready_approval(self):
        with patch.object(n.meta,'gh') as g:
            with self.assertRaises(SafetyError):n.mark_ready(None,None,{'existing_pr':{'number':1}},'')
            g.assert_not_called()
    def test_sync_approval(self):
        with patch.object(n.git,'git') as g:
            with self.assertRaises(SafetyError):n.sync(None,None,'')
            g.assert_not_called()
    def test_merge_tree_drift(self):
        with patch.object(n.git,'txt',side_effect=['a'*40+' '+n.BASE+' '+'b'*40,'wrong','other']):
            with self.assertRaises(SafetyError):n.verify_merged_tree(None,{'commit':'b'*40},'a'*40)
    def test_retrieval_approval(self):
        with patch.object(n.v,'run') as r:
            with self.assertRaises(SafetyError):n.retrieve(None,None,None,{},'')
            r.assert_not_called()
    def test_winget_draft(self):
        data={'source_sha':'a'*40,'hashes':{n.evidence.EXE:'b'*64},'native_ci':{'passed':True}}
        with tempfile.TemporaryDirectory() as td,patch.object(n,'verified_assets',return_value=data),patch.object(n.v,'save',return_value='receipt'):
            r=n.manifest_draft('root','record','asset',td,'NathanVarner27.ProjectShell','PREPARE TESTED WINGET DRAFT',privacy={'required':True,'url':n.winget.manifest.PROJECTSHELL_PRIVACY},schema=n.winget.manifest.Schema('1.28.0'));s=Path(r['manifest']).read_text();self.assertIn('Silent: "--silent"',s);self.assertIn('SilentWithProgress: "--silent-with-progress"',s);self.assertFalse(r['submission_ready'])
    def test_winget_invalid(self):
        with patch.object(n,'verified_assets') as v:
            with self.assertRaises(SafetyError):n.manifest_draft(None,None,None,None,'bad','PREPARE TESTED WINGET DRAFT')
            v.assert_not_called()

if __name__=='__main__':unittest.main()
