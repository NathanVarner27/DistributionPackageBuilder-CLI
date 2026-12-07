"""INT5: source-pinned native unattended installer + registered per-user removal.
Native execution/registry changes are exercised by reviewed CI, not on the user's host.
"""
import hashlib,json,os,re,subprocess,sys,tempfile,zipfile,ast
from pathlib import Path
from . import safety_v10 as evidence,safety_v9 as life,safety_v2 as v2,safety_v12 as winget,safety_v5 as paths,safety_v16 as old,safety_v8 as ci,safety_v7 as git,safety_v6 as meta,safety_v3 as v,safety_v4_bc3b as exact,safety_v13 as profile,safety_v11 as receipts,installer_proposal as ip
from .distribution_safety import SafetyError,digest
BASE=ip.BASE
PRIOR='1e32a411cb363583957db1ef74697624346f4784'
PRIOR_BRANCH='dbp-installer-0c38bd8433-0b34229d'
NATIVE='native/InstallLauncher.c'
BUILDER='scripts/build-standalone-installer.py'
DEF='native/kernel32.def'
WORKFLOW='.github/workflows/installer-build.yml'
TEST='tests/Test-Native-Unattended.ps1'
CHANGES={ip.FILE,NATIVE,BUILDER,DEF,WORKFLOW,TEST,'README.md'}
FLAGS=('--silent','--silent-with-progress')

# Only recognize two exact switches. No raw command-line forwarding, shell interpolation,
# location override or unrecognized option accepted. Quoted executable token is skipped.
PARSER=r'''
static int dbp_mode=0;
static int dbp_equal(const WCHAR *a,const WCHAR *b){while(*a && *a==*b){++a;++b;}return *a==*b;}
static int dbp_parse(const WCHAR *s){
 if(!s || !*s)return -1;
 if(*s==L'"'){++s;while(*s && *s!=L'"')++s;if(!*s)return -1;++s;if(*s && *s!=L' ' && *s!=L'\t')return -1;}
 else {while(*s && *s!=L' ' && *s!=L'\t')++s;}
 while(*s==L' ' || *s==L'\t')++s;
 if(!*s)return 0;
 if(dbp_equal(s,L"--silent"))return 1;
 if(dbp_equal(s,L"--silent-with-progress"))return 2;
 return -1;
}
'''

def replace_once(s,a,b):
    if s.count(a)!=1: raise SafetyError('Unexpected source anchor: '+a[:90])
    return s.replace(a,b,1)

def native_edit(s,standalone=False):
    # Builder is Python containing embedded raw C and PowerShell strings.
    s=replace_once(s,'DLLIMPORT void WINAPI ExitProcess(UINT'+(');' if standalone else ' code);'),'DLLIMPORT void WINAPI ExitProcess(UINT'+(');' if standalone else ' code);')+'\nDLLIMPORT LPCWSTR WINAPI GetCommandLineW(void);')
    s=replace_once(s,'static void fail(',PARSER+'\nstatic void fail(')
    if standalone:
        s=replace_once(s,' MessageBoxW(0,message,L"ProjectShell standalone installer",MB_OK|MB_ICONERROR);ExitProcess(code);',' if(dbp_mode==0)MessageBoxW(0,message,L"ProjectShell standalone installer",MB_OK|MB_ICONERROR);ExitProcess(code);')
        s=replace_once(s,' DWORD code=1,len=GetTempPathW(512,temp);',' dbp_mode=dbp_parse(GetCommandLineW());\n if(dbp_mode<0)ExitProcess(87);\n DWORD code=1,len=GetTempPathW(512,temp);')
        s=replace_once(s,r'!append(cmd,4096,L"\" -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"")',r'!append(cmd,4096,dbp_mode?L"\" -NonInteractive -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"":L"\" -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"")')
        s=replace_once(s,' si.cb=(DWORD)sizeof(si);',' if(dbp_mode && !append(cmd,4096,L" -Unattended"))fail(L"Installer arguments too long.",10);\n si.cb=(DWORD)sizeof(si);')
        s=replace_once(s,'CREATE_NEW_CONSOLE,0,0,&si,&pi','dbp_mode==1?0x08000000u:CREATE_NEW_CONSOLE,0,0,&si,&pi')
        s=replace_once(s,' if(code)fail(L"Installer failed. Review the PowerShell window for details.",12);',' if(code){if(dbp_mode)ExitProcess(code);fail(L"Installer failed. Review the PowerShell window for details.",12);}')
        s=replace_once(s,'param([Parameter(Mandatory=$true)][string]$Stage)','param([Parameter(Mandatory=$true)][string]$Stage,[switch]$Unattended)')
        s=replace_once(s,"    & (Join-Path $extract 'Install-ProjectShell.ps1') -Guided","    if ($Unattended) { & (Join-Path $extract 'Install-ProjectShell.ps1') -Unattended }\n    else { & (Join-Path $extract 'Install-ProjectShell.ps1') -Guided }")
    else:
        s=replace_once(s,'    MessageBoxW(0, message, L"Project Shell Installer", MB_OK | MB_ICONERROR);','    if(dbp_mode==0) MessageBoxW(0, message, L"Project Shell Installer", MB_OK | MB_ICONERROR);')
        s=replace_once(s,'    DWORD code = 1;','    dbp_mode=dbp_parse(GetCommandLineW());\n    if(dbp_mode<0)ExitProcess(87);\n    DWORD code = 1;')
        s=replace_once(s,r'!append(command, 32768, L"\" -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"")',r'!append(command, 32768, dbp_mode?L"\" -NonInteractive -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"":L"\" -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"")')
        s=replace_once(s,r'!append(command, 32768, L"\" -Guided")',r'!append(command, 32768, dbp_mode?L"\" -Unattended":L"\" -Guided")')
        s=replace_once(s,'CREATE_NEW_CONSOLE, 0, 0, &si, &pi','dbp_mode==1?0x08000000u:CREATE_NEW_CONSOLE, 0, 0, &si, &pi')
    return s

REG_PATH=r'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ProjectShell'
OWNED=('ProjectShell.ps1','ProjectShell.Workspaces.ps1','ProjectShell.Catalogue.ps1','ProjectShell.Migration.ps1','Install-ProjectShell.ps1','Install-ProjectShell.exe','Diagnose-Launch.ps1','README.md','Project Shell Manager.lnk','Project Shell Manager (Administrator).lnk','Uninstall-ProjectShell.ps1')
UNINSTALL=r'''[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Programs\ProjectShell'))
if (-not [string]::Equals($PSScriptRoot,$root,[StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected uninstall root.' }
function Assert-Unlinked([string]$Path) {
    $current = $Path
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked path refused.' }
        }
        $parent = Split-Path -Path $current -Parent
        if ($parent -eq $current) { break }
        $current = $parent
    }
}
Assert-Unlinked $root
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ProjectShell'
$registration = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
if ($registration.InstallLocation -ne $root -or $registration.DisplayName -ne 'ProjectShell') { throw 'Uninstall registration mismatch.' }
$marker = Join-Path $root '.projectshell-install.json'
Assert-Unlinked $marker
$record = Get-Content -LiteralPath $marker -Raw -Encoding UTF8 | ConvertFrom-Json
if ($record.Root -ne $root -or $record.Schema -ne 1) { throw 'Install inventory mismatch.' }
$allowed = @(__OWNED__)
$seen = @{}
foreach ($entry in @($record.Files)) {
    $name = [string]$entry.Name
    if ($name -cnotin $allowed -or $seen.ContainsKey($name) -or $entry.Sha256 -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Invalid uninstall inventory.' }
    $seen[$name] = $true
    $path = Join-Path $root $name
    Assert-Unlinked $path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.Sha256) { throw ('Installed file missing or changed: ' + $name) }
}
if (-not $seen.ContainsKey('Uninstall-ProjectShell.ps1') -or -not $seen.ContainsKey('ProjectShell.ps1')) { throw 'Incomplete uninstall inventory.' }
foreach ($entry in @($record.Files)) { Remove-Item -LiteralPath (Join-Path $root $entry.Name) -Force -ErrorAction Stop }
Remove-Item -LiteralPath $marker -Force -ErrorAction Stop
Remove-Item -LiteralPath $key -Force -ErrorAction Stop
if (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 0) { [IO.Directory]::Delete($root,$false) }
Write-Output 'PROJECTSHELL_UNINSTALL_PASSED'
'''.replace('__OWNED__',','.join("'"+x+"'" for x in OWNED))

# Registration only for new default per-user unattended installs. Explicit script
# paths remain unregistered, so prior redirected-data tests do not touch HKCU.
REGISTER_PRE=r'''
$registerManagedInstall = $Unattended -and [string]::IsNullOrWhiteSpace($InstallRoot)
if ($registerManagedInstall) {
    $managedRoot = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Programs\ProjectShell'))
    $managedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ProjectShell'
    $managedMarker = Join-Path $managedRoot '.projectshell-install.json'
    function Assert-ManagedUnlinked([string]$Path) {
        $current = $Path
        while ($current) {
            if (Test-Path -LiteralPath $current) {
                if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked managed install path refused.' }
            }
            $parent = Split-Path -Path $current -Parent
            if ($parent -eq $current) { break }
            $current = $parent
        }
    }
    Assert-ManagedUnlinked $managedRoot
    $managedNames = @(__OWNED__)
    foreach ($name in $managedNames + @('.projectshell-install.json','README.txt')) { Assert-ManagedUnlinked (Join-Path $managedRoot $name) }
    if (Test-Path -LiteralPath $managedKey) {
        $prior = Get-ItemProperty -LiteralPath $managedKey
        if ($prior.InstallLocation -ne $managedRoot -or $prior.DisplayName -ne 'ProjectShell' -or -not (Test-Path -LiteralPath $managedMarker -PathType Leaf)) { throw 'Existing uninstall registration requires manual review.' }
        $previous = Get-Content -LiteralPath $managedMarker -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($previous.Root -ne $managedRoot -or $previous.Schema -ne 1) { throw 'Existing managed inventory requires manual review.' }
        $seenManaged = @{}
        foreach ($entry in @($previous.Files)) {
            $name = [string]$entry.Name
            if ($name -cnotin $managedNames -or $seenManaged.ContainsKey($name) -or $entry.Sha256 -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Invalid existing managed inventory.' }
            $seenManaged[$name] = $true
            $path = Join-Path $managedRoot $name
            if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.Sha256) { throw ('Managed file changed: ' + $name) }
        }
        if (-not $seenManaged.ContainsKey('ProjectShell.ps1') -or -not $seenManaged.ContainsKey('Uninstall-ProjectShell.ps1')) { throw 'Incomplete existing managed inventory.' }
        foreach ($name in $managedNames) { if ((Test-Path -LiteralPath (Join-Path $managedRoot $name)) -and -not $seenManaged.ContainsKey($name)) { throw 'Unowned managed filename already exists.' } }
    } elseif (Test-Path -LiteralPath $managedRoot) {
        # Do not take ownership of a previous manually installed copy.
        if (@(Get-ChildItem -LiteralPath $managedRoot -Force).Count -gt 0) { throw 'Existing unmanaged install folder; review or migrate manually.' }
    }
}
'''.replace('__OWNED__',','.join("'"+x+"'" for x in OWNED))
REGISTER_POST=r'''
if ($registerManagedInstall) {
    $uninstaller = Join-Path $installRoot 'Uninstall-ProjectShell.ps1'
    $uninstallSource = @'
__UNINSTALL__
'@
    Set-Content -LiteralPath $uninstaller -Value $uninstallSource -Encoding UTF8
    $owned = @()
    foreach ($name in $managedNames) {
        $file = Join-Path $installRoot $name
        Assert-ManagedUnlinked $file
        if (Test-Path -LiteralPath $file -PathType Leaf) { $owned += @{ Name=$name; Sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash } }
    }
    @{ Schema=1; Root=$installRoot; Files=$owned } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $managedMarker -Encoding UTF8
    $command = '"' + $systemPowerShell + '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $uninstaller + '"'
    New-Item -Path $managedKey -Force | Out-Null
    foreach ($pair in @(@('DisplayName','ProjectShell'),@('DisplayVersion','1.2.0'),@('Publisher','Nathan Varner'),@('InstallLocation',$installRoot),@('UninstallString',$command),@('QuietUninstallString',$command))) {
        New-ItemProperty -LiteralPath $managedKey -Name $pair[0] -Value $pair[1] -PropertyType String -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $managedKey -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -LiteralPath $managedKey -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null
}
'''.replace('__UNINSTALL__',UNINSTALL.rstrip('\n'))

def installer_edit(s):
    s=replace_once(s,"if ($Unattended -and [string]::IsNullOrWhiteSpace($InstallRoot)) {",REGISTER_PRE+"\nif ($Unattended -and [string]::IsNullOrWhiteSpace($InstallRoot)) {")
    s=replace_once(s,"$sourceRoot = $PSScriptRoot","if (-not $registerManagedInstall -and (Test-Path -LiteralPath (Join-Path $installRoot '.projectshell-install.json'))) { throw 'Use managed unattended setup to update this managed installation.' }\n$sourceRoot = $PSScriptRoot")
    s=replace_once(s,"Write-Host 'Project Shell updated successfully.' -ForegroundColor Green",REGISTER_POST+"\nWrite-Host 'Project Shell updated successfully.' -ForegroundColor Green")
    return s

CI_TEST=r'''# Execute native installers only on disposable GitHub-hosted Windows CI.
param([Parameter(Mandatory=$true)][string]$ZipPath,[Parameter(Mandatory=$true)][string]$SetupPath)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not $env:RUNNER_TEMP) { throw 'Disposable GitHub-hosted Windows runner required.' }
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ProjectShell'
if (Test-Path -LiteralPath $key) { throw 'Pre-existing ProjectShell registration; no test executed.' }
$base = Join-Path $env:RUNNER_TEMP ('ProjectShell-Native-' + [guid]::NewGuid().ToString('N'))
$package = Join-Path $base 'Package'
$data = Join-Path $base 'AppData'
$installed = Join-Path $data 'Programs\ProjectShell'
$oldData = $env:LOCALAPPDATA
New-Item -ItemType Directory -Path $package,(Join-Path $data 'ProjectShell') -Force | Out-Null
$env:LOCALAPPDATA = $data
$profileFile = Join-Path $data 'ProjectShell\profiles.json'
Set-Content -LiteralPath $profileFile -Value '{"Profiles":[{"Id":"native-ci","Terminal":"WindowsTerminal"}]}' -Encoding UTF8
$profileHash = (Get-FileHash -LiteralPath $profileFile).Hash
function Invoke-Bounded([string]$File,[string]$Arguments,[int]$Expected=0) {
    $si = New-Object Diagnostics.ProcessStartInfo
    $si.FileName = $File
    $si.Arguments = $Arguments
    $si.UseShellExecute = $false
    $si.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($si)
    try {
        if (-not $p.WaitForExit(120000)) { $p.Kill(); throw 'Native process timed out.' }
        if ($p.ExitCode -ne $Expected) { throw ('Unexpected exit: '+$p.ExitCode+' from '+$File) }
    } finally { $p.Dispose() }
}
try {
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $package
    $launchers = @((Join-Path $package 'Install-ProjectShell.exe'),(Resolve-Path -LiteralPath $SetupPath).Path)
    foreach ($launcher in $launchers) {
        Invoke-Bounded $launcher '--unknown' 87
        if (Test-Path -LiteralPath $key) { throw 'Unknown argument caused installation.' }
        Invoke-Bounded $launcher '--silent'
        Invoke-Bounded $launcher '--silent-with-progress'
        $r = Get-ItemProperty -LiteralPath $key
        if ($r.InstallLocation -ne $installed -or $r.DisplayVersion -ne '1.2.0' -or -not $r.QuietUninstallString) { throw 'Registration mismatch.' }
        foreach ($name in @('ProjectShell.ps1','Install-ProjectShell.ps1','Install-ProjectShell.exe','ProjectShell.Workspaces.ps1','ProjectShell.Catalogue.ps1','ProjectShell.Migration.ps1','Diagnose-Launch.ps1')) {
            if ((Get-FileHash -LiteralPath (Join-Path $installed $name)).Hash -ne (Get-FileHash -LiteralPath (Join-Path $package $name)).Hash) { throw ('Installed file mismatch: '+$name) }
        }
        $sentinel = Join-Path $installed 'unrelated-user-file.txt'
        Set-Content -LiteralPath $sentinel -Value 'preserve'
        $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $uninstaller = Join-Path $installed 'Uninstall-ProjectShell.ps1'
        $uninstallArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$uninstaller+'"'
        if ($r.QuietUninstallString -ne ('"'+$shell+'" '+$uninstallArgs)) { throw 'Unexpected registered uninstall command.' }
        Invoke-Bounded $shell $uninstallArgs
        if ((Test-Path -LiteralPath $key) -or -not (Test-Path -LiteralPath $sentinel) -or (Get-FileHash -LiteralPath $profileFile).Hash -ne $profileHash) { throw 'Uninstall or preservation failure.' }
        if (@(Get-ChildItem -LiteralPath $installed -Force).Count -ne 1) { throw 'Unexpected remaining managed install files.' }
        Remove-Item -LiteralPath $sentinel -Force
        [IO.Directory]::Delete($installed,$false)
    }
    Write-Host 'PROJECTSHELL_NATIVE_INSTALL_REINSTALL_UNINSTALL_PASSED'
} finally {
    $env:LOCALAPPDATA = $oldData
    # Do not blindly delete a registration or recursively erase arbitrary paths.
    # The disposable runner is discarded; failed evidence remains in the job log.
}
'''

WORKFLOW_APPEND="""      - name: Test native unattended installation and registered uninstall
        shell: pwsh
        run: |
          ./tests/Test-Native-Unattended.ps1 -ZipPath \"release-assets/ProjectShell-v1.2.0-Windows-x64.zip\" -SetupPath \"release-assets/ProjectShell-v1.2.0-Windows-x64-Setup.exe\"
"""
DOC="""
### Unattended native installation (per-user)

The native launcher and standalone Setup EXE accept exactly `--silent` or
`--silent-with-progress`. Both install to `%LOCALAPPDATA%\\Programs\\ProjectShell`,
without requesting elevation, changing desktop shortcuts or refreshing profiles. The latter
shows a progress console. Unknown arguments fail without installing.
The per-user Apps & Features entry registers an unattended uninstaller that
removes only unchanged inventoried application files; user data and unrelated
files are preserved. An existing unmanaged installation or modified managed
files require manual review. Interactive installation and explicit script
installation paths retain their existing behavior and are not automatically
registered. The managed uninstaller does not delete the saved workspace or
profile directory.

"""

def source_edits(root,head):
    def read(name): return exact.raw(root,'show',head+':'+name)
    result={}
    def edit(name,fn):
        raw=read(name); normalized=raw.decode('utf8').replace('\r\n','\n'); new=fn(normalized)
        if new==normalized: raise SafetyError('No source change: '+name)
        result[name]=(new.replace('\n','\r\n') if b'\r\n' in raw else new).encode('utf8')
    edit(ip.FILE,installer_edit); edit(NATIVE,native_edit); edit(BUILDER,lambda s:native_edit(s,True)); edit(DEF,lambda s:replace_once(s,'  GetModuleFileNameW\n','  GetModuleFileNameW\n  GetCommandLineW\n'))
    edit(WORKFLOW,lambda s:replace_once(s,'          ./tests/Test-Installer-Sandbox.ps1 -ZipPath "release-assets/ProjectShell-v1.2.0-Windows-x64.zip"\n','          ./tests/Test-Installer-Sandbox.ps1 -ZipPath "release-assets/ProjectShell-v1.2.0-Windows-x64.zip"\n'+WORKFLOW_APPEND))
    edit('README.md',lambda s:replace_once(s,'### Uninstall ProjectShell (manual, user-controlled)',DOC+'### Uninstall ProjectShell (manual, user-controlled)'))
    # Update existing blanket statement now that managed installs have an uninstaller.
    raw=result['README.md']; result['README.md']=replace_once(raw.decode('utf8'),'ProjectShell currently **does not register a Windows Apps & Features uninstaller**. To uninstall it safely:','For interactive or explicitly located script installations without a registered uninstaller, remove ProjectShell safely as follows:').encode('utf8')
    result[TEST]=CI_TEST.encode('utf8'); ast.parse(result[BUILDER].decode('utf8')); return result

def prior(root,record):
    ci.check_env(); root,sha=git.root_check(root)
    if sha!=BASE: raise SafetyError('Expected current reviewed main; no automatic rebase')
    r=receipts.receipt(record,'du05int4-installer-commit')
    if r.get('base')!=BASE or r.get('commit')!=PRIOR or r.get('branch')!=PRIOR_BRANCH or r.get('files')!=[ip.FILE]: raise SafetyError('Exact INT4 receipt required')
    e=r.get('runtime_evidence',{})
    if e.get('script_install_passed') is not True or e.get('script_reinstall_passed') is not True or e.get('profiles_preserved') is not True: raise SafetyError('INT4 runtime evidence missing')
    if git.txt(root,'rev-parse','--verify','refs/heads/'+PRIOR_BRANCH)!=PRIOR or git.txt(root,'rev-list','--parents','-n','1',PRIOR).split()!=[PRIOR,BASE] or git.txt(root,'diff-tree','--no-commit-id','--name-only','-r',BASE,PRIOR)!=ip.FILE: raise SafetyError('INT4 branch changed')
    original=exact.raw(root,'show',BASE+':'+ip.FILE); expected=ip.edit(original.decode('utf8').replace('\r\n','\n')); expected=(expected.replace('\n','\r\n') if b'\r\n' in original else expected).encode('utf8')
    if exact.raw(root,'show',PRIOR+':'+ip.FILE)!=expected or hashlib.sha256(expected).hexdigest()!=e.get('proposal_sha256'): raise SafetyError('INT4 source or evidence mismatch')
    return root

def scans(src):
    before=v.inventory(src); local=v.local_scan(src); report=v.scanners(src)
    if local['findings'] or any(report['tools'].get(n,{}).get('exit')!=0 for n in ('gitleaks','trivy','syft','MpCmdRun')) or v.inventory(src)!=before: raise SafetyError('Source scanning incomplete or source changed')
    return report

def build_native(src,work):
    clang=exact.compiler('clang-cl'); lld=exact.compiler('lld-link')
    env=dict(os.environ,PATH=os.pathsep.join([str(Path(clang).parent),str(Path(lld).parent),os.environ.get('PATH','')]),PYTHONDONTWRITEBYTECODE='1')
    def call(*args):
        p=subprocess.run(list(map(str,args)),cwd=src,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
        if p.returncode: raise SafetyError('Build failed: '+str(args[0])+' exit '+str(p.returncode)+' '+p.stderr.decode('utf8',errors='replace')[-1200:])
    for lib in ('kernel32','user32'): call(lld,'/lib','/def:'+str(src/'native'/ (lib+'.def')),'/machine:x64','/out:'+str(work/(lib+'.lib')))
    obj=work/'InstallLauncher.obj'; launcher=work/'Install-ProjectShell.exe'
    call(clang,'--target=x86_64-pc-windows-msvc','/nologo','/O2','/GS-','/Zl','/clang:-fno-builtin','/c','/Fo'+str(obj),src/NATIVE)
    call(lld,'/nologo','/nodefaultlib','/machine:x64','/subsystem:windows','/entry:InstallEntry','/manifest:embed',"/manifestuac:level='asInvoker' uiAccess='false'",'/out:'+str(launcher),obj,work/'kernel32.lib',work/'user32.lib')
    call(sys.executable,src/'scripts/check-installer-pe.py',launcher)
    zp=work/'ProjectShell.zip'; setup=work/'Setup.exe'
    with zipfile.ZipFile(zp,'x',zipfile.ZIP_DEFLATED) as z:
        for name in exact.ZIP_FILES: z.write(launcher if name==launcher.name else src/name,name)
    exact.verify_zip_inputs(zp,src,launcher)
    call(sys.executable,src/BUILDER,zp,setup); call(sys.executable,src/'scripts/check-installer-pe.py',setup)
    return {x.name:digest(x) for x in (launcher,zp,setup)}

def plan(root,record):
    root=prior(root,record); edits=source_edits(root,PRIOR)
    return {'base':BASE,'parent':PRIOR,'files':sorted(edits),'hashes':{n:hashlib.sha256(b).hexdigest() for n,b in edits.items()},'native_switches':list(FLAGS),'registry_test':'disposable GitHub-hosted Windows CI only','release_ready':False}

def commit(root,record,review,approval):
    if approval!='BUILD AND COMMIT NATIVE INSTALLER': raise SafetyError('Explicit local source change approval required')
    root=prior(root,record)
    if plan(root,record)!=review: raise SafetyError('Plan changed')
    edits=source_edits(root,PRIOR)
    with tempfile.TemporaryDirectory(prefix='DBP-NativeReview-') as td:
        tmp=Path(td); src=tmp/'src'; exact.extract(root,PRIOR,src)
        for n,b in edits.items(): (src/n).write_bytes(b)
        report=scans(src); before=v.inventory(src); work=tmp/'build';work.mkdir(); artifacts=build_native(src,work)
        if v.inventory(src)!=before or plan(root,record)!=review: raise SafetyError('Source changed during build')
        env=dict(os.environ,GIT_INDEX_FILE=str(tmp/'index')); git.git(root,'read-tree',PRIOR,env=env)
        for n,b in edits.items():
            blob=git.git(root,'hash-object','-w','--stdin',data=b).decode('ascii').strip()
            mode='100644' if n==TEST else git.txt(root,'ls-tree',PRIOR,'--',n).split()[0]
            if mode not in ('100644','100755'): raise SafetyError('Unexpected source mode')
            git.git(root,'update-index','--add','--cacheinfo',mode+','+blob+','+n,env=env)
        tree=git.txt(root,'write-tree',env=env); new=git.git(root,'commit-tree',tree,'-p',PRIOR,data=b'Implement native unattended ProjectShell setup and managed uninstall\n').decode('ascii').strip()
        if set(git.txt(root,'diff-tree','--no-commit-id','--name-only','-r',PRIOR,new).splitlines())!=CHANGES or any(exact.raw(root,'show',new+':'+n)!=b for n,b in edits.items()): raise SafetyError('Commit verification failed')
        if plan(root,record)!=review: raise SafetyError('Main drift')
        branch='dbp-native-'+BASE[:10]+'-'+os.urandom(4).hex(); git.git(root,'update-ref','refs/heads/'+branch,new,'0'*40)
    result={'repository':meta.REPO,'base':BASE,'parent':PRIOR,'commit':new,'branch':branch,'files':sorted(CHANGES),'hashes':review['hashes'],'source_scans':report,'local_build_hashes':artifacts,'native_runtime_tested':False,'release_ready':False,'remote_mutations':False}
    result['record']=v.save('du05int5-native-commit',result);return result


# R1 is a fast-forward child of the exact failed INT5 commit, on the same branch.
from . import safety_v17 as original
FAILED='75c7d17d71bcc445265d96d5631930e3290e2676'
BRANCH='dbp-native-0c38bd8433-e26588ee'
REPAIR_FILES={ip.FILE,BUILDER,TEST}
DIAG=r"""
function Write-CINativeDiagnostic($Failure) {
    if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_TEMP) {
        try {
            $folder = [IO.Path]::GetFullPath($env:LOCALAPPDATA)
            $runner = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\') + '\'
            if ($folder.StartsWith($runner,[StringComparison]::OrdinalIgnoreCase)) {
                $log = Join-Path $folder 'ProjectShell-Native-Diagnostics.txt'
                [IO.File]::AppendAllText($log, ($Failure.ToString() + [Environment]::NewLine + $Failure.ScriptStackTrace + [Environment]::NewLine))
            }
        } catch { }
    }
}
"""
def repair_edits(root):
    result={}
    for name in REPAIR_FILES:
        raw=exact.raw(root,'show',FAILED+':'+name); t=raw.decode('utf8').replace('\r\n','\n')
        if name==ip.FILE:
            t=replace_once(t,"$ErrorActionPreference = 'Stop'\nif ($Unattended", "$ErrorActionPreference = 'Stop'\n"+DIAG+"\ntrap { Write-CINativeDiagnostic $_; break }\nif ($Unattended")
            t=replace_once(t,"$ErrorActionPreference = 'Stop'\n$root = ","$ErrorActionPreference = 'Stop'\n"+DIAG+"\ntrap { Write-CINativeDiagnostic $_; break }\n$root = ")
            for indent in ('            ','        '):
                # Both managed-install and embedded uninstall ancestor checks.
                anchor=indent+"$parent = Split-Path -Path $current -Parent\n"+indent+"if ($parent -eq $current) { break }\n"+indent+"$current = $parent"
                repl=indent+"$parent = [IO.Directory]::GetParent($current)\n"+indent+"if ($null -eq $parent) { break }\n"+indent+"$current = $parent.FullName"
                t=replace_once(t,anchor,repl)
            t=replace_once(t,"    New-Item -Path $managedKey -Force | Out-Null", "    $registryParent = Split-Path -Path $managedKey -Parent\n    if (-not (Test-Path -LiteralPath $registryParent)) { New-Item -Path $registryParent -ErrorAction Stop | Out-Null }\n    if (-not (Test-Path -LiteralPath $managedKey)) { New-Item -Path $managedKey -ErrorAction Stop | Out-Null }")
        elif name==BUILDER:
            t=replace_once(t,"$ErrorActionPreference = 'Stop'\n$bundle", "$ErrorActionPreference = 'Stop'\n"+DIAG+"\n$bundle")
            t=replace_once(t,"catch {\n    Write-Host ('PROJECTSHELL ERROR:","catch {\n    Write-CINativeDiagnostic $_\n    Write-Host ('PROJECTSHELL ERROR:")
            ast.parse(t)
        else:
            t=replace_once(t,"    $si = New-Object Diagnostics.ProcessStartInfo", "    Write-Host ('Native test: ' + [IO.Path]::GetFileName($File) + ' ' + $Arguments)\n    $si = New-Object Diagnostics.ProcessStartInfo")
            t=replace_once(t,"        if ($p.ExitCode -ne $Expected) { throw ('Unexpected exit: '+$p.ExitCode+' from '+$File) }", "        if ($p.ExitCode -ne $Expected) {\n            $diagnostic = Join-Path $data 'ProjectShell-Native-Diagnostics.txt'\n            if (Test-Path -LiteralPath $diagnostic -PathType Leaf) { Get-Content -LiteralPath $diagnostic | Write-Host }\n            throw ('Unexpected exit: '+$p.ExitCode+' from '+$File+' args '+$Arguments)\n        }")
            t=replace_once(t,"    $launchers = @(", "    $tokens = $null; $parseErrors = $null\n    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $package 'Install-ProjectShell.ps1'),[ref]$tokens,[ref]$parseErrors)\n    if ($parseErrors.Count) { throw ($parseErrors | Out-String) }\n    $launchers = @(")
        result[name]=(t.replace('\n','\r\n') if b'\r\n' in raw else t).encode('utf8')
    return result

def original_contents(root):
    if git.txt(root,'rev-list','--parents','-n','1',FAILED).split()!=[FAILED,PRIOR] or git.txt(root,'rev-list','--parents','-n','1',PRIOR).split()!=[PRIOR,BASE]: raise SafetyError('Original source ancestry mismatch')
    edits=original.source_edits(root,PRIOR)
    if set(git.txt(root,'diff-tree','--no-commit-id','--name-only','-r',PRIOR,FAILED).splitlines())!=CHANGES or any(exact.raw(root,'show',FAILED+':'+n)!=data for n,data in edits.items()): raise SafetyError('Original native commit changed')
    return edits

def repair_plan(root,record):
    p=original.reviewed(root,record)
    if p['commit']!=FAILED or p['branch']!=BRANCH or not original.remote(root,p) or ci.pull_requests(p) is not None: raise SafetyError('Expected failed branch with no PR')
    c=ci.ci(p); matches=[x for x in c['workflows'] if x['workflow']=='installer-build.yml']
    if len(matches)!=1 or not matches[0]['run'] or matches[0]['run']['conclusion']!='failure': raise SafetyError('Expected failed installer CI')
    changes=repair_edits(root)
    return {'base':BASE,'parent':FAILED,'branch':BRANCH,'hashes':{n:hashlib.sha256(x).hexdigest() for n,x in changes.items()},'files':sorted(changes),'release_ready':False}

def repair_commit(root,record,p,approval):
    if approval!='BUILD AND COMMIT NATIVE REPAIR': raise SafetyError('Explicit repair approval required')
    if repair_plan(root,record)!=p: raise SafetyError('Repair plan drift')
    edits=repair_edits(root)
    with tempfile.TemporaryDirectory(prefix='DBP-NativeRepair-') as td:
        tmp=Path(td); src=tmp/'src'; exact.extract(root,FAILED,src)
        for n,data in edits.items(): (src/n).write_bytes(data)
        report=scans(src); before=v.inventory(src); work=tmp/'build';work.mkdir(); artifacts=build_native(src,work)
        if v.inventory(src)!=before or repair_plan(root,record)!=p: raise SafetyError('Repair source drift')
        env=dict(os.environ,GIT_INDEX_FILE=str(tmp/'index'));git.git(root,'read-tree',FAILED,env=env)
        for n,data in edits.items():
            blob=git.git(root,'hash-object','-w','--stdin',data=data).decode('ascii').strip();mode=git.txt(root,'ls-tree',FAILED,'--',n).split()[0]
            if mode not in ('100644','100755'): raise SafetyError('Unexpected mode')
            git.git(root,'update-index','--add','--cacheinfo',mode+','+blob+','+n,env=env)
        tree=git.txt(root,'write-tree',env=env); head=git.git(root,'commit-tree',tree,'-p',FAILED,data=b'Repair managed installer path handling and capture CI diagnostics\n').decode('ascii').strip()
        if set(git.txt(root,'diff-tree','--no-commit-id','--name-only','-r',FAILED,head).splitlines())!=REPAIR_FILES or any(exact.raw(root,'show',head+':'+n)!=data for n,data in edits.items()): raise SafetyError('Repair commit verification failed')
        if repair_plan(root,record)!=p: raise SafetyError('Repair plan drift')
        git.git(root,'update-ref','refs/heads/'+BRANCH,head,FAILED)
    result={**p,'repository':meta.REPO,'commit':head,'source_scans':report,'local_build_hashes':artifacts,'remote_mutations':False};result['record']=v.save('du05int5r1-native-commit',result);return result

def local_branch(root,record):
    ci.check_env();root=v.root_path(root)
    if Path(git.txt(root,'rev-parse','--show-toplevel')).resolve()!=root.resolve(): raise SafetyError('Exact repository required')
    r=receipts.receipt(record,'du05int5r1-native-commit');head=r.get('commit','')
    if r.get('base')!=BASE or r.get('parent')!=FAILED or r.get('branch')!=BRANCH or r.get('repository')!=meta.REPO or not re.fullmatch('[0-9a-f]{40}',head): raise SafetyError('Repair identity mismatch')
    if git.txt(root,'rev-parse','--verify','refs/heads/'+BRANCH)!=head or git.txt(root,'rev-list','--parents','-n','1',head).split()!=[head,FAILED]: raise SafetyError('Repair branch drift')
    original_contents(root); edits=repair_edits(root)
    if set(git.txt(root,'diff-tree','--no-commit-id','--name-only','-r',FAILED,head).splitlines())!=REPAIR_FILES or any(exact.raw(root,'show',head+':'+n)!=data for n,data in edits.items()) or r.get('hashes')!={n:hashlib.sha256(data).hexdigest() for n,data in edits.items()}: raise SafetyError('Repair content mismatch')
    if {x for x in v.tracked_tree(root,head) if x.startswith('.github/workflows/')}!={'.github/workflows/'+x for x in ci.INVENTORY}: raise SafetyError('Workflow inventory changed')
    return {'branch':BRANCH,'commit':head,'base':BASE,'files':sorted(CHANGES),'diff':git.txt(root,'diff','--no-ext-diff','--no-textconv',BASE,head),'release_ready':False}

def reviewed(root,record):
    root,base=git.root_check(root)
    if base!=BASE: raise SafetyError('Current main differs from reviewed base')
    return local_branch(root,record)

def remote(root,review):
    ref='refs/heads/'+review['branch']; rows=git.txt(root,'ls-remote','origin',ref).split()
    if rows and rows!=[review['commit'],ref]: raise SafetyError('Remote review branch mismatch')
    return bool(rows)

def push(root,record,review,approval):
    if approval!='PUSH REVIEWED NATIVE REPAIR': raise SafetyError('Explicit repair push approval required')
    if reviewed(root,record)!=review: raise SafetyError('Review changed')
    ref='refs/heads/'+BRANCH
    def actual(): return git.txt(root,'ls-remote','origin',ref).split()
    if actual()==[review['commit'],ref]: return {'status':'already verified','commit':review['commit'],'branch':BRANCH,'release_ready':False}
    if actual()!=[FAILED,ref] or ci.pull_requests({'branch':BRANCH,'commit':FAILED,'base':BASE}) is not None: raise SafetyError('Original remote branch drift or existing PR')
    with tempfile.TemporaryDirectory(prefix='dbp-native-repair-push-') as td:
        src=Path(td)/'source';exact.extract(root,review['commit'],src);scans(src)
        if reviewed(root,record)!=review or actual()!=[FAILED,ref]: raise SafetyError('Repair drift')
        rec={'branch':BRANCH,'commit':review['commit'],'status':'attempting','release_ready':False};v.save('du05int5r1-push',rec)
        # Normal fast-forward only; no force or tag writes.
        git.git(root,'push','--no-follow-tags','--no-mirror','origin',review['commit']+':'+ref)
        if not remote(root,review): raise SafetyError('Push readback missing')
    rec['status']='verified';rec['record']=v.save('du05int5r1-push',rec);return rec

def status(root,record):
    p=reviewed(root,record)
    if not remote(root,p): raise SafetyError('Push reviewed branch first')
    result=ci.ci(p); return {'source':{k:x for k,x in p.items() if k!='diff'},'ci':result,'native_ci':native_ci(result),'existing_pr':ci.pull_requests(p),'release_ready':False}

def draft(root,record,review,approval):
    if approval!='CREATE REVIEWED NATIVE DRAFT PR': raise SafetyError('Explicit draft PR approval required')
    if status(root,record)!=review or not review['ci']['passed'] or not review['native_ci']['passed'] or review['existing_pr'] is not None: raise SafetyError('Successful exact CI and no existing PR required')
    p=review['source'];v.save('du05int5-pr',{'status':'attempting','source':p})
    row=json.loads(meta.gh(['api','repos/'+meta.REPO+'/pulls','--method','POST','-f','head='+p['branch'],'-f','base=main','-f','title=Native unattended ProjectShell installation and managed uninstall','-f','body=Reviewed source branch with dedicated Windows native installer CI. No production release or package publication authorized.','-F','draft=true']))
    actual=ci.pr_identity(row,p)
    if actual['state']!='open' or actual['draft'] is not True or ci.pull_requests(p)!=actual: raise SafetyError('PR verification failed; inspect before retry')
    result={'status':'verified','pull_request':actual,'release_ready':False};result['record']=v.save('du05int5-pr',result);return result

def native_ci(checks):
    """Check the exact job step, not merely a successful workflow label."""
    if not checks.get('passed'): return {'passed':False,'reason':'Exact workflow set not successful'}
    matches=[x['run'] for x in checks['workflows'] if x['workflow']=='installer-build.yml' and x['passed']]
    if len(matches)!=1: raise SafetyError('Expected one successful installer run')
    run=matches[0]; run_id=run['databaseId']
    if type(run_id) is not int or run_id<=0 or run['headSha']!=checks['commit']: raise SafetyError('Installer run identity mismatch')
    j=life.api('actions/runs/'+str(run_id)+'/jobs?filter=latest&per_page=100')
    rows=j['jobs']
    if j['total_count']!=len(rows): raise SafetyError('Incomplete job inventory')
    matches=[x for x in rows if x.get('name')=='verify-windows-release-zip']
    if len(matches)!=1: raise SafetyError('Native test job missing or ambiguous')
    job=matches[0]
    steps=[x for x in job.get('steps',[]) if x.get('name')=='Test native unattended installation and registered uninstall']
    if job.get('head_sha')!=checks['commit'] or job.get('run_id')!=run_id or len(steps)!=1: raise SafetyError('Native test step identity mismatch')
    passed=job.get('status')=='completed' and job.get('conclusion')=='success' and steps[0].get('status')=='completed' and steps[0].get('conclusion')=='success'
    return {'passed':passed,'run_id':run_id,'job_id':job['id'],'step':steps[0],'source_sha':checks['commit'],'note':'GitHub-hosted Windows CI test; does not establish signing or full safety acceptance.'}


def merge_plan(root,record):
    p=status(root,record); pr=p['existing_pr']
    if not p['ci']['passed'] or not p['native_ci']['passed'] or pr is None or pr['state']!='open': raise SafetyError('Exact successful native CI and open PR required')
    row=json.loads(meta.gh(['pr','view',str(pr['number']),'--repo',meta.REPO,'--json','number,state,isDraft,headRefOid,baseRefOid,mergeable,mergeStateStatus,reviewDecision,statusCheckRollup,url']))
    if row['headRefOid']!=p['source']['commit'] or row['baseRefOid']!=BASE or row['number']!=pr['number'] or row['state']!='OPEN' or row['isDraft']!=pr['draft']: raise SafetyError('PR changed')
    if not life.checks(row['statusCheckRollup']) or row['mergeable']!='MERGEABLE' or row.get('reviewDecision') in ('CHANGES_REQUESTED','REVIEW_REQUIRED'): raise SafetyError('PR checks, mergeability or review incomplete')
    p['github_status']=row; return p


def mark_ready(root,record,p,approval):
    pr=p['existing_pr']; n=pr['number']
    if approval!='MARK NATIVE PR '+str(n)+' READY': raise SafetyError('Explicit PR ready approval required')
    if merge_plan(root,record)!=p or pr['draft'] is not True: raise SafetyError('Plan changed or not draft')
    v.save('du05int5-ready',{'status':'attempting','pr':n,'head':p['source']['commit']})
    meta.gh(['pr','ready',str(n),'--repo',meta.REPO])
    actual=ci.pull_requests(p['source'])
    if actual is None or actual['number']!=n or actual['draft'] or actual['state']!='open': raise SafetyError('Ready readback mismatch')
    r={'status':'verified','pull_request':actual,'release_ready':False};r['record']=v.save('du05int5-ready',r);return r


def merge(root,record,p,approval):
    pr=p['existing_pr']; n=pr['number']; head=p['source']['commit']
    if approval!='MERGE REVIEWED NATIVE PR '+str(n): raise SafetyError('Explicit merge approval required')
    if merge_plan(root,record)!=p or pr['draft'] or p['github_status']['mergeStateStatus']!='CLEAN': raise SafetyError('PR must be ready and clean')
    if git.txt(root,'ls-remote','origin','refs/heads/main').split()!=[BASE,'refs/heads/main']: raise SafetyError('Remote base drift')
    v.save('du05int5-merge',{'status':'attempting','pr':n,'base':BASE,'head':head})
    row=json.loads(meta.gh(['api','repos/'+meta.REPO+'/pulls/'+str(n)+'/merge','--method','PUT','-f','sha='+head,'-f','merge_method=merge']))
    sha=row.get('sha','')
    if row.get('merged') is not True or not re.fullmatch('[0-9a-f]{40}',sha): raise SafetyError('Merge unconfirmed; inspect before retry')
    r={'status':'remote_merge_reported','pr':n,'base':BASE,'head':head,'sha':sha,'release_ready':False};r['record']=v.save('du05int5-merge',r);return r


def merged(root,record):
    p=local_branch(root,record); root=v.root_path(root); a=v2.audit(root,True)
    if a['repository'].lower()!=meta.REPO.lower() or a['dirty'] or a.get('remote_default')!='refs/heads/main' or git.txt(root,'symbolic-ref','--short','HEAD')!='main': raise SafetyError('Clean ProjectShell main required')
    # Read merged PR by the exact locally reviewed head branch; no requirement that branch still exists remotely.
    from urllib.parse import urlencode
    query=urlencode({'state':'closed','head':meta.REPO.split('/')[0]+':'+p['branch'],'base':'main','per_page':100})
    rows=life.api('pulls?'+query)
    if not isinstance(rows,list) or len(rows)!=1: raise SafetyError('Expected one closed PR for this branch')
    row=life.api('pulls/'+str(rows[0]['number'])); sha=row.get('merge_commit_sha','')
    if row.get('merged') is not True or row['head']['ref']!=p['branch'] or row['head']['sha']!=p['commit'] or row['head']['repo']['full_name'].lower()!=meta.REPO.lower() or row['base']['ref']!='main' or row['base']['repo']['full_name'].lower()!=meta.REPO.lower() or not re.fullmatch('[0-9a-f]{40}',sha) or a['remote_head']!=sha: raise SafetyError('Merged PR must be exact remote main')
    if a['head'] not in (BASE,sha): raise SafetyError('Unexpected local main')
    return root,p,a,sha


def verify_merged_tree(root,p,sha):
    if git.txt(root,'rev-list','--parents','-n','1',sha).split()!=[sha,BASE,p['commit']]: raise SafetyError('Unexpected merge parents')
    if git.txt(root,'rev-parse',sha+'^{tree}')!=git.txt(root,'rev-parse',p['commit']+'^{tree}') or set(git.txt(root,'diff','--name-only',BASE,sha).splitlines())!=CHANGES: raise SafetyError('Unexpected merged tree')


def sync(root,record,approval):
    if approval!='SYNC REVIEWED NATIVE MAIN': raise SafetyError('Explicit synchronization approval required')
    root,p,a,sha=merged(root,record)
    git.git(root,'fetch','--no-tags','origin','refs/heads/main')
    verify_merged_tree(root,p,sha)
    if merged(root,record)[2:]!=(a,sha):
        # Audit relationship metadata can change after fetch, so compare identity fields only.
        _,_,fresh,new=merged(root,record)
        if fresh['head']!=a['head'] or new!=sha: raise SafetyError('Source changed during fetch')
    if a['head']!=sha: git.git(root,'-c','core.hooksPath='+os.devnull,'merge','--ff-only',sha)
    _,_,fresh,new=merged(root,record)
    if fresh['head']!=sha or new!=sha: raise SafetyError('Synchronization readback mismatch')
    verify_merged_tree(root,p,sha)
    r={'status':'verified','source_sha':sha,'release_ready':False};r['record']=v.save('du05int5-sync',r);return r


def current(root,record):
    root,p,a,sha=merged(root,record)
    if a['head']!=sha: raise SafetyError('Synchronize reviewed main first')
    verify_merged_tree(root,p,sha)
    checks=ci.ci({'branch':'main','commit':sha}); native=native_ci(checks)
    if not checks['passed'] or not native['passed']: raise SafetyError('Exact main native CI required')
    return root,sha,checks,native


def inventory(root,record):
    _,sha,checks,native=current(root,record)
    run=next(x['run'] for x in checks['workflows'] if x['workflow']=='installer-build.yml')
    data=life.api('actions/runs/'+str(run['databaseId'])+'/artifacts?per_page=100')
    if data['total_count']!=len(data['artifacts']): raise SafetyError('Incomplete CI artifact inventory')
    return {'source_sha':sha,'bundle':evidence.select_bundle(checks,data['artifacts']),'native_ci':native,'release_ready':False}


def retrieve(root,record,parent,plan,approval):
    if approval!='RETRIEVE NATIVE MAIN CI ARTIFACTS': raise SafetyError('Explicit retrieval approval required')
    if inventory(root,record)!=plan: raise SafetyError('CI inventory changed')
    out=evidence.destination(parent,'ProjectShell-Native-CI'); env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat');env.pop('GH_REPO',None)
    r=v.run('gh',['api','repos/'+meta.REPO+'/actions/artifacts/'+str(plan['bundle']['artifact_id'])+'/zip','--method','GET'],timeout=180,env=env)
    if r.returncode: raise SafetyError('CI retrieval failed')
    hashes=evidence.unpack(r.stdout,out); attest=[]
    for name in (evidence.ZIP,evidence.EXE):
        a=v.verify_attestation(out/name,root,meta.REPO,'installer-build.yml')
        if a['source_sha']!=plan['source_sha'] or a['sha256']!=hashes[name] or a['attestation_verified'] is not True: raise SafetyError('Attestation mismatch')
        attest.append(a)
    if inventory(root,record)!=plan: raise SafetyError('CI changed; evidence retained only')
    result={'repository':meta.REPO,'source_sha':plan['source_sha'],'folder':str(out),'hashes':hashes,'attestations':attest,'native_ci':plan['native_ci'],'release_ready':False};result['record']=v.save('du05int5-ci-evidence',result);return result


def verified_assets(root,record,assets):
    _,sha,_,native=current(root,record); r=receipts.receipt(assets,'du05int5-ci-evidence')
    if r.get('source_sha')!=sha or r.get('repository')!=meta.REPO or r.get('native_ci')!=native: raise SafetyError('Stale artifact or CI evidence')
    folder=v.root_path(r['folder']); hashes=r['hashes']
    if set(hashes)!={evidence.ZIP,evidence.EXE} or {f.name for f in folder.iterdir()}!=evidence.NAMES: raise SafetyError('Artifact inventory mismatch')
    for n in (evidence.ZIP,evidence.EXE):
        f=paths.regular(folder/n)
        if digest(f)!=hashes[n]: raise SafetyError('CI artifact changed')
        a=v.verify_attestation(f,root,meta.REPO,'installer-build.yml')
        if a['source_sha']!=sha or a['sha256']!=hashes[n] or a['attestation_verified'] is not True: raise SafetyError('Attestation invalid')
    expected=''.join(hashes[n]+'  '+n+'\n' for n in (evidence.EXE,evidence.ZIP)).encode('ascii')
    if (folder/'SHA256SUMS.txt').read_bytes()!=expected: raise SafetyError('Checksum file mismatch')
    return r


def manifest_draft(root,record,assets,parent,identifier,approval):
    if approval!='PREPARE TESTED WINGET DRAFT': raise SafetyError('Explicit manifest approval required')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9][A-Za-z0-9-]*)+',identifier): raise SafetyError('Invalid package identifier')
    r=verified_assets(root,record,assets)
    out=evidence.destination(parent,'DBP-WinGet-DRAFT');out.mkdir(exist_ok=False); f=out/(identifier+'.yaml')
    q=json.dumps
    body='\n'.join(['# LOCAL DRAFT - release URL and identifier still require verification','PackageIdentifier: '+q(identifier),'PackageVersion: 1.2.0','PackageLocale: en-US','Publisher: Nathan Varner','PackageName: ProjectShell','License: Apache-2.0','ShortDescription: Accessibility-first PowerShell project manager','InstallerType: exe','Scope: user','InstallerSwitches:','  Silent: '+q(FLAGS[0]),'  SilentWithProgress: '+q(FLAGS[1]),'Installers:','- Architecture: x64','  InstallerUrl: '+q(winget.URL),'  InstallerSha256: '+r['hashes'][evidence.EXE].upper(),'ManifestType: singleton','ManifestVersion: 1.6.0',''])
    f.write_text(body,encoding='utf8'); result={'source_sha':r['source_sha'],'manifest':str(f),'manifest_sha256':digest(f),'installer_sha256':r['hashes'][evidence.EXE],'native_ci':r['native_ci'],'classification':'CI-tested switches; local draft, URL and identifier not verified','release_ready':False,'submission_ready':False};result['record']=v.save('du05int5-winget',result);return result

def menu():
    while True:
        print('\nDBP DU05INT5R1 | native installer repair and reviewed CI | publication locked\n1. Previous lifecycle menus\n2. Build and commit native repair\n3. Review and push native repair\n4. Verify branch CI and PR status\n5. Create reviewed draft PR (after CI passes)\n6. Inspect PR merge readiness\n7. Mark reviewed PR ready\n8. Merge reviewed PR\n9. Synchronize reviewed main\n10. Retrieve and verify exact new main CI artifacts\n11. Generate WinGet draft with CI-tested switches\n12. Validate local WinGet manifest\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='1':old.menu();continue
            if n not in tuple(str(x) for x in range(2,13)):continue
            root=profile.load_profile()
            if n=='2':
                record=receipts.choose(sorted(str(x) for x in v.state().glob('du05int5-native-commit-*.json')),'Original native commit');p=repair_plan(root,record);print(json.dumps(p,indent=2));result=repair_commit(root,record,p,input('Type BUILD AND COMMIT NATIVE REPAIR: ').strip())
            elif n=='12':result=winget.validate(input('Manifest path: ').strip().strip('"'),input('Type VALIDATE LOCAL MANIFEST: ').strip())
            else:
                record=receipts.choose(sorted(str(x) for x in v.state().glob('du05int5r1-native-commit-*.json')),'Repair commit')
                if n=='3':
                    p=reviewed(root,record);print(json.dumps(p,indent=2));print('Push may execute the reviewed native install/uninstall test on disposable GitHub-hosted Windows CI. No main merge or publication.');result=push(root,record,p,input('Type PUSH REVIEWED NATIVE REPAIR: ').strip())
                elif n=='4':result=status(root,record)
                elif n=='5':
                    p=status(root,record);print(json.dumps(p,indent=2));result=draft(root,record,p,input('Type CREATE REVIEWED NATIVE DRAFT PR: ').strip())
                elif n in ('6','7','8'):
                    p=merge_plan(root,record);print(json.dumps(p,indent=2));num=p['existing_pr']['number']
                    if n=='6':continue
                    if n=='7':result=mark_ready(root,record,p,input('Type MARK NATIVE PR '+str(num)+' READY: ').strip())
                    else:
                        print('GitHub merge atomically pins the reviewed head, not the base. Unexpected post-merge tree blocks downstream operations.');result=merge(root,record,p,input('Type MERGE REVIEWED NATIVE PR '+str(num)+': ').strip())
                elif n=='9':result=sync(root,record,input('Type SYNC REVIEWED NATIVE MAIN: ').strip())
                elif n=='10':
                    p=inventory(root,record);print(json.dumps(p,indent=2));parent=input('Existing output parent [Downloads]: ').strip() or str(Path.home()/'Downloads');result=retrieve(root,record,parent,p,input('Type RETRIEVE NATIVE MAIN CI ARTIFACTS: ').strip())
                elif n=='11':
                    a=receipts.choose(sorted(str(x) for x in v.state().glob('du05int5-ci-evidence-*.json')),'Native CI evidence');parent=input('Existing manifest parent [Downloads]: ').strip() or str(Path.home()/'Downloads');identifier=input('Proposed package identifier: ').strip();result=manifest_draft(root,record,a,parent,identifier,input('Type PREPARE TESTED WINGET DRAFT: ').strip())
            print(json.dumps(result,indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
