"""Test and commit the exact unattended script proposal, without modifying main or publishing."""
import hashlib, json, os, subprocess, tempfile, zipfile
from pathlib import Path
from . import installer_proposal as ip, safety_v15 as previous, safety_v14 as stage, safety_v13 as profile, safety_v11 as receipts, safety_v9 as life, safety_v7 as git, safety_v4_bc3b as exact, safety_v3 as v, safety_v5 as p
from .distribution_safety import SafetyError, digest, linked

MESSAGE='Add unattended ProjectShell script installation mode'

def proposal_bytes(root, record):
    root, sha, _ = life.source(root)
    r=receipts.receipt(record,'du05int3-installer-proposal')
    if sha!=ip.BASE or r.get('source_sha')!=sha or r.get('original_blob')!=ip.BLOB: raise SafetyError('Proposal revision mismatch')
    raw=exact.raw(root,'show',sha+':'+ip.FILE)
    if hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=ip.BLOB: raise SafetyError('Original blob mismatch')
    normalized=raw.decode('utf8').replace('\r\n','\n')
    new=ip.edit(normalized)
    data=(new.replace('\n','\r\n') if b'\r\n' in raw else new).encode('utf8')
    folder=v.root_path(r['folder']); f=p.regular(folder/ip.FILE); diff=p.regular(folder/'installer-review.diff')
    if f.read_bytes()!=data or digest(f)!=r['proposed_sha256'] or digest(diff)!=r['diff_sha256']: raise SafetyError('Proposal changed')
    return sha,data

def validate_install(package, installed, appdata, marker):
    names=('ProjectShell.ps1','ProjectShell.Workspaces.ps1','ProjectShell.Catalogue.ps1','ProjectShell.Migration.ps1','Install-ProjectShell.ps1','Install-ProjectShell.exe','Diagnose-Launch.ps1')
    for n in names:
        if digest(p.regular(installed/n))!=digest(p.regular(package/n)): raise SafetyError('Installed file mismatch: '+n)
    for n in ('Project Shell Manager.lnk','Project Shell Manager (Administrator).lnk'):
        b=p.regular(installed/n).read_bytes()
        if len(b)<76 or int.from_bytes(b[:4],'little')!=76 or int.from_bytes(b[20:24],'little')&0x2000: raise SafetyError('Invalid shortcut: '+n)
    if p.regular(appdata/'ProjectShell/profiles.json').read_bytes()!=marker: raise SafetyError('Profile preservation failed')
    if p.readjson(appdata/'ProjectShell/settings.json').get('NormalEngine')!='WindowsPowerShell': raise SafetyError('Engine setting mismatch')

def run_test(root, record, staged, approval):
    if approval!='TEST REVIEWED UNATTENDED SCRIPT': raise SafetyError('Explicit runtime approval required')
    if os.name!='nt': raise SafetyError('Windows required')
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin(): raise SafetyError('Standard user required')
    sha,data=proposal_bytes(root,record); r=stage.staged(root,staged)
    if r['source_sha']!=sha: raise SafetyError('Stage revision mismatch')
    archive=p.regular(Path(r['folder'])/'ProjectShell-v1.2.0-Windows-x64.zip')
    if digest(archive)!=r['hashes'][archive.name]: raise SafetyError('ZIP changed')
    # This is a redirected-data smoke test, not an OS security sandbox. No native launcher executed.
    with tempfile.TemporaryDirectory(prefix='DBP-InstallerSmoke-') as td:
        base=Path(td); package=base/'Package'; package.mkdir(); installed=base/'Installed'; appdata=base/'LocalAppData'; (appdata/'ProjectShell').mkdir(parents=True)
        marker=b'{"Profiles":[{"Terminal":"WindowsTerminal","Id":"dbp-smoke"}]}'
        (appdata/'ProjectShell/profiles.json').write_bytes(marker)
        with zipfile.ZipFile(archive) as z:
            if len(z.infolist())!=len(exact.ZIP_FILES) or set(z.namelist())!=set(exact.ZIP_FILES): raise SafetyError('Unexpected ZIP inventory')
            for name in exact.ZIP_FILES:
                i=z.getinfo(name)
                if i.file_size>16*1024**2: raise SafetyError('ZIP member too large')
                (package/name).write_bytes(z.read(i))
        original=exact.raw(root,'show',sha+':'+ip.FILE); packed=(package/ip.FILE).read_bytes()
        if packed not in (original,original.replace(b'\r\n',b'\n').replace(b'\n',b'\r\n')): raise SafetyError('ZIP installer blob mismatch')
        (package/ip.FILE).write_bytes(data)
        shell=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
        if not shell.is_file(): raise SafetyError('Windows PowerShell unavailable')
        env=dict(os.environ,LOCALAPPDATA=str(appdata))
        # -NonInteractive and closed stdin ensure an accidental prompt fails rather than hangs.
        for _ in range(2):
            proc=subprocess.run([str(shell),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(package/ip.FILE),'-Unattended','-InstallRoot',str(installed)],cwd=package,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
            if proc.returncode or b'Project Shell updated successfully' not in proc.stdout: raise SafetyError('Unattended script failed: exit '+str(proc.returncode)+'; '+proc.stderr.decode('utf8',errors='replace')[-1000:])
            validate_install(package,installed,appdata,marker)
    if life.source(root)[1]!=sha: raise SafetyError('Source changed')
    result={'source_sha':sha,'proposal_sha256':hashlib.sha256(data).hexdigest(),'stage_sha256':r['hashes'][archive.name],'script_install_passed':True,'script_reinstall_passed':True,'profiles_preserved':True,'native_exe_tested':False,'uninstall_tested':False,'isolation':'redirected local data; not OS sandbox','remote_mutations':False,'release_ready':False}
    result['record']=v.save('du05int4-script-test',result); return result

def commit_proposal(root, record, staged, approval):
    if approval!='TEST AND COMMIT REVIEWED INSTALLER': raise SafetyError('Explicit local commit approval required')
    sha,data=proposal_bytes(root,record)
    evidence=run_test(root,record,staged,'TEST REVIEWED UNATTENDED SCRIPT')
    if evidence['proposal_sha256']!=hashlib.sha256(data).hexdigest(): raise SafetyError('Runtime evidence mismatch')
    with tempfile.TemporaryDirectory(prefix='DBP-InstallerCommit-') as td:
        tmp=Path(td); src=tmp/'source'; exact.extract(root,sha,src); (src/ip.FILE).write_bytes(data)
        before=v.inventory(src); local=v.local_scan(src); scans=v.scanners(src)
        if local['findings'] or any(scans['tools'].get(n,{}).get('exit')!=0 for n in ('gitleaks','trivy','syft','MpCmdRun')) or v.inventory(src)!=before: raise SafetyError('Source scans failed or source changed')
        if life.source(root)[1]!=sha: raise SafetyError('Source changed')
        env=dict(os.environ,GIT_INDEX_FILE=str(tmp/'index'))
        git.git(root,'read-tree',sha,env=env)
        blob=git.git(root,'hash-object','-w','--stdin',data=data).decode('ascii').strip()
        mode=git.txt(root,'ls-tree',sha,'--',ip.FILE).split()[0]
        if mode not in ('100644','100755'): raise SafetyError('Unexpected file mode')
        git.git(root,'update-index','--cacheinfo',mode+','+blob+','+ip.FILE,env=env)
        tree=git.txt(root,'write-tree',env=env)
        new=git.git(root,'commit-tree',tree,'-p',sha,data=(MESSAGE+'\n').encode()).decode('ascii').strip()
        if git.txt(root,'diff-tree','--no-commit-id','--name-only','-r',sha,new)!=ip.FILE or exact.raw(root,'show',new+':'+ip.FILE)!=data: raise SafetyError('Commit verification failed')
        if life.source(root)[1]!=sha: raise SafetyError('Source drift')
        branch='dbp-installer-'+sha[:10]+'-'+os.urandom(4).hex()
        git.git(root,'update-ref','refs/heads/'+branch,new,'0'*40)
    result={'base':sha,'commit':new,'branch':branch,'files':[ip.FILE],'runtime_evidence':evidence,'source_scans':scans,'remote_mutations':False,'release_ready':False}
    result['record']=v.save('du05int4-installer-commit',result); return result

def menu():
    while True:
        print('\nDBP DU05INT4 | installer implementation | publication locked\n1. Previous lifecycle menus\n2. Test unattended script and commit to local review branch\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0': return
            if n=='1': previous.menu(); continue
            if n=='2':
                root=profile.load_profile(); r=receipts.choose(sorted(str(x) for x in v.state().glob('du05int3-installer-proposal-*.json')),'Installer proposal'); s=receipts.choose(stage.stage_records(root),'Stage')
                proposal_bytes(root,r); print('Runs exact proposed PowerShell script twice in a temporary folder with redirected LOCALAPPDATA; not an OS sandbox. No native EXE or uninstall. Creates one local branch only if tests and scanners pass.')
                print(json.dumps(commit_proposal(root,r,s,input('Type TEST AND COMMIT REVIEWED INSTALLER: ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile) as e: print('Blocked:',e)
