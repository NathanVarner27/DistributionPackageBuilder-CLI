"""DU04 exact-object staging and ProjectShell development build adapter. No publishing."""
import os, re, json, sys, shutil, subprocess, tempfile, hashlib, zipfile
from pathlib import Path, PurePosixPath
from . import safety_v3 as v, safety_v2 as v2
from .distribution_safety import SafetyError, linked, digest
REV='725731c48d1265e7623ad64310a07135de999916'
REPO='NathanVarner27/ProjectShell'
ZIP_FILES=('Install-ProjectShell.exe','Install-ProjectShell.ps1','ProjectShell.ps1','ProjectShell.Workspaces.ps1','ProjectShell.Catalogue.ps1','ProjectShell.Migration.ps1','Diagnose-Launch.ps1','README.md','SECURITY.md','CODE_SIGNING_POLICY.md','CHANGELOG.md','LICENSE')

def safe_names(names):
    seen=set(); directories={}; fileset=set()
    for name in names:
        parts=name.split('/')
        if any(not p or p in ('.','..') or p.lower()=='.git' or re.search(r'[<>:"\\|?*\x00-\x1f]',p) or p.rstrip(' .')!=p or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?',p) for p in parts): raise SafetyError('Unsafe committed path: '+repr(name))
        v2.safe_member(name,seen)
        fileset.add(name.casefold())
        for i in range(1,len(parts)):
            original='/'.join(parts[:i]); key=original.casefold()
            if key in directories and directories[key]!=original: raise SafetyError('Case collision: '+name)
            directories[key]=original
    if fileset & directories.keys(): raise SafetyError('File/directory collision')

def raw(root,*args):
    r=v.run('git',['-C',root,*args],timeout=120)
    if r.returncode: raise SafetyError('Git object read failed: '+args[0])
    return r.stdout

def validate(root,source,head):
    expected=v.tracked_tree(source,head); safe_names(expected); actual=v.inventory(root)
    if set(expected)!=set(actual): raise SafetyError('Inventory mismatch: missing='+repr(sorted(set(expected)-set(actual))[:20])+' extra='+repr(sorted(set(actual)-set(expected))[:20]))
    for name,sha in expected.items():
        if v.git(source,'hash-object','--no-filters',str(Path(root)/name))!=sha: raise SafetyError('Committed byte mismatch: '+name)
    return actual

def extract(root,head,dest):
    tree=v.tracked_tree(root,head); safe_names(tree)
    if not tree or len(tree)>5000: raise SafetyError('Empty or oversized committed tree')
    sizes={}; total=0
    for name,sha in tree.items():
        size=int(raw(root,'cat-file','-s',sha)); total+=size
        if size>16*1024**2 or total>1024**3: raise SafetyError('Committed size limit: '+name)
        sizes[name]=size
    dest=Path(dest)
    dest.mkdir(parents=False,exist_ok=False)
    for name,sha in tree.items():
        data=raw(root,'cat-file','blob',sha)
        if len(data)!=sizes[name]: raise SafetyError('Unexpected object size: '+name)
        p=dest/name; p.parent.mkdir(parents=True,exist_ok=True)
        if any(linked(x) for x in (p,*p.parents) if x.exists()): raise SafetyError('Linked output path')
        with p.open('xb') as f: f.write(data)
    return validate(dest,root,head)

def stage(root,destination,expected_repo):
    root=v.root_path(root); a=v2.audit(root,True)
    if a['repository'].lower()!=expected_repo.lower() or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Source must be clean and match approved remote HEAD')
    top=Path(v.git(root,'rev-parse','--show-toplevel')).resolve(); dest=Path(destination).absolute()
    if dest.exists() or dest.is_relative_to(top) or top.is_relative_to(dest) or any(linked(x) for x in dest.parents if x.exists()): raise SafetyError('New non-linked destination outside source required')
    dest.parent.mkdir(parents=True,exist_ok=True)
    exact=extract(top,a['head'],dest); report=v.local_scan(dest)
    if report['findings']: raise SafetyError('Staged source findings require review; no accepted record. Folder retained: '+str(dest))
    again=v2.audit(top,True)
    if again['head']!=a['head'] or again['dirty'] or not again.get('head_matches_remote') or again['repository']!=a['repository']: raise SafetyError('Source changed during staging; no record')
    rec={'repository':a['repository'],'source_sha':a['head'],'source_repo':str(top),'stage':str(dest),'inventory':exact,'scan':report,'method':'raw-git-blob','release_ready':False}
    rec['record']=v.save('stage',rec)
    return {k:x for k,x in rec.items() if k!='inventory'}|{'inventory_files':len(exact)}

def compiler(name):
    candidates=[shutil.which(name),str(Path(os.environ.get('ProgramFiles','C:/Program Files'))/'LLVM/bin'/(name+'.exe'))]
    for p in candidates:
        if p and Path(p).is_file(): return str(Path(p).resolve())
    raise SafetyError('Missing '+name+'; review LLVM through Catalogue')

def verify_zip_inputs(path, root, installer):
    # Compare exact staged bytes independently of the upstream Git-aware verifier.
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if len(names)!=len(ZIP_FILES) or set(names)!=set(ZIP_FILES) or z.testzip() is not None:
            raise SafetyError('ZIP inventory or CRC mismatch')
        for name in ZIP_FILES:
            original=installer if name=='Install-ProjectShell.exe' else root/name
            if z.read(name)!=original.read_bytes(): raise SafetyError('ZIP staged byte mismatch: '+name)

def zip_verifier_command(root,source,zp):
    return [sys.executable,root/'tests/verify_windows_installer_package.py','--zip',zp,'--source',source]

def project_build(record,output,approval, *, revision=REV):
    if not re.fullmatch(r"[0-9a-f]{40}",revision): raise SafetyError("Invalid revision")
    if approval!='RUN REVIEWED BUILD': raise SafetyError('Explicit approval required')
    if os.name!='nt': raise SafetyError('Windows adapter requires Windows')
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin(): raise SafetyError('Use a non-administrator session')
    rec=Path(record).absolute()
    if rec.parent.resolve()!=v.state().resolve() or not rec.name.startswith('stage-') or linked(rec) or rec.stat().st_size>2*1024**2: raise SafetyError('Select a local stage record')
    data=json.loads(rec.read_text(encoding='utf8')); root=v.root_path(data['stage']); source=v.root_path(data['source_repo'])
    if data['repository'].lower()!=REPO.lower() or data['source_sha']!=revision: raise SafetyError('Adapter reviewed only for ProjectShell revision '+revision)
    a=v2.audit(source,True)
    if a['repository'].lower()!=REPO.lower() or a['head']!=revision or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Approved source changed')
    before=validate(root,source,revision)
    if before!=data['inventory'] or v.local_scan(root)['findings']: raise SafetyError('Stage changed or has findings')
    scans=v.scanners(root)
    if set(scans['tools'])!={'gitleaks','trivy','syft','MpCmdRun'} or not all(t.get('exit')==0 and t.get('status')=='completed' for t in scans['tools'].values()): raise SafetyError('Pre-build scanner incomplete')
    if validate(root,source,revision)!=before: raise SafetyError('Source changed during scanning')
    clang=compiler('clang-cl'); lld=compiler('lld-link'); make=v.resolve('makeappx'); out=Path(output).absolute()
    if out.exists() or out.is_relative_to(root) or out.is_relative_to(source) or root.is_relative_to(out) or source.is_relative_to(out) or any(linked(x) for x in out.parents if x.exists()): raise SafetyError('Choose new output outside source and stage')
    env={k:x for k,x in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP','COMSPEC','PATHEXT','PROGRAMFILES','PROGRAMFILES(X86)','LOCALAPPDATA','USERPROFILE','APPDATA','SYSTEMDRIVE','HOMEDRIVE','HOMEPATH'}}
    env['PATH']=os.pathsep.join([str(Path(v.resolve('git')).parent),str(Path(clang).parent),str(Path(lld).parent),env.get('PATH','')]); env['PYTHONDONTWRITEBYTECODE']='1'
    def call(label,args):
        print('BUILD:',label,flush=True)
        r=subprocess.run(list(map(str,args)),cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=600)
        if r.returncode: raise SafetyError(label+' failed (exit '+str(r.returncode)+'); incomplete output retained at '+str(out)+'; use a new folder for retry')
    out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='dbp-projectshell-build-') as tmp:
        work=Path(tmp)
        for lib in ('kernel32','user32'): call(lib,[lld,'/lib','/def:'+str(root/'native'/ (lib+'.def')),'/machine:x64','/out:'+str(work/(lib+'.lib'))])
        def native(src,entry,target):
            obj=work/(src+'.obj'); call(src,[clang,'--target=x86_64-pc-windows-msvc','/nologo','/O2','/GS-','/Zl','/clang:-fno-builtin','/c','/Fo'+str(obj),root/'native'/(src+'.c')]); call(entry,[lld,'/nologo','/nodefaultlib','/machine:x64','/subsystem:windows','/entry:'+entry,'/manifest:embed',"/manifestuac:level='asInvoker' uiAccess='false'",'/out:'+str(target),obj,work/'kernel32.lib',work/'user32.lib']); call('PE verification',[sys.executable,root/'scripts/check-installer-pe.py',target])
        installer=work/'Install-ProjectShell.exe'; manager=work/'ProjectShell-Manager.exe'
        native('InstallLauncher','InstallEntry',installer); native('ManagerLauncher','ManagerEntry',manager)
        zp=out/'ProjectShell-v1.2.0-Windows-x64.zip'; exe=out/'ProjectShell-v1.2.0-Windows-x64-Setup.exe'; msix=out/'ProjectShell-v1.2.0-Windows-x64-DU04-UNSIGNED.msix'
        with zipfile.ZipFile(zp,'x',zipfile.ZIP_DEFLATED) as z:
            for name in ZIP_FILES: z.write(installer if name==installer.name else root/name,name)
        verify_zip_inputs(zp,root,installer)
        if v.git(source,'rev-parse','HEAD')!=revision or validate(root,source,revision)!=before: raise SafetyError('Source changed before ZIP verification')
        call('ZIP source equivalence',zip_verifier_command(root,source,zp)); call('Standalone EXE',[sys.executable,root/'scripts/build-standalone-installer.py',zp,exe]); call('Standalone PE verification',[sys.executable,root/'scripts/check-installer-pe.py',exe])
        ms=work/'msix-stage'; call('MSIX stage',[sys.executable,root/'scripts/msix_preview_ci.py','stage','--source',root,'--manager',manager,'--stage',ms]); call('MSIX pack',[make,'pack','/d',ms,'/p',msix,'/no']); call('MSIX verify',[sys.executable,root/'scripts/msix_preview_ci.py','verify','--source',root,'--manager',manager,'--package',msix,'--receipt',work/'msix-review.json'])
    if validate(root,source,revision)!=before: raise SafetyError('Build changed staged source')
    outputs={p.name:digest(p) for p in (zp,exe,msix)}; post=v.scanners(out); inspection={p.name:v.inspect_archive(p) for p in (zp,msix)}; sig={p.name:v.signature(p) for p in (exe,msix)}
    if outputs!={p.name:digest(p) for p in (zp,exe,msix)}: raise SafetyError('Artifact changed during review')
    a=v2.audit(source,True)
    if a['head']!=revision or a['dirty'] or not a.get('head_matches_remote') or a['repository'].lower()!=REPO.lower(): raise SafetyError('Source changed during build')
    receipt={'repository':REPO,'source_sha_claim':revision,'stage_record':str(rec),'artifacts':outputs,'output_folder':str(out),'pre_scan':scans,'post_scan':post,'inspection':inspection,'signatures':sig,'release_ready':False,'note':'Local unsigned development build, not trusted release provenance or publication approval.'}; receipt['record']=v.save('projectshell-build',receipt)
    manifests=[]
    for p in (zp,exe,msix):
        m=p.with_name(p.name+'.manifest.json')
        with m.open('x',encoding='utf8') as f: json.dump({'artifact':p.name,'sha256':outputs[p.name],'format':p.suffix[1:],'size':p.stat().st_size,'source_sha_claim':revision,'release_ready':False},f,indent=2)
        manifests.append(str(m))
    receipt['manifests']=manifests; v2.remember(out); return receipt

def menu():
    selected=None; root=None; identity=None; record=None
    def ask(prompt,default=None):
        val=input(prompt+(f' [{default}]' if default else '')+': ').strip().strip('"')
        if not val: val=default
        if not val: raise SafetyError('Cancelled: required input missing')
        return val
    def folder(prompt,default=None):
        x=ask(prompt,default)
        if not Path(x).is_absolute(): raise SafetyError('Enter an absolute folder path')
        return str(v.root_path(x))
    def newpath(prompt):
        x=ask(prompt)
        if not Path(x).is_absolute() or Path(x).exists(): raise SafetyError('Enter a new absolute path')
        return x
    def approve(prompt,word='YES'):
        if input(prompt+' Type '+word+': ').strip()!=word: raise SafetyError('Cancelled; no action authorized')
    def repo():
        nonlocal root,identity
        r=folder('Repository folder',root); a=v2.audit(r)
        i=ask('Confirm exact GitHub owner/repository',a['repository'])
        if i.lower()!=a['repository'].lower(): raise SafetyError('Repository identity mismatch')
        root,identity=r,i; return r,i
    def show(x): print(json.dumps(x,indent=2))
    print('DBP SAFETY DEVELOPMENT 04 R1 — publication locked')
    while True:
        print('\nRepository:',root or '[not selected]','| manifests:',len(selected or []))
        print('1. Locate artifacts\n2. Audit source\n3. Select and audit repository\n4. Line-ending diagnostics\n5. Exact committed blob staging\n6. Inspect archive\n7. Resolve dependencies\n8. View selections\n9. Run scanners\n10. Export Catalogue review\n11. Guided ProjectShell ZIP/EXE/MSIX build\n12. Verify signature\n13. Locate repositories\n14. Synchronization plan\n15. Refresh Trivy DB\n16. Catalogue preview\n17. Clone repository\n18. Verify attestation\n19. Review selected distribution\n20. Guided source preparation\n21. Generic reviewed PowerShell build\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1':
                choice=v2.locate()
                if choice: selected=choice
                show(selected)
            elif n=='2': show(v.local_scan(folder('Source folder',root)))
            elif n=='3': r,i=repo(); show(v2.audit(r)); approve('Online remote check?'); show(v2.audit(r,True))
            elif n=='4': r,i=repo(); show({'normalization_findings':v2.line_endings(r)})
            elif n in ('5','20'):
                r,i=repo(); dest=newpath('New staging folder'); approve('Verify remote and stage exact committed bytes?'); result=stage(r,dest,i); record=result['record']; show(result)
                if n=='20': approve('Run four local external scanners against stage?'); show(v.scanners(dest))
            elif n=='6': show(v.inspect_archive(ask('ZIP/MSIX path')))
            elif n=='7': show(v.deps())
            elif n=='8': show({'repository':root,'identity':identity,'manifests':selected,'stage_record':record})
            elif n=='9': r=folder('Folder to scan',root); approve('Run installed scanners?'); show(v.scanners(r))
            elif n=='10': print(v.request_dependencies())
            elif n=='11': rec=ask('Stage record path',record); out=newpath('New distribution output folder'); print('Reviewed adapter revision:',REV,'\nRuns committed build scripts with your account privileges, not a sandbox.'); approve('Execute reviewed build?', 'RUN REVIEWED BUILD'); show(project_build(rec,out,'RUN REVIEWED BUILD'))
            elif n=='21':
                rec=ask('Stage record path',record); script=ask('Reviewed relative PowerShell script'); print('Runs with your account privileges, not a sandbox.'); approve('Execute reviewed build?', 'RUN REVIEWED BUILD'); show(v.build(rec,script,'RUN REVIEWED BUILD'))
            elif n=='12': show(v.signature(ask('EXE/MSIX path')))
            elif n=='13': show(v.locate_repositories(folder('Source repositories folder')))
            elif n=='14': r,i=repo(); approve('Online comparison?'); show(v.synchronization_plan(r,i))
            elif n=='15': approve('Download Trivy database?'); show({'exit':v.run('trivy',['image','--download-db-only'],timeout=900).returncode})
            elif n=='16': r=folder('Trusted Catalogue folder'); approve('Preview only?'); show(v.catalogue_preview(r))
            elif n=='17': i=ask('GitHub owner/repository'); dest=newpath('New local source folder'); approve('Clone?'); show(v.clone_source(i,dest))
            elif n=='18': p=ask('Artifact path'); r,i=repo(); w=ask('Signer workflow filename'); approve('Verify online?'); show(v.verify_attestation(p,r,i,w))
            elif n=='19':
                if not selected: raise SafetyError('Select manifests first')
                r,i=repo(); approve('Online verification and local scanning?'); show(v.distribution_review(selected,r,i))
            else: print('Invalid selection. Choose a listed number.'); continue
        except (SafetyError,OSError,ValueError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as e: print('Blocked:',e)
        print('Publication remains locked.')
