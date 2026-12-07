"""DU03 controlled local pipeline. Never authorizes remote publication."""
import os, json, re, shutil, subprocess, tempfile, stat, zipfile, struct, zlib, hashlib
from pathlib import Path
from datetime import datetime, timezone
from . import safety_v2 as v2
from .distribution_safety import SafetyError, files, linked, digest, PATTERNS, BLOCK
TOOLS=('git','gh','oras','gitleaks','trivy','syft','signtool','makeappx','MpCmdRun','pwsh')
def state():
    return v2.state_dir().parent/'SafetyDevelopment03'
def save(kind, data):
    p=state(); p.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix=kind+'-',suffix='.json',dir=p)
    with os.fdopen(fd,'w',encoding='utf8') as f: json.dump(data,f,indent=2)
    return name

def candidates(name):
    if name not in TOOLS: raise SafetyError('Unknown dependency')
    suffix='.exe' if os.name=='nt' else ''
    exe=name+suffix
    if os.name=='nt':
        program_files=Path(os.environ.get('ProgramFiles','C:/Program Files'))
        local_appdata=Path(os.environ.get('LOCALAPPDATA','C:/Users/Default/AppData/Local'))
        configured=os.environ.get('DBP_DEVTOOLS','').strip()
        workspace=Path(configured) if configured else None
        if workspace is not None and not workspace.is_absolute(): workspace=None
        roots=([workspace] if workspace is not None else [])+[program_files,local_appdata/'Programs']
        for root in roots:
            for p in (root/name/exe,root/name/'cmd'/exe,root/name/'bin'/exe): yield p
        if name=='pwsh': yield program_files/'PowerShell/7/pwsh.exe'
        if name=='git':
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
                for key in ('SOFTWARE\\GitForWindows','SOFTWARE\\WOW6432Node\\GitForWindows'):
                    try:
                        with winreg.OpenKey(hive,key) as h: yield Path(winreg.QueryValueEx(h,'InstallPath')[0])/'cmd/git.exe'
                    except OSError: pass
            if workspace is not None: yield from workspace.glob('*/cmd/git.exe')
        if name in ('signtool','makeappx'):
            sdk=Path(os.environ.get('ProgramFiles(x86)','C:/Program Files (x86)'))/'Windows Kits/10/bin'
            yield from sorted(sdk.glob('*/x64/'+exe),reverse=True)
        if name=='MpCmdRun':
            yield from sorted((Path(os.environ.get('ProgramData','C:/ProgramData'))/'Microsoft/Windows Defender/Platform').glob('*/MpCmdRun.exe'),reverse=True)
            yield program_files/'Windows Defender/MpCmdRun.exe'
        for root in (local_appdata/'Microsoft/WinGet/Links',program_files/'WinGet/Links'): yield root/exe
    p=shutil.which(name)
    if p: yield Path(p)

def resolve(name):
    for p in candidates(name):
        if p.is_file(): return str(p.resolve())
    raise SafetyError(name+' not located; review in Catalogue')

def run(name,args,cwd=None,timeout=1800,env=None,discard=False):
    # Do not persist subprocess stdout/stderr; scanner output may contain secrets.
    return subprocess.run([resolve(name),*map(str,args)],cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL if discard else subprocess.PIPE,stderr=subprocess.DEVNULL if discard else subprocess.PIPE,timeout=timeout,check=False)

def git(root,*args):
    r=run('git',['-C',root,*args],timeout=120)
    if r.returncode: raise SafetyError('Git '+args[0]+' failed (exit '+str(r.returncode)+'); verify repository and access.')
    return r.stdout.decode('utf8',errors='replace').strip()
# Existing DU02 repository functions share resolver.
v2.git=git

def deps():
    result={}
    for name in TOOLS:
        try:
            path=resolve(name); result[name]={'path':path,'status':'located; execution not yet verified'}
            if name in ('git','gh','oras','gitleaks','trivy','syft','pwsh'):
                try:
                    r=run(name,['version'] if name=='oras' else ['--version'],timeout=20)
                    match=re.search(rb'\b[vV]?(\d+\.\d+(?:\.\d+){0,3})\b',r.stdout[:4096])
                    if r.returncode==0 and match: result[name].update(status='version reported; publisher not verified',version=match.group(1).decode())
                    else: result[name]['status']='located but version probe failed'
                except (OSError,subprocess.SubprocessError,SafetyError): result[name]['status']='located but version probe failed'
        except SafetyError: result[name]={'status':'missing'}
    return result

PACKAGE_IDS={'git':'Git.Git','gh':'GitHub.cli','gitleaks':'Gitleaks.Gitleaks','trivy':'AquaSecurity.Trivy','syft':'Anchore.Syft','signtool':'Microsoft.WindowsSDK.10.0.26100','makeappx':'Microsoft.WindowsSDK.10.0.26100','pwsh':'Microsoft.PowerShell'}
def catalogue_request(missing):
    targets=sorted({PACKAGE_IDS[k] for k in missing if k in PACKAGE_IDS})
    return {'schema_version':1,'app_id':'github-package-builder','app_name':'Distribution Package Builder','requests':[{'provider':'winget','action':'install','package_id':p,'reason':'DBP security/build prerequisite; independently check existing installation; preview only.'} for p in targets]}
def request_dependencies():
    missing=[k for k,v in deps().items() if v['status']=='missing']
    return save('catalogue-review',{'schema':'dbp-dependency-review-v1','requester':'DBP','missing':missing,'preview_only':True,'request':catalogue_request(missing),'manual_review':[x for x in missing if x not in PACKAGE_IDS]})
def validate_catalogue(receipt,request):
    expected={x['package_id'] for x in request['requests']}; sha=hashlib.sha256(json.dumps(request,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('utf8')).hexdigest()
    if not isinstance(receipt,dict) or type(receipt.get('schema_version')) is not int or receipt['schema_version']!=1 or receipt.get('app_id')!=request['app_id'] or receipt.get('request_sha256')!=sha or receipt.get('action_performed') is not False: raise SafetyError('Invalid Catalogue preview receipt')
    steps=receipt.get('steps'); found=set()
    if not isinstance(steps,list) or len(steps)!=len(expected): raise SafetyError('Unexpected Catalogue steps')
    for step in steps:
        if not isinstance(step,dict) or step.get('target') not in expected or step['target'] in found or step.get('provider')!='winget' or step.get('action')!='install' or step.get('action_performed') is not False or step.get('execution_permitted_from_service') is True: raise SafetyError('Invalid Catalogue step')
        found.add(step['target'])
    return {'status':'PREVIEW_VERIFIED','targets':sorted(found),'action_performed':False,'request_sha256':sha}
def catalogue_preview(folder):
    from . import catalogue_bridge
    root=catalogue_bridge._validate_root(folder)
    missing=[k for k,v in deps().items() if v['status']=='missing']; request=catalogue_request(missing)
    if not request['requests']: return {'status':'No mapped missing dependencies','manual_review':missing}
    with tempfile.TemporaryDirectory(prefix='dbp-catalogue-') as t:
        inp=Path(t)/'request.json'; out=Path(t)/'receipt.json'; inp.write_text(json.dumps(request),encoding='utf8')
        r=run('pwsh',['-NoProfile','-NonInteractive','-File',str(root/catalogue_bridge.BRIDGE_RELATIVE_PATH),'-CatalogueRoot',str(root),'-RequestPath',str(inp),'-JsonOut',str(out)],timeout=90)
        if r.returncode or not out.is_file() or out.stat().st_size>128*1024: raise SafetyError('Catalogue preview unavailable or unsupported; no installation authorized')
        result=validate_catalogue(json.loads(out.read_text(encoding='utf-8-sig')),request)
    result['manual_review']=[x for x in missing if x not in PACKAGE_IDS]; result['record']=save('catalogue-receipt',result); return result

def root_path(value):
    p=Path(value).absolute()
    if not p.is_dir() or p==Path(p.anchor) or any(linked(x) for x in (p,*p.parents) if x.exists()): raise SafetyError('Invalid or linked folder')
    return p

def inventory(root,skip=None):
    root=root_path(root)
    return {p.relative_to(root).as_posix():digest(p) for p in files(root, set() if skip is None else skip)}

def png_valid(data):
    if not data.startswith(b'\x89PNG\r\n\x1a\n'): return False
    i=8; first=True; image=False
    while i+12<=len(data):
        n=struct.unpack('>I',data[i:i+4])[0]; tag=data[i+4:i+8]; end=i+12+n
        if end>len(data): return False
        payload=data[i+8:i+8+n]
        if zlib.crc32(tag+payload)&0xffffffff!=struct.unpack('>I',data[end-4:end])[0]: return False
        if first:
            if tag!=b'IHDR' or n!=13 or not all(struct.unpack('>II',payload[:8])): return False
            first=False
        # Reject metadata, unknown chunks, and trailing content; structural check only.
        if tag not in (b'IHDR',b'PLTE',b'IDAT',b'IEND',b'tRNS',b'sRGB',b'gAMA',b'cHRM',b'pHYs'): return False
        if tag==b'IDAT': image=True
        if tag==b'IEND': return n==0 and end==len(data) and image
        i=end
    return False

def local_scan(root,artifact=False):
    root=root_path(root); findings=[]; binaries=[]; count=0
    for p in files(root,{'.git'}):
        count+=1; rel=p.relative_to(root).as_posix(); name=p.name.lower(); ext=p.suffix.lower()
        if name in BLOCK or name.startswith('.env.') or ext in {'.pem','.key','.pfx','.p12','.kdbx'} or any(x in name for x in ('credential','private_key','secret')): findings.append({'path':rel,'rule':'sensitive-filename'})
        if not artifact and ext in {'.zip','.exe','.msix','.tgz','.bak','.old','.log','.tmp'}: findings.append({'path':rel,'rule':'existing-build-or-review-material'})
        if p.stat().st_size>16*1024**2: findings.append({'path':rel,'rule':'size-limit'}); continue
        data=p.read_bytes()
        if ext=='.png' and not png_valid(data): findings.append({'path':rel,'rule':'PNG-structure-or-metadata-review'})
        if ext=='.png' and png_valid(data): binaries.append({'path':rel,'type':'PNG structure checked; external scans still required'})
        elif b'\x00' in data or ext in {'.exe','.dll','.zip','.msix','.tgz'}: findings.append({'path':rel,'rule':'binary-review-required'})
        for rule,pattern in PATTERNS.items():
            if re.search(pattern,data.replace(b'\x00',b'')): findings.append({'path':rel,'rule':rule})
    return {'files_examined':count,'findings':findings,'binary_notes':binaries,'release_ready':False}

def scanners(root):
    root=root_path(root); inventory(root,{'.git'}); results={}
    # Gitleaks and Trivy are offline-only here. Missing/stale DB or unsupported CLI blocks.
    with tempfile.TemporaryDirectory(prefix='dbp-scan-') as t:
        (Path(t)/'gitleaks.toml').write_text('[extend]\nuseDefault = true\n',encoding='utf8')
        (Path(t)/'.gitleaksignore').write_text('',encoding='utf8')
        (Path(t)/'trivy.yaml').write_text('{}',encoding='utf8')
        (Path(t)/'.trivyignore').write_text('',encoding='utf8')
        commands={'gitleaks':['dir','--redact=100','--no-banner','--exit-code','1','--config',str(Path(t)/'gitleaks.toml'),'--gitleaks-ignore-path',str(Path(t)/'.gitleaksignore'),str(root)],'trivy':['fs','--config',str(Path(t)/'trivy.yaml'),'--ignorefile',str(Path(t)/'.trivyignore'),'--skip-db-update','--skip-java-db-update','--offline-scan','--skip-check-update','--scanners','vuln,secret','--severity','HIGH,CRITICAL','--exit-code','1',str(root)],'syft':['scan','dir:'+str(root),'-o','cyclonedx-json='+str(Path(t)/'sbom.json')], 'MpCmdRun':['-Scan','-ScanType','3','-File',str(root),'-DisableRemediation']}
        for name,args in commands.items():
            try:
                env={k:v for k,v in os.environ.items() if not k.upper().startswith(('GITLEAKS_','TRIVY_','SYFT_'))}; env['SYFT_CHECK_FOR_APP_UPDATE']='false'
                r=run(name,args,cwd=t,timeout=900,env=env,discard=True); results[name]={'exit':r.returncode,'status':'completed' if r.returncode==0 else 'blocked'}
                if name=='syft' and r.returncode==0:
                    d=json.loads((Path(t)/'sbom.json').read_text(encoding='utf8'))
                    if d.get('bomFormat')!='CycloneDX': raise ValueError('Unexpected SBOM format')
                    results[name]['components']=len(d.get('components',[]))
                    results[name]['sbom_sha256']=digest(Path(t)/'sbom.json')
            except (OSError,ValueError,SafetyError,subprocess.SubprocessError): results[name]={'status':'unavailable or failed'}
    return {'tools':results,'release_ready':False,'note':'Exit zero is not proof of safety; external database freshness and coverage not certified.'}

def tracked_tree(root,head):
    raw=run('git',['-C',root,'ls-tree','-rz',head],timeout=120)
    if raw.returncode: raise SafetyError('Cannot read committed source tree')
    rows={}
    for entry in raw.stdout.split(b'\0'):
        if not entry: continue
        meta,name=entry.split(b'\t',1); mode,kind,sha=meta.decode('ascii').split()
        if mode not in ('100644','100755') or kind!='blob': raise SafetyError('Submodule or linked source requires dedicated build policy')
        name=name.decode('utf8'); rows[name]=sha
    return rows

def validate_stage(root,source,head):
    expected=tracked_tree(source,head); actual=inventory(root)
    if set(expected)!=set(actual): raise SafetyError('Staged inventory differs from committed tree (export-ignore or extra file)')
    for name,sha in expected.items():
        # Git hash uses raw bytes; works with SHA-1 and SHA-256 repositories.
        if git(source,'hash-object','--no-filters',str(Path(root)/name))!=sha: raise SafetyError('Staged bytes differ from committed source')
    return actual

def locate_repositories(folder):
    root=root_path(folder); result=[]
    for child in sorted(root.iterdir(),key=lambda p:p.name.casefold()):
        if len(result)>=100: break
        if not child.is_dir() or linked(child) or not (child/'.git').exists(): continue
        try:
            a=v2.audit(child); result.append({'path':str(child),'repository':a['repository'],'dirty':a['dirty']})
        except (OSError,SafetyError): continue
    return result

def clone_source(identity,folder):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',identity) or any(x in ('.','..') for x in identity.split('/')): raise SafetyError('Enter exact GitHub owner/repository')
    dest=Path(folder).absolute()
    if dest.exists() or not dest.parent.is_dir() or any(linked(x) for x in dest.parents if x.exists()): raise SafetyError('Use a new destination inside an existing non-linked folder')
    r=run('git',['clone','--','https://github.com/'+identity+'.git',str(dest)],cwd=dest.parent,timeout=300)
    if r.returncode: raise SafetyError('Git clone failed; review destination before retrying')
    a=v2.audit(dest,True)
    if a['repository'].lower()!=identity.lower() or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Clone created but remote verification did not pass')
    a['path']=str(dest); a['record']=save('repository-clone',a); return a

def synchronization_plan(folder,expected):
    a=v2.audit(folder,True)
    if a['repository'].lower()!=expected.lower(): raise SafetyError('Remote does not match approved identity')
    branch=git(folder,'branch','--show-current'); a['local_branch']=branch
    a['change_count']=len(git(folder,'status','--porcelain','--untracked-files=all').splitlines())
    if a['dirty']: action='Review specific changes, scan approved files, then prepare a separate commit; no automatic push.'
    elif a.get('head_matches_remote') and 'refs/heads/'+branch==a.get('remote_default'): action='Already synchronized.'
    elif a.get('behind',0)>0 and a.get('ahead',0)==0: action='Review a fast-forward update; fetch then merge --ff-only after approval.'
    elif a.get('ahead',0)>0: action='Review local commits and open a separate pull request; no automatic push.'
    else: action='Fetch and reconcile explicitly; no automatic merge or reset.'
    a['recommendation']=action; a['record']=save('repository-review',a); return a

def stage(root,destination,expected_repo):
    a=v2.audit(root,True)
    if a['repository'].lower()!=expected_repo.lower() or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Source must be clean and match confirmed remote HEAD')
    top=Path(git(root,'rev-parse','--show-toplevel')).resolve(); dest=Path(destination).absolute()
    if dest.exists() or dest.is_relative_to(top) or any(linked(x) for x in dest.parents if x.exists()): raise SafetyError('New non-linked destination outside source required')
    with tempfile.TemporaryDirectory() as td:
        archive=Path(td)/'source.zip'; git(top,'archive','--format=zip','--output='+str(archive),a['head'])
        with zipfile.ZipFile(archive) as z:
            seen=set(); infos=z.infolist()
            if len(infos)>5000 or sum(i.file_size for i in infos)>1024**3: raise SafetyError('Archive bounds exceeded')
            for i in infos:
                v2.safe_member(i.filename,seen)
                if stat.S_ISLNK(i.external_attr>>16) or any(re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?',p) for p in i.filename.split('/')): raise SafetyError('Unsafe archive member')
            dest.mkdir(parents=True); z.extractall(dest)
    exact=validate_stage(dest,top,a['head'])
    report=local_scan(dest); rec={'repository':a['repository'],'source_sha':a['head'],'source_repo':str(top),'stage':str(dest),'inventory':exact,'scan':report,'release_ready':False}
    rec['record']=save('stage',rec)
    return {k:v for k,v in rec.items() if k!='inventory'} | {'inventory_files':len(rec['inventory'])}

def build(record,script,approval):
    # Local development execution only, not a sandbox. Never accept arbitrary command strings.
    if os.name=='nt':
        import ctypes
        if ctypes.windll.shell32.IsUserAnAdmin(): raise SafetyError('Build execution requires a non-administrator session')
    if approval!='RUN REVIEWED BUILD': raise SafetyError('Explicit execution approval required')
    record=Path(record).absolute()
    if record.parent.resolve()!=state().resolve() or not record.name.startswith('stage-') or linked(record): raise SafetyError('Select a local DBP staging record')
    data=json.loads(record.read_text(encoding='utf8')); root=root_path(data['stage'])
    source=root_path(data['source_repo']); a=v2.audit(source,True)
    if a['repository'].lower()!=data['repository'].lower() or a['head']!=data['source_sha'] or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Source revision or remote changed; restage required')
    if validate_stage(root,source,data['source_sha'])!=data['inventory']: raise SafetyError('Staged files changed')
    if local_scan(root)['findings']: raise SafetyError('Source findings unresolved')
    checks=scanners(root)
    if not all(x.get('status')=='completed' for x in checks['tools'].values()): raise SafetyError('Mandatory scanners incomplete')
    if inventory(root)!=data['inventory']: raise SafetyError('Source changed during examination')
    rel=Path(script)
    if rel.is_absolute() or '..' in rel.parts or rel.as_posix() not in data['inventory'] or rel.suffix.lower()!='.ps1': raise SafetyError('Select a recorded PowerShell source script')
    env={k:v for k,v in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP','COMSPEC','PATHEXT','PROGRAMFILES','PROGRAMFILES(X86)','LOCALAPPDATA','USERPROFILE','APPDATA','SYSTEMDRIVE','HOMEDRIVE','HOMEPATH'}}
    r=run('pwsh',['-NoProfile','-NonInteractive','-File',str(root/rel)],cwd=root,env=env)
    if r.returncode: raise SafetyError('Build script failed; output omitted to protect credentials')
    after=inventory(root)
    if any(after.get(k)!=v for k,v in data['inventory'].items()): raise SafetyError('Build altered original staged source; receipt refused')
    outputs={k:v for k,v in after.items() if k not in data['inventory'] and Path(k).suffix.lower() in {'.exe','.zip','.msix','.tgz'}}
    if not outputs: raise SafetyError('No new distribution artifacts produced inside stage')
    post={}
    with tempfile.TemporaryDirectory(prefix='dbp-output-review-') as td:
        out=Path(td)
        for k,h in outputs.items():
            p=root/k; dest=out/k; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(p,dest)
            if digest(dest)!=h: raise SafetyError('Output changed during examination')
            post[k]=inspect_archive(dest) if dest.suffix.lower() in ('.zip','.msix') else {'sha256':h,'binary_review_required':True,'release_ready':False}
            if dest.suffix.lower() in ('.exe','.msix'):
                try: post[k]['signature']=signature(dest)
                except (SafetyError,OSError,subprocess.SubprocessError): post[k]['signature']='unavailable'
        post_scan=scanners(out); post_local=local_scan(out,artifact=True)
    receipt={'source_sha_claim':data['source_sha'],'repository':data['repository'],'script':rel.as_posix(),'script_sha256':data['inventory'][rel.as_posix()],'stage':str(root),'new_outputs':outputs,'scanner_results':checks,'post_build_inspection':post,'post_build_scanners':post_scan,'post_build_local_scan':post_local,'release_ready':False,'note':'Local development receipt; not tamper-resistant or trusted release provenance.'}
    receipt['record']=save('build',receipt); return receipt

def inspect_archive(path):
    p=Path(path).absolute(); report=v2.inspect(p)
    # Refine only the generic binary warning for structurally valid PNGs.
    if 'findings' not in report: return report
    with zipfile.ZipFile(p) as z:
        notes=[]; kept=[]
        for f in report['findings']:
            if f['rule']=='binary-not-fully-inspected' and f['path'].lower().endswith('.png') and png_valid(z.read(f['path'])):
                notes.append({'path':f['path'],'type':'PNG structure checked; external scans required'})
            else: kept.append(f)
        report['findings']=kept; report['binary_notes']=notes
    return report

def verify_attestation(path,repo_folder,expected_repo,workflow):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+\.ya?ml',workflow): raise SafetyError('Enter an exact workflow filename, not a path')
    p=Path(path).absolute()
    if not p.is_file() or linked(p) or any(linked(x) for x in p.parents if x.exists()): raise SafetyError('Invalid artifact')
    a=v2.audit(repo_folder,True)
    if a['repository'].lower()!=expected_repo.lower() or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Approved repository must match remote default HEAD')
    h=digest(p); r=run('gh',['attestation','verify',str(p),'--repo',a['repository'],'--signer-workflow',a['repository']+'/.github/workflows/'+workflow,'--source-ref',a['remote_default'],'--source-digest',a['head'],'--deny-self-hosted-runners'],timeout=180)
    if digest(p)!=h: raise SafetyError('Artifact changed during verification')
    report={'artifact':str(p),'sha256':h,'repository':a['repository'],'source_sha':a['head'],'source_ref':a['remote_default'],'signer_workflow':workflow,'attestation_verified':r.returncode==0,'release_ready':False,'note':'A verified attestation establishes this signer/source claim; separate security and release review still required.'}
    report['record']=save('attestation',report); return report

def distribution_review(manifests,repo_folder,expected_repo):
    a=v2.audit(repo_folder,True)
    if a['repository'].lower()!=expected_repo.lower() or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Repository verification failed')
    if not isinstance(manifests,list) or len(manifests)!=3: raise SafetyError('Exactly three manifests required')
    rows=[]
    for kind,name in zip(v2.KINDS,manifests):
        p=Path(name).absolute(); matches=[x for x in v2.discover(p.parent) if Path(x['manifest'])==p and x['kind']==kind and x['valid']]
        if len(matches)!=1: raise SafetyError('Selected manifest no longer valid')
        rows.extend(matches)
    if len(rows)!=3 or not v2.compatible_hint(rows): raise SafetyError('Selected formats or filename version hints conflict')
    details=[]
    with tempfile.TemporaryDirectory(prefix='dbp-distribution-review-') as td:
        root=Path(td)
        for r in rows:
            artifact=Path(r['artifact']); copy=root/artifact.name
            if copy.exists(): raise SafetyError('Artifact name collision')
            shutil.copyfile(artifact,copy)
            if digest(copy)!=r['sha256'].lower(): raise SafetyError('Artifact changed during review')
            detail={'format':r['kind'],'artifact':str(artifact),'sha256':r['sha256'],'provenance':'not established by manifest'}
            if r['kind'] in ('zip','msix'): detail['inspection']=inspect_archive(copy)
            if r['kind'] in ('exe','msix'):
                try: detail['signature']=signature(copy)['signature_verified']
                except (OSError,SafetyError,subprocess.SubprocessError): detail['signature']='unavailable'
            details.append(detail)
        report={'repository':a,'artifacts':details,'local_scan':local_scan(root,artifact=True),'external_checks':scanners(root),'release_ready':False,'note':'No publication authorized; verified attestations and format-specific gates remain separate.'}
    report['record']=save('distribution-review',report); return report

def signature(path):
    p=Path(path).absolute()
    if not p.is_file() or linked(p) or any(linked(x) for x in p.parents if x.exists()): raise SafetyError('Invalid artifact')
    r=run('signtool',['verify','/pa',str(p)],timeout=120)
    return {'sha256':digest(p),'signature_verified':r.returncode==0,'release_ready':False}

def menu():
    selected=None
    def ask(s): return input(s).strip().strip('"')
    def show(x): print(json.dumps(x,indent=2))
    print('DBP SAFETY DEVELOPMENT 03 | '+str(Path(__file__).resolve()))
    while True:
        print('1. Locate artifact manifests\n2. Audit local source folder\n3. Audit Git repository\n4. Git line-ending diagnostics\n5. Prepare verified source staging\n6. Inspect ZIP/MSIX contents\n7. Resolve dependencies\n8. View selected manifests\n9. Run external scanners (local, offline Trivy)\n10. Export Catalogue dependency review\n11. Execute reviewed local build script\n12. Verify Windows signature\n13. Locate source repositories\n14. Review synchronization plan\n15. Refresh Trivy vulnerability DB (online)\n16. Send missing dependency preview to Catalogue\n17. Clone approved GitHub repository\n18. Verify GitHub build attestation (online)\n19. Review complete selected distribution (online repository check)\n0. Return')
        n=ask('Number: ')
        if n=='0': return
        try:
            if n=='1': selected=v2.locate(); show(selected)
            elif n=='2': show(local_scan(ask('Source folder: ')))
            elif n=='3':
                root=ask('Repository folder: '); show(v2.audit(root))
                if ask('Check remote default HEAD? Type YES: ')=='YES': show(v2.audit(root,True))
            elif n=='4': show({'normalization_findings':v2.line_endings(ask('Repository folder: '))})
            elif n=='5':
                root=ask('Repository folder: '); repo=ask('Confirm exact GitHub owner/repository: '); dest=ask('New staging folder: ')
                if ask('Online remote verification and local staging? Type YES: ')=='YES': show(stage(root,dest,repo))
            elif n=='6': show(inspect_archive(ask('ZIP/MSIX path: ')))
            elif n=='7': show(deps())
            elif n=='8': show(selected)
            elif n=='9':
                root=ask('Folder to scan: ')
                if ask('Run installed scanners? Type YES: ')=='YES': show(scanners(root))
            elif n=='10': print('Catalogue review file:',request_dependencies())
            elif n=='11':
                rec=ask('Stage record path: '); script=ask('Reviewed relative PowerShell script: ')
                print('Build scripts run with your account privileges, not in a sandbox. Use a non-admin session and review the script first.')
                show(build(rec,script,ask('Type RUN REVIEWED BUILD: ')))
            elif n=='12': show(signature(ask('EXE/MSIX path: ')))
            elif n=='13': show(locate_repositories(ask('SourceRepositories folder: ')))
            elif n=='14':
                folder=ask('Repository folder: '); repo=ask('Confirm exact GitHub owner/repository: ')
                if ask('Online comparison? Type YES: ')=='YES': show(synchronization_plan(folder,repo))
            elif n=='15':
                if ask('Download Trivy vulnerability database? Type YES: ')=='YES':
                    r=run('trivy',['image','--download-db-only'],timeout=900); show({'exit':r.returncode,'status':'download completed' if r.returncode==0 else 'blocked'})
            elif n=='16':
                folder=ask('Trusted Catalogue application folder: ')
                if ask('Run Catalogue preview-only bridge? Type YES: ')=='YES': show(catalogue_preview(folder))
            elif n=='17':
                identity=ask('Exact GitHub owner/repository: '); dest=ask('New local source folder: ')
                if ask('Clone this GitHub repository? Type YES: ')=='YES': show(clone_source(identity,dest))
            elif n=='18':
                path=ask('Artifact path: '); root=ask('Repository folder: '); repo=ask('Confirm exact GitHub owner/repository: '); wf=ask('Trusted signer workflow filename: ')
                if ask('Verify attestation with GitHub? Type YES: ')=='YES': show(verify_attestation(path,root,repo,wf))
            elif n=='19':
                if not selected: raise SafetyError('Select three manifests first')
                root=ask('Repository folder: '); repo=ask('Confirm exact GitHub owner/repository: ')
                if ask('Verify remote HEAD and run local scanners? Type YES: ')=='YES': show(distribution_review(selected,root,repo))
            print('Publication remains locked: trusted provenance and full security integration pending.')
        except (SafetyError,OSError,ValueError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as e: print('Blocked:',e)
