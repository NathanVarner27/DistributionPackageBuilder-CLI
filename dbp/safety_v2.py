"""Local safety development tools. No publication authorization is issued."""
import json, os, re, shutil, subprocess, tempfile, zipfile, tarfile, stat
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone
from .distribution_safety import SafetyError, discover, digest, scan, linked, PATTERNS

KINDS=('zip','exe','msix')
def state_dir():
    return Path(os.environ.get('LOCALAPPDATA',str(Path.home()/'.local/share')))/'DBP'/'SafetyDevelopment02'
def remember(root):
    p=state_dir(); p.mkdir(parents=True,exist_ok=True)
    f=p/'locations.json'; old=locations(); value=str(Path(root).resolve())
    fd,tmp=tempfile.mkstemp(dir=p)
    with os.fdopen(fd,'w',encoding='utf8') as h: json.dump([value]+[x for x in old if x!=value][:19],h)
    os.replace(tmp,f)
def locations():
    try:
        x=json.loads((state_dir()/'locations.json').read_text(encoding='utf8'))
        return [s for s in x if isinstance(s,str)][:20] if isinstance(x,list) else []
    except (OSError,ValueError): return []
def version_hint(row):
    m=re.search(r'-v(\d+(?:\.\d+){1,3})-',Path(row.get('artifact','')).name,re.I)
    return m.group(1) if m else None
def groups(rows):
    valid=[r for r in rows if r.get('valid') and r.get('kind') in KINDS]
    return {k:[r for r in valid if r['kind']==k] for k in KINDS}
def compatible_hint(selected):
    versions={version_hint(r) for r in selected}
    return len(selected)==3 and None not in versions and len(versions)==1 and all('windows-x64' in Path(r['artifact']).name.lower() for r in selected)
def choose(rows, ask=input, emit=print):
    g=groups(rows)
    if any(not g[k] for k in KINDS): emit('Missing valid artifact format.'); return None
    only=[g[k][0] for k in KINDS] if all(len(g[k])==1 for k in KINDS) else []
    while True:
        for k in KINDS:
            emit(k.upper()+':')
            for i,r in enumerate(g[k],1): emit(f"  {i}. {Path(r['artifact']).name} | version {version_hint(r) or 'unknown'} | hash matches | provenance unverified")
        emit('1. Select all candidates (filename compatibility only)\n2. Select individually\n0. Back')
        n=ask('Number: ').strip()
        if n=='0': return None
        if n=='1' and only and compatible_hint(only): return [r['manifest'] for r in only]
        if n=='1': emit('Ambiguous or conflicting candidates; select individually.'); continue
        if n!='2': emit('Invalid selection.'); continue
        selected=[]
        for k in KINDS:
            while True:
                n=ask(f'{k.upper()} number (0 cancels): ').strip()
                if n=='0': return None
                if n.isdecimal() and 1<=int(n)<=len(g[k]): selected.append(g[k][int(n)-1]); break
                emit('Invalid selection; try again.')
        if not compatible_hint(selected): emit('Version or architecture filename hints conflict or are unknown.'); continue
        return [r['manifest'] for r in selected]
def locate():
    while True:
        print('\n--- Locate Artifact Manifests ---\n1. Search custom folder\n2. Search current folder\n3. Select previous search folder\n4. Enter manifest paths manually\n0. Cancel')
        n=input('Number: ').strip()
        if n=='0': return None
        try:
            if n=='4':
                rows=[]
                for k in KINDS:
                    p=Path(input(k.upper()+' manifest: ').strip().strip('"')).absolute()
                    rows.extend(r for r in discover(p.parent) if Path(r['manifest'])==p and r['kind']==k)
                result=choose(rows)
            else:
                if n=='1': root=input('Search folder: ').strip().strip('"')
                elif n=='2': root=os.getcwd()
                elif n=='3':
                    old=locations()
                    for i,x in enumerate(old,1): print(f'{i}. {x}')
                    x=input('Number: ').strip()
                    if not x.isdecimal() or not 1<=int(x)<=len(old): continue
                    root=old[int(x)-1]
                else: continue
                if not root: continue
                rows=discover(root); remember(root); result=choose(rows)
            if result: return result
        except (OSError,ValueError,SafetyError) as e: print('Search blocked:',e)
def executable(name):
    p=shutil.which(name)
    if p: return p
    if name=='git' and os.name=='nt':
        p=Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Git/cmd/git.exe'
        if p.is_file(): return str(p)
    raise SafetyError(name+' unavailable; review through Catalogue.')
def git(root,*args,timeout=90):
    r=subprocess.run([executable('git'),'-C',str(root),*args],capture_output=True,text=True,timeout=timeout)
    if r.returncode: raise SafetyError('Git operation failed: '+args[0])
    return r.stdout.strip()
def audit(root,online=False):
    top=Path(git(root,'rev-parse','--show-toplevel')); remote=git(top,'remote','get-url','origin')
    m=re.fullmatch(r'(?:https://github\.com/|git@github\.com:)([\w.-]+/[\w.-]+?)(?:\.git)?',remote)
    if not m: raise SafetyError('Credential-free GitHub origin required.')
    head=git(top,'rev-parse','HEAD'); dirty=git(top,'status','--porcelain','--untracked-files=all')
    result={'repository':m.group(1),'head':head,'dirty':bool(dirty),'online_verified':False,'release_ready':False}
    if online:
        # query remote default branch without modifying refs or source
        out=git(top,'ls-remote','--symref','origin','HEAD'); lines=out.splitlines()
        refs=[l.split()[1] for l in lines if l.startswith('ref: ')]
        hashes=[l.split()[0] for l in lines if re.match(r'^[0-9a-f]{40}\s',l)]
        if len(refs)!=1 or len(hashes)!=1: raise SafetyError('Cannot establish remote default branch.')
        result.update(remote_default=refs[0],remote_head=hashes[0],online_verified=True,head_matches_remote=hashes[0]==head)
        if hashes[0]!=head:
            try:
                a,b=map(int,git(top,'rev-list','--left-right','--count',head+'...'+hashes[0]).split()); result.update(ahead=a,behind=b)
            except SafetyError: result['relationship']='Remote commit unavailable locally; fetch required after review.'
    return result
def line_endings(root):
    result=[]
    for line in git(root,'ls-files','--eol').splitlines():
        if line.startswith('i/crlf') and 'attr/text' in line: result.append(line)
    return result
def stage(root,destination):
    top=Path(git(root,'rev-parse','--show-toplevel')).resolve(); dest=Path(destination).absolute()
    if dest.exists() or dest.is_relative_to(top) or any(linked(p) for p in dest.parents if p.exists()): raise SafetyError('Use a new non-linked folder outside repository.')
    if git(top,'status','--porcelain','--untracked-files=all'): raise SafetyError('Clean source required.')
    head=git(top,'rev-parse','HEAD')
    # git archive may omit export-ignore files; record exact resulting inventory.
    with tempfile.TemporaryDirectory() as td:
        archive=Path(td)/'source.zip'
        git(top,'archive','--format=zip','--output='+str(archive),head)
        with zipfile.ZipFile(archive) as z:
            infos=z.infolist(); seen=set()
            if len(infos)>5000 or sum(i.file_size for i in infos)>1024**3: raise SafetyError('Archive limits exceeded.')
            for i in infos:
                safe_member(i.filename,seen)
                if stat.S_ISLNK(i.external_attr>>16): raise SafetyError('Linked archive entry.')
            dest.mkdir(parents=True)
            try:
                z.extractall(dest)
                report=scan(dest)
                if report['findings']: raise SafetyError('Staged source findings require review; no accepted staging record.')
            except BaseException:
                # retain folder for review, never mark as trusted
                raise
    return {'source_sha':head,'stage':str(dest),'source_scan':report,'build_provenance':'not established','release_ready':False}
def safe_member(name,seen):
    parts=PurePosixPath(name).parts
    if not parts or name.startswith('/') or '\\' in name or ':' in name or '..' in parts or any(p.rstrip(' .')!=p for p in parts): raise SafetyError('Unsafe archive path.')
    key='/'.join(parts).casefold()
    if key in seen: raise SafetyError('Duplicate archive path.')
    seen.add(key)
def inspect(path):
    p=Path(path).absolute(); findings=[]; seen=set()
    if linked(p) or any(linked(x) for x in p.parents if x.exists()): raise SafetyError('Linked artifact.')
    if p.suffix.lower() not in {'.zip','.msix'}: return {'status':'unsupported content inspection','release_ready':False}
    with zipfile.ZipFile(p) as z:
        infos=z.infolist()
        if len(infos)>5000 or sum(i.file_size for i in infos)>1024**3: raise SafetyError('Archive limits exceeded.')
        for i in infos:
            safe_member(i.filename,seen)
            if stat.S_ISLNK(i.external_attr>>16): raise SafetyError('Linked archive entry.')
            if i.is_dir(): continue
            if i.file_size>16*1024**2: findings.append({'path':i.filename,'rule':'size-not-scanned'}); continue
            data=z.read(i)
            from .distribution_safety import BLOCK
            if PurePosixPath(i.filename).name.lower() in BLOCK: findings.append({'path':i.filename,'rule':'sensitive-filename'})
            if b'\x00' in data: findings.append({'path':i.filename,'rule':'binary-not-fully-inspected'})
            for rule,pattern in PATTERNS.items():
                if re.search(pattern,data.replace(b'\x00',b'')): findings.append({'path':i.filename,'rule':rule})
    return {'sha256':digest(p),'entries':len(seen),'findings':findings,'release_ready':False}
def dependencies():
    return {x:('found' if shutil.which(x) else 'missing or not on PATH') for x in ('gh','oras','gitleaks','trivy','syft','signtool','makeappx')}
def menu():
    print('DBP SAFETY DEVELOPMENT 02 | '+str(Path(__file__).resolve().parent))
    selected=None
    while True:
        print('1. Locate artifact manifests\n2. Audit local source folder\n3. Audit Git repository\n4. Git line-ending diagnostics\n5. Prepare isolated source staging\n6. Inspect ZIP/MSIX contents\n7. Security dependency readiness\n8. View selected manifests\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1': selected=locate(); print('Selected manifests:',json.dumps(selected,indent=2))
            elif n=='2': print(json.dumps(scan(input('Source folder: ').strip().strip('"')),indent=2))
            elif n=='3':
                root=input('Repository folder: ').strip().strip('"'); print(json.dumps(audit(root),indent=2))
                if input('Check remote default HEAD? Type YES: ')=='YES': print(json.dumps(audit(root,True),indent=2))
            elif n=='4': print('\n'.join(line_endings(input('Repository folder: ').strip().strip('"'))))
            elif n=='5': print(json.dumps(stage(input('Repository folder: ').strip().strip('"'),input('New staging folder: ').strip().strip('"')),indent=2))
            elif n=='6': print(json.dumps(inspect(input('ZIP/MSIX path: ').strip().strip('"')),indent=2))
            elif n=='7': print(json.dumps(dependencies(),indent=2)); print('Missing tools: review in Nathan’s Catalogue. Scanners not yet integrated.')
            elif n=='8': print(json.dumps(selected,indent=2))
            print('Publication remains locked pending verified provenance and mandatory scanners.')
        except (SafetyError,OSError,ValueError,subprocess.SubprocessError,zipfile.BadZipFile) as e: print('Blocked:',e)
