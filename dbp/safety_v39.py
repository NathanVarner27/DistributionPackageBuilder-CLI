"""General repository distribution preparation, with no remote mutation authority."""
import hashlib,json,re,subprocess,os,shutil,tempfile
from pathlib import Path
from . import safety_v38 as previous,safety_v28 as generic,safety_v3 as v,safety_v5 as paths,safety_v14 as store,safety_v27 as policy,safety_v36 as progress
from .distribution_safety import SafetyError,digest
from .core import GPBError
DESTINATIONS=policy.DESTINATIONS

def select(value):
    if value.strip().lower()=='all':return list(DESTINATIONS)
    result=set()
    for part in value.split(','):
        if not re.fullmatch('[1-5](?:-[1-5])?',part.strip()):raise SafetyError('Use all or numbers/ranges 1-5')
        a=part.strip().split('-');lo=int(a[0]);hi=int(a[-1])
        if hi<lo:raise SafetyError('Reversed range')
        result.update(DESTINATIONS[lo-1:hi])
    return [x for x in DESTINATIONS if x in result]

def identity(repository,version,workflow):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository) or any(x in ('.','..') for x in repository.split('/')):raise SafetyError('Invalid repository')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}',version):raise SafetyError('Invalid version')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+\.ya?ml',workflow):raise SafetyError('Invalid workflow')

def normalize_workflow(value):
    if value.startswith('.github/workflows/'):
        value=value[len('.github/workflows/'):]
    if not re.fullmatch(r'[A-Za-z0-9_.-]+\.ya?ml',value):raise SafetyError('Invalid workflow filename or path')
    return value

def checksum_file(folder,rows):
    matches=[p for p in folder.iterdir() if p.name.casefold()=='sha256sums.txt']
    if not matches:return None
    if len(matches)!=1 or matches[0].name!='SHA256SUMS.txt':raise SafetyError('Ambiguous checksum filename; use SHA256SUMS.txt')
    f=paths.regular(matches[0]);size=f.stat().st_size
    if not 0<size<=32768:raise SafetyError('Checksum file exceeds bounds or is empty')
    data=f.read_bytes()
    if len(data)!=size:raise SafetyError('Checksum file changed')
    try: lines=data.decode('utf-8-sig').splitlines()
    except UnicodeError:raise SafetyError('Checksum file must be UTF-8') from None
    expected={r['name']:r['sha256'] for r in rows};actual={}
    for line in lines:
        m=re.fullmatch(r'([A-Fa-f0-9]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]{0,150})',line)
        if not m or m[2] in actual:raise SafetyError('Malformed or duplicate checksum entry')
        actual[m[2]]=m[1].lower()
    if actual!=expected:raise SafetyError('Checksum file must match every artifact exactly')
    return {'name':f.name,'size':size,'sha256':hashlib.sha256(data).hexdigest()}

def inventory(folder):
    folder=v.root_path(folder);rows=[];seen=set();total=0
    for f in sorted(folder.iterdir()):
        f=paths.regular(f);name=f.name
        if name=="SHA256SUMS.txt":continue
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',name) or f.suffix.lower() not in ('.zip','.exe','.msix') or name.casefold() in seen:raise SafetyError('Select a folder containing only explicitly reviewed ZIP/EXE/MSIX artifacts')
        if re.match(r'(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)',name):raise SafetyError('Reserved artifact name')
        seen.add(name.casefold());size=f.stat().st_size;total+=size
        if len(seen)>20 or not 0<size<=1024**3 or total>1024**3:raise SafetyError('Artifact inventory exceeds bounds')
        rows.append({'name':name,'size':size,'sha256':digest(f)})
    if not rows:raise SafetyError('No artifacts')
    checksum_file(folder,rows)
    return rows

def prepare(root,repository,version,workflow,folder,selected,approval,tag=None,expected_source=None,expected_inventory=None):
    workflow=normalize_workflow(workflow)
    tag=version if tag is None else tag
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}',tag) or '..' in tag or tag.endswith(('.', '.lock')):raise SafetyError('Invalid explicit Git tag')
    identity(repository,version,workflow)
    if approval!='REVIEW GENERAL DISTRIBUTION':raise SafetyError('Explicit review approval required')
    if not selected or len(set(selected))!=len(selected) or not set(selected)<=set(DESTINATIONS):raise SafetyError('Invalid destinations')
    root=v.root_path(root);folder=v.root_path(folder)
    if folder.is_relative_to(root) or root.is_relative_to(folder):raise SafetyError('Independent artifact folder required')
    if any(k.upper().startswith('GIT_') for k in os.environ):raise SafetyError('Clear inherited Git overrides first')
    initial=inventory(folder);checksums=checksum_file(folder,initial)
    if expected_inventory is not None and (initial,checksums)!=expected_inventory:raise SafetyError('Saved artifact inventory changed; prepare a new reviewed profile')
    with progress.activity('Verify exact source and artifact attestations'):
        report=generic.generic_preview(root,repository,version,workflow,[folder/r['name'] for r in initial],'REVIEW ATTESTED DISTRIBUTION')
    if inventory(folder)!=initial or checksum_file(folder,initial)!=checksums or [{k:r[k] for k in ('name','size','sha256')} for r in report['artifacts']]!=initial:raise SafetyError('Artifact inventory changed')
    for r in report['artifacts']:
        findings=r['inspection'].get('findings',[])
        if any(f['rule']!='binary-not-fully-inspected' for f in findings):raise SafetyError('Unresolved archive findings')
    if expected_source is not None and report['source_sha']!=expected_source:raise SafetyError('Saved source commit changed; prepare a new reviewed profile')
    plan={'repository':report['repository'],'source_sha':report['source_sha'],'version':version,'git_tag':tag,'workflow':workflow,'checksum_file':checksums,'artifacts':initial,'selected':list(selected)}
    out={'plan':plan,'plan_sha256':previous.pub.fingerprint(plan),'attestation_receipt':Path(report['record']).name,'destinations':[],'formal_accepted':0,'release_ready':False,'public_mutations':False}
    for i,d in enumerate(selected,1):
        progress.progress(f'[{i}/{len(selected)}] Prepare {d}')
        row=policy.destination_gate(d,{})
        if d=='ghcr':row['proposed_target']='ghcr.io/'+repository.lower()+':'+version.removeprefix('v')
        if d=='github-release':row['proposed_target']=repository+'@'+tag
        if d=='microsoft-store':row['msix_candidates']=[r['name'] for r in initial if r['name'].lower().endswith('.msix')]
        if d=='winget':row['installer_candidates']=[r['name'] for r in initial if r['name'].lower().endswith('.exe')]
        out['destinations'].append(row|{'execution_authorized':False})
    out['record']=v.save('du05completion-general-plan',out);return out

def store_handoff(path,reserved_name,reserved_publisher):
    f=paths.regular(path)
    if f.suffix.lower()!='.msix' or not 0<f.stat().st_size<=1024**3:raise SafetyError('Bounded MSIX required')
    for x in (reserved_name,reserved_publisher):
        if not isinstance(x,str) or not x.strip() or len(x)>512 or any(ord(c)<32 for c in x):raise SafetyError('Enter identity from Partner Center')
    h=digest(f);archive=v.inspect_archive(f)
    if any(x['rule']!='binary-not-fully-inspected' for x in archive['findings']):raise SafetyError('Unresolved MSIX archive findings')
    row=store.msix_identity(f);sig=v.signature(f)
    if row['sha256']!=h or sig['sha256']!=h or digest(f)!=h:raise SafetyError('MSIX changed')
    match=row['identity']['Name']==reserved_name and row['identity']['Publisher']==reserved_publisher
    preview='preview' in row['identity']['Name'].lower() or 'preview' in row['identity']['Publisher'].lower()
    out={'identity':row['identity'],'sha256':h,'matches_entered_identity':match,'preview_identity_detected':preview,'signature_verified':sig['signature_verified'],'partner_center_identity_authenticated':False,'certification_verified':False,'submission_authorized':False,'public_mutations':False,'instructions':['Verify reserved identity directly in Partner Center','Build production package using reserved identity','Review applicable signing and security requirements','Run certification and isolated installation tests','Review listing, privacy and submission details in Partner Center','Submit only after destination-specific authorization'],'store_ready':False}
    out['record']=v.save('du05completion-store-handoff',out);return out

def development_export(root,repository,version,workflow,folder,tag,destination,approval,expected_source=None,expected_inventory=None):
    if approval!='EXPORT ATTESTED DEVELOPMENT FILES':raise SafetyError('Explicit development export approval required')
    dst=Path(destination)
    if not dst.is_absolute() or dst.exists() or dst.is_symlink():raise SafetyError('New absolute export directory required')
    parent=v.root_path(dst.parent);src=v.root_path(folder);repo=v.root_path(root)
    dst=parent/dst.name
    if any(dst.is_relative_to(x) or x.is_relative_to(dst) for x in (src,repo)):raise SafetyError('Export must be independent of source and artifact folders')
    report=prepare(root,repository,version,workflow,folder,['local'],'REVIEW GENERAL DISTRIBUTION',tag=tag,expected_source=expected_source,expected_inventory=expected_inventory)
    rows=report['plan']['artifacts'];checks=report['plan']['checksum_file']
    if inventory(src)!=rows or checksum_file(src,rows)!=checks:raise SafetyError('Input inventory changed')
    temp=Path(tempfile.mkdtemp(prefix='.dbp-export-',dir=parent))
    try:
        for row in rows:
            f=paths.regular(src/row['name']);target=temp/row['name']
            with f.open('rb') as a,target.open('xb') as b:shutil.copyfileobj(a,b)
            if target.stat().st_size!=row['size'] or digest(target)!=row['sha256']:raise SafetyError('Copied artifact mismatch')
        (temp/'SHA256SUMS.txt').write_text(''.join(r['sha256']+'  '+r['name']+'\n' for r in rows),encoding='ascii')
        if inventory(temp)!=rows or inventory(src)!=rows or checksum_file(src,rows)!=checks:raise SafetyError('Export verification failed')
        if dst.exists() or dst.is_symlink():raise SafetyError('Export destination appeared during verification')
        # mkdir reserves the exact name; exclusive file creation avoids replacement on every platform.
        dst.mkdir(exist_ok=False)
        for f in temp.iterdir():
            with f.open('rb') as a,(dst/f.name).open('xb') as b:shutil.copyfileobj(a,b)
        if inventory(dst)!=rows:raise SafetyError('Final export readback failed; directory retained for inspection')
        out={'plan_sha256':report['plan_sha256'],'files_verified':len(rows),'checksum_verified':True,'classification':'attested development export only','release_ready':False,'formal_accepted':0,'public_mutations':False}
        out['record']=v.save('du05ude-development-export',out);out['folder']=str(dst);return out
    finally:shutil.rmtree(temp)

def prompt_folder(label,artifacts=False):
    while True:
        x=input(label).strip().strip('"')
        if x.upper()=='CANCEL':raise KeyboardInterrupt
        try:
            if not Path(x).is_absolute():raise SafetyError('Enter an absolute folder path')
            p=v.root_path(x)
            if artifacts:inventory(p)
            return str(p)
        except (SafetyError,OSError) as e:print('Blocked: '+str(e) if isinstance(e,SafetyError) else 'Folder cannot be read; check permissions',flush=True)

def menu():
    while True:
        print('\nDBP UDE1 | verified development export and preparation | remote execution remains gated\n1. Prepare general attested distribution (select destinations)\n2. Examine MSIX against entered Partner Center identity\n3. Previous integration lifecycle\n4. Export attested development files (local only)\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='3':previous.menu();continue
            if n in ('1','4'):
                root=prompt_folder('Source repository folder (or CANCEL): ');repo=input('Exact GitHub owner/repository: ').strip();version=input('Package version: ').strip();tag=input('Exact Git tag (for example v1.2.0): ').strip();workflow=input('Attestation workflow filename or .github/workflows/ path: ').strip();folder=prompt_folder('Artifact folder (or CANCEL): ',True)
                if n=='1':
                    print('1 Local; 2 GitHub Release; 3 GHCR; 4 WinGet; 5 Microsoft Store')
                    selected=select(input('Destinations [all or ranges]: '));out=prepare(root,repo,version,workflow,folder,selected,input('Type REVIEW GENERAL DISTRIBUTION: ').strip(),tag=tag)
                else:out=development_export(root,repo,version,workflow,folder,tag,input('New absolute export folder: ').strip().strip('"'),input('Type EXPORT ATTESTED DEVELOPMENT FILES: ').strip())
            elif n=='2':out=store_handoff(input('MSIX path: ').strip().strip('"'),input('Reserved package Name: ').strip(),input('Reserved Publisher: ').strip())
            else:continue
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__+'; inspect local inputs'),flush=True)
