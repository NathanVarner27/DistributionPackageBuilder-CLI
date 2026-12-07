"""ProjectShell CI evidence retrieval and distribution planning. No remote writes."""
import io, json, os, re, stat, subprocess, uuid, zipfile
from pathlib import Path
from . import safety_v9 as prev, safety_v7 as git, safety_v6 as meta, safety_v3 as v, safety_v5 as p
from .distribution_safety import SafetyError, digest, linked
BUNDLE='ProjectShell-v1.2.0-release-unsigned'
ZIP='ProjectShell-v1.2.0-Windows-x64.zip'
EXE='ProjectShell-v1.2.0-Windows-x64-Setup.exe'
NAMES={ZIP,EXE,'SHA256SUMS.txt'}
MAX=64*1024*1024

def destination(parent, prefix):
    parent=Path(parent)
    if not parent.is_absolute() or not parent.is_dir() or any(linked(x) for x in (parent,*parent.parents)): raise SafetyError('Existing absolute non-linked parent required')
    out=parent/(prefix+'-'+uuid.uuid4().hex[:16])
    if out.exists() or out.is_symlink(): raise SafetyError('Destination already exists')
    return out

def select_bundle(ci, rows):
    runs=[x['run'] for x in ci['workflows'] if x['workflow']=='installer-build.yml' and x['passed']]
    if not ci['passed'] or len(runs)!=1: raise SafetyError('Successful exact installer CI required')
    run=runs[0]
    if run['headSha']!=ci['commit'] or run['event']!='push' or run['status']!='completed' or run['conclusion']!='success': raise SafetyError('Installer run mismatch')
    matches=[x for x in rows if x.get('name')==BUNDLE]
    if len(matches)!=1: raise SafetyError('Missing or ambiguous CI artifact bundle')
    a=matches[0]; w=a.get('workflow_run') or {}
    if a.get('expired') is not False or w.get('id')!=run['databaseId'] or w.get('head_sha')!=ci['commit'] or w.get('head_branch')!='main': raise SafetyError('Expired or mismatched CI bundle')
    if type(a.get('id')) is not int or a['id']<=0 or type(a.get('size_in_bytes')) is not int or not 0<a['size_in_bytes']<=MAX: raise SafetyError('Invalid bundle identity or size')
    return {'artifact_id':a['id'],'run_id':run['databaseId'],'size':a['size_in_bytes'],'name':BUNDLE}

def inventory(root):
    root,sha,ci=prev.source(root)
    run=next(x['run'] for x in ci['workflows'] if x['workflow']=='installer-build.yml')
    data=prev.api('actions/runs/'+str(run['databaseId'])+'/artifacts?per_page=100')
    rows=data['artifacts']
    if data['total_count']!=len(rows): raise SafetyError('Incomplete artifact inventory')
    return {'source_sha':sha,'bundle':select_bundle(ci,rows),'release_ready':False}

def unpack(raw, out):
    if len(raw)>MAX: raise SafetyError('Archive exceeds limit')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        if len(entries)!=3 or {x.filename for x in entries}!=NAMES: raise SafetyError('Unexpected archive inventory')
        if any(x.is_dir() or x.flag_bits&1 or stat.S_IFMT(x.external_attr>>16) not in (0,stat.S_IFREG) or x.file_size<=0 for x in entries) or sum(x.file_size for x in entries)>MAX: raise SafetyError('Unsafe archive entry')
        sums=z.read('SHA256SUMS.txt').decode('ascii').splitlines(); expected={}
        for line in sums:
            match=re.fullmatch(r'([0-9a-f]{64}) [ *]([^/\\]+)',line)
            if not match or match[2] in expected: raise SafetyError('Invalid checksum inventory')
            expected[match[2]]=match[1]
        if set(expected)!={ZIP,EXE}: raise SafetyError('Missing checksum')
        import hashlib
        blobs={name:z.read(name) for name in NAMES}
        if any(hashlib.sha256(blobs[name]).hexdigest()!=h for name,h in expected.items()): raise SafetyError('CI checksum mismatch')
    out.mkdir(exist_ok=False)
    for name,data in blobs.items():
        with (out/name).open('xb') as f: f.write(data)
    return expected

def retrieve(root,parent,plan,approval):
    if approval!='RETRIEVE REVIEWED CI EVIDENCE': raise SafetyError('Explicit retrieval approval required')
    if inventory(root)!=plan: raise SafetyError('CI inventory changed')
    out=destination(parent,'ProjectShell-CI')
    env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat'); env.pop('GH_REPO',None)
    r=v.run('gh',['api','repos/'+meta.REPO+'/actions/artifacts/'+str(plan['bundle']['artifact_id'])+'/zip','--method','GET'],timeout=180,env=env)
    if r.returncode: raise SafetyError('CI archive retrieval failed')
    hashes=unpack(r.stdout,out)
    evidence=[]
    for name in (ZIP,EXE):
        a=prev.attest(root,out/name)
        if a['sha256']!=hashes[name] or a['source_sha']!=plan['source_sha'] or a['attestation_verified'] is not True: raise SafetyError('CI attestation mismatch; files retained for review')
        evidence.append(a)
    if inventory(root)!=plan: raise SafetyError('CI source changed; evidence retained only')
    result={'repository':meta.REPO,'source_sha':plan['source_sha'],'bundle':plan['bundle'],'folder':str(out),'attestations':evidence,'release_ready':False,'classification':'unsigned CI evidence; not publication approved'}
    result['record']=v.save('du05bc3c-ci-evidence',result); return result

def release_plan(root):
    root,sha,ci=prev.source(root)
    drafts=[]
    for tag in ('v1.2.0','dbp-v1.2.0-acceptance-01'):
        d=meta.draft(tag)
        drafts.append({'tag':tag,'title':d['name'],'draft':True,'assets':[{'name':a['name'],'size':a.get('size')} for a in d['assets']],'url':d['url']})
    local=git.txt(root,'tag','--list','v1.2.0'); remote=git.txt(root,'ls-remote','--tags','origin','refs/tags/v1.2.0','refs/tags/v1.2.0^{}')
    return {'repository':meta.REPO,'source_sha':sha,'local_tag':local,'remote_tag':remote,'drafts':drafts,'ghcr_candidate':'ghcr.io/nathanvarner27/projectshell:1.2.0','ghcr_status':'proposed destination only; not queried or approved','blockers':['Full distribution safety acceptance outstanding','Signature and runtime acceptance outstanding','Explicit publication approval outstanding'],'release_ready':False}

def receipts(root):
    _,sha,_=prev.source(root); rows=[]
    state=v.state()
    if state.exists():
        v.root_path(state)
        for f in sorted(state.glob('du05bc3b-build-*.json')):
            try:
                r=p.readjson(f)
                if r.get('source_sha_claim')==sha and r.get('repository')==meta.REPO and r.get('release_ready') is False: rows.append(str(f))
            except (OSError,ValueError,SafetyError): continue
    return {'source_sha':sha,'candidate_receipts':rows,'note':'Receipt discovery only; use existing export operation to revalidate contents.'}

def menu():
    root=None
    while True:
        print('\nDBP DU05-B/C3C1 — CI evidence and distribution plan | publication locked\nRepository: '+(root or '[not selected]')+'\n1. Existing lifecycle management\n2. Select repository (session)\n3. Inspect official CI bundle\n4. Retrieve and verify both CI attestations\n5. Examine release drafts and version tag\n6. Locate current build receipts\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1': prev.menu(); continue
            if n=='2':
                candidate=input('Absolute repository folder (Enter cancels): ').strip().strip('"')
                if not candidate: continue
                if not Path(candidate).is_absolute(): raise SafetyError('Enter an absolute repository folder.')
                prev.source(candidate); root=candidate; continue
            if n in ('3','4','5','6') and root is None:
                print('Select a repository first (option 2).'); continue
            if n=='3': result=inventory(root)
            elif n=='4':
                plan=inventory(root); print(json.dumps(plan,indent=2)); parent=input('Existing download parent [Downloads]: ').strip().strip('"') or str(Path.home()/'Downloads'); result=retrieve(root,parent,plan,input('Type RETRIEVE REVIEWED CI EVIDENCE: ').strip())
            elif n=='5': result=release_plan(root)
            elif n=='6': result=receipts(root)
            else: continue
            print(json.dumps(result,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile) as e: print('Blocked:',e)
