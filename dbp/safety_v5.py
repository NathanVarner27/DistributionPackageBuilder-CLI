"""DU05-A: selectable, fail-closed distribution preparation. No remote writes."""
import json, os, re, shutil, subprocess, sys
from pathlib import Path
from . import safety_v3 as v, safety_v4 as b, safety_v2 as v2
from .distribution_safety import SafetyError, linked, digest, PATTERNS

STEPS={1:'Repository and metadata review',2:'Distribution review',3:'Local export',4:'GitHub release preparation',5:'GHCR preparation',6:'Microsoft Store preparation',7:'WinGet preparation'}
FUTURE=('Steam / SteamPipe','itch.io / Butler','Epic Games Store','Chocolatey','Scoop','PyPI','npm','NuGet','PowerShell Gallery','Docker Hub','SourceForge','GitLab','Gitea / Forgejo','Homebrew','Flathub','Snap Store','Google Play','Apple App Store','SFTP / independent websites','AWS S3 / Azure Storage / Cloudflare R2')

def selection(value):
    value=value.strip().lower()
    if value=='all': return list(STEPS)
    result=set()
    for part in value.split(','):
        if not re.fullmatch(r'[1-7](?:-[1-7])?',part.strip()): raise SafetyError('Use all, a number, comma-separated numbers, or ascending ranges 1-7')
        nums=list(map(int,part.strip().split('-')))
        if len(nums)==2 and nums[0]>nums[1]: raise SafetyError('Reversed range')
        result.update(range(nums[0],nums[-1]+1))
    return sorted(result)

def regular(p):
    p=Path(p)
    if not p.is_absolute() or not p.is_file() or any(linked(x) for x in (p,*p.parents) if x.exists()): raise SafetyError('Absolute non-linked file required')
    return p

def readjson(p):
    p=regular(p)
    if p.stat().st_size>2*1024**2: raise SafetyError('JSON exceeds review limit')
    return json.loads(p.read_text(encoding='utf-8-sig'))

def reviewed_assets(record):
    p=regular(record)
    if p.parent.resolve()!=v.state().resolve() or not p.name.startswith('projectshell-build-'): raise SafetyError('Select DBP local build receipt')
    r=readjson(p)
    if r.get('repository')!=b.REPO or r.get('source_sha_claim')!=b.REV or r.get('release_ready') is not False: raise SafetyError('Unrecognized development receipt')
    folder=v.root_path(r['output_folder']); expected={'ProjectShell-v1.2.0-Windows-x64.zip','ProjectShell-v1.2.0-Windows-x64-Setup.exe','ProjectShell-v1.2.0-Windows-x64-DU04-UNSIGNED.msix'}
    if set(r['artifacts'])!=expected: raise SafetyError('Unexpected artifact inventory')
    rows=[]
    for name,sha in sorted(r['artifacts'].items()):
        a=regular(folder/name); m=regular(folder/(name+'.manifest.json')); d=readjson(m)
        if not re.fullmatch(r'[a-f0-9]{64}',sha) or digest(a)!=sha or d.get('sha256')!=sha or d.get('artifact')!=name or d.get('size')!=a.stat().st_size or d.get('source_sha_claim')!=b.REV: raise SafetyError('Artifact or manifest mismatch: '+name)
        rows.append((a,m,sha,digest(m)))
    return r,rows

def export(rows,destination):
    dst=Path(destination)
    if not dst.is_absolute() or dst.exists() or any(linked(x) for x in dst.parents if x.exists()): raise SafetyError('New absolute non-linked export directory required')
    for a,m,sha,msha in rows:
        if dst.is_relative_to(a.parent) or a.parent.is_relative_to(dst): raise SafetyError('Export must be outside input directory')
    for a,m,sha,msha in rows:
        for src,expected in ((a,sha),(m,msha)):
            if digest(regular(src))!=expected: raise SafetyError('Input changed: '+src.name)
    dst.mkdir(parents=True,exist_ok=False)
    for a,m,sha,msha in rows:
        for src,expected in ((a,sha),(m,msha)):
            if digest(regular(src))!=expected: raise SafetyError('Input changed: '+src.name)
            with src.open('rb') as f,(dst/src.name).open('xb') as g: shutil.copyfileobj(f,g)
            if digest(dst/src.name)!=expected: raise SafetyError('Export verification failed')
    return {'folder':str(dst),'files':len(rows)*2,'classification':'unsigned development candidates; not publication approved'}

def clean_text(value):
    if not isinstance(value,str) or len(value)>50000 or any(re.search(p,value.encode()) for p in PATTERNS.values()): raise SafetyError('Metadata contains restricted content or exceeds limit')
    return value

def metadata(repo):
    a=v2.audit(repo,True)
    if a['repository'].lower()!=b.REPO.lower(): raise SafetyError('Repository identity mismatch')
    r=v.run('gh',['repo','view',b.REPO,'--json','nameWithOwner,description,homepageUrl,repositoryTopics,defaultBranchRef'],timeout=60)
    if r.returncode: raise SafetyError('GitHub metadata query failed')
    d=json.loads(r.stdout)
    if d.get('nameWithOwner','').lower()!=b.REPO.lower(): raise SafetyError('GitHub metadata identity mismatch')
    # Do not persist arbitrary remote descriptions or topic data in receipts.
    return a,d

def plans(steps,repo,record,dest,description,notes,tag,approval):
    if approval!='PREPARE SELECTED': raise SafetyError('Explicit preparation approval required')
    if not steps or any(n not in STEPS for n in steps): raise SafetyError('Invalid selection')
    description=clean_text(description); notes=clean_text(notes)
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',tag) or tag!='v1.2.0': raise SafetyError('Tag must match reviewed candidate v1.2.0')
    if not Path(repo).is_absolute(): raise SafetyError('Absolute repository folder required')
    repo=v.root_path(repo)
    r,rows=reviewed_assets(record)
    a=v2.audit(repo,True)
    if a['repository'].lower()!=b.REPO.lower() or a['dirty'] or a['head']!=b.REV or not a.get('head_matches_remote'): raise SafetyError('Clean synchronized reviewed revision required')
    result={'repository':b.REPO,'source_sha':b.REV,'tag_candidate':tag,'selected_steps':steps,'results':{},'remote_mutations':False,'release_ready':False}
    for n in steps:
        print('PREPARE:',STEPS[n],flush=True)
        if n==1:
            audit,meta=metadata(repo); print(json.dumps(meta,indent=2)); result['results'][str(n)]={'status':'reviewed','repository':audit,'proposed_description':description,'documentation':'README/changelog changes require reviewed commit and rebuild if packaged'}
        elif n==2:
            manifests=[str(next(m for p,m,_,_ in rows if p.suffix=='.'+k)) for k in ('zip','exe','msix')]
            result['results'][str(n)]=v.distribution_review(manifests,repo,b.REPO)
        elif n==3: result['results'][str(n)]=export(rows,dest)
        elif n==4: result['results'][str(n)]={'status':'plan only','title':'ProjectShell v1.2.0','tag':tag,'notes':notes,'assets':[p.name for p,_,_,_ in rows],'blockers':['review existing tag/drafts','runtime acceptance','trusted provenance','publication gate']}
        elif n==5: result['results'][str(n)]={'status':'plan only','package_candidate':'ghcr.io/nathanvarner27/projectshell:1.2.0','assets':[p.name for p,_,_,_ in rows],'blockers':['package identity and permissions review','trusted provenance','publication gate','remote retrieval verification']}
        elif n==6: result['results'][str(n)]={'status':'plan only','blockers':['Partner Center product identity and first publication','Store-compatible package and certification','signing/installer requirements','publication approval'],'url':'https://partner.microsoft.com/dashboard'}
        elif n==7: result['results'][str(n)]={'status':'plan only','blockers':['stable HTTPS installer URL','installer switches and unattended install test','package identifier and manifest validation','submission approval'],'url':'https://learn.microsoft.com/windows/package-manager/package/manifest'}
        # Each stage receipt is local; any failure stops later stages.
        result['checkpoint']=v.save('du05-preparation',result)
    return result

def readiness():
    d=v.deps()
    for name in ('clang-cl','lld-link'):
        try: d[name]={'path':b.compiler(name),'status':'located'}
        except SafetyError: d[name]={'status':'missing','catalogue_package':'LLVM.LLVM'}
    for name in ('msstore','wingetcreate','winget'):
        d[name]={'path':shutil.which(name),'status':'located' if shutil.which(name) else 'missing or not on PATH'}
    return d

def menu():
    while True:
        print('\nDBP DU05-A — Guided distribution preparation | remote writes locked\n1. Run all preparation stages or selected range\n2. Review dependency readiness\n3. Existing build / advanced safety tools\n4. Future distribution destinations\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='3': b.menu(); continue
            if n=='4': print('\n'.join('Planned — '+x for x in FUTURE)); continue
            if n=='2': print(json.dumps(readiness(),indent=2)); continue
            if n!='1': print('Invalid selection'); continue
            for i,s in STEPS.items(): print(str(i)+'. '+s)
            steps=selection(input('Select all, number(s), or ranges (e.g. 1-3,5): '))
            repo=input('Repository folder: ').strip().strip('"'); record=input('Existing build receipt: ').strip().strip('"')
            dest=input('New export directory: ').strip().strip('"') if 3 in steps else ''
            description=input('Proposed repository description (blank unchanged): ') if 1 in steps else ''
            notes=input('Proposed release notes (blank for later review): ') if 4 in steps else ''
            print('Selected:',', '.join(STEPS[i] for i in steps),'\nOnline read checks and local scans/export only. No remote mutation.')
            print(json.dumps(plans(steps,repo,record,dest,description,notes,'v1.2.0',input('Type PREPARE SELECTED: ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
