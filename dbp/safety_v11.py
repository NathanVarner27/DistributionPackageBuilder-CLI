"""BC3C2 release candidate examination. No remote mutation; fail closed."""
import json, re, shutil, subprocess, tempfile, zipfile
from pathlib import Path
from . import safety_v10 as ci, safety_v9 as life, safety_v3 as v, safety_v5 as p, safety_v6 as meta
from .distribution_safety import SafetyError, digest, linked

MSIX='ProjectShell-v1.2.0-Windows-x64-DU04-UNSIGNED.msix'
TAG='v1.2.0'

def receipt(path,prefix):
    f=p.regular(path)
    if f.parent.resolve()!=v.state().resolve() or not f.name.startswith(prefix+'-') or f.suffix!='.json': raise SafetyError('Select a matching DBP receipt in its local state directory')
    return p.readjson(f)

def discover(root):
    _,sha,_=life.source(root); result={'ci':[],'build':[]}
    state=v.state()
    if state.exists():
        v.root_path(state)
        for key,prefix,field in [('ci','du05bc3c-ci-evidence','source_sha'),('build','du05bc3b-build','source_sha_claim')]:
            for f in sorted(state.glob(prefix+'-*.json')):
                try:
                    r=receipt(f,prefix)
                    if r.get(field)==sha and r.get('repository')==meta.REPO: result[key].append(str(f))
                except (OSError,ValueError,SafetyError): continue
    return result

def candidates(root,ci_record,build_record):
    _,sha,_=life.source(root)
    e=receipt(ci_record,'du05bc3c-ci-evidence'); b=receipt(build_record,'du05bc3b-build')
    if e.get('source_sha')!=sha or b.get('source_sha_claim')!=sha or any(x.get('repository')!=meta.REPO for x in (e,b)): raise SafetyError('Receipt repository or revision mismatch')
    folder=v.root_path(e['folder']); rows={}
    for a in e['attestations']:
        f=p.regular(a['artifact']); h=a['sha256']
        if f.parent.resolve()!=folder.resolve() or f.name not in (ci.ZIP,ci.EXE) or f.name in rows or not re.fullmatch('[0-9a-f]{64}',h) or digest(f)!=h: raise SafetyError('CI artifact mismatch')
        fresh=life.attest(root,f)
        if fresh.get('attestation_verified') is not True or fresh.get('source_sha')!=sha or fresh.get('sha256')!=h: raise SafetyError('Fresh attestation mismatch')
        rows[f.name]={'path':str(f),'sha256':h,'provenance':'verified CI attestation'}
    if set(rows)!={ci.ZIP,ci.EXE}: raise SafetyError('Both CI artifacts required')
    folder=v.root_path(b['output_folder']); f=p.regular(folder/MSIX); h=b['artifacts'][MSIX]; m=p.readjson(folder/(MSIX+'.manifest.json'))
    if not re.fullmatch('[0-9a-f]{64}',h) or digest(f)!=h or m.get('sha256')!=h or m.get('artifact')!=MSIX or m.get('size')!=f.stat().st_size or m.get('source_sha_claim')!=sha: raise SafetyError('MSIX manifest mismatch')
    rows[MSIX]={'path':str(f),'sha256':h,'provenance':'local development receipt only'}
    return sha,rows

def compare_assets(rows,assets):
    result=[]; seen=set()
    for a in assets:
        name=a['name']
        if name in seen: raise SafetyError('Duplicate remote asset names')
        seen.add(name); h=a.get('digest')
        status='preserve unrelated asset'
        if name in rows: status='matches' if h=='sha256:'+rows[name]['sha256'] else 'different or unverified; replacement needs approval'
        elif name=='SHA256SUMS.txt': status='checksum inventory requires regeneration'
        result.append({'name':name,'digest':h,'status':status})
    return result

def review(root,ci_record,build_record,approval):
    if approval!='EXAMINE RELEASE CANDIDATES': raise SafetyError('Explicit examination approval required')
    sha,rows=candidates(root,ci_record,build_record)
    with tempfile.TemporaryDirectory(prefix='dbp-release-review-') as d:
        dest=Path(d)
        for name,row in rows.items():
            f=dest/name; shutil.copyfile(p.regular(row['path']),f)
            if digest(f)!=row['sha256']: raise SafetyError('Copy hash mismatch')
        scans=v.scanners(dest); local=v.local_scan(dest,artifact=True)
        inspection={name:v.inspect_archive(dest/name) for name in (ci.ZIP,MSIX)}
        signatures={name:v.signature(dest/name) for name in (ci.EXE,MSIX)}
        if any(digest(dest/name)!=row['sha256'] or digest(p.regular(row['path']))!=row['sha256'] for name,row in rows.items()): raise SafetyError('Candidate changed during examination')
    plan=ci.release_plan(root)
    if plan['source_sha']!=sha: raise SafetyError('Source drift')
    # REST release list includes drafts for authorized owner; exact tag and draft required.
    releases=life.api('releases?per_page=100')
    if len(releases)>=100: raise SafetyError('Release inventory may be incomplete')
    matching=[r for r in releases if r.get('tag_name')==TAG and r.get('draft') is True]
    if len(matching)!=1: raise SafetyError('Production draft identity ambiguous or missing')
    r=matching[0]
    assets=life.api('releases/'+str(int(r['id']))+'/assets?per_page=100')
    if len(assets)>=100: raise SafetyError('Asset inventory may be incomplete')
    result={'source_sha':sha,'candidates':rows,'scans':scans,'local_scan':local,'archive_inspection':inspection,'signatures':signatures,'production_draft_id':r['id'],'draft_assets':compare_assets(rows,assets),'release_plan':plan,'release_ready':False,'blockers':['Full 13-control owner acceptance outstanding','Isolated runtime/install/uninstall evidence outstanding','Scanner coverage and freshness review outstanding','Binary inspection and signature policy outstanding','MSIX is not production eligible','Explicit publication approval outstanding']}
    result['record']=v.save('du05bc3c2-review',result); return result

def choose(paths,label):
    if not paths: raise SafetyError('No current '+label+' receipt')
    for i,path in enumerate(paths,1): print(str(i)+'. '+path)
    value=input(label+' receipt number [1 if unique]: ').strip()
    if not value and len(paths)==1: return paths[0]
    if not value.isdecimal() or not 1<=int(value)<=len(paths): raise SafetyError('Invalid receipt selection')
    return paths[int(value)-1]

def menu():
    root=ci.DEFAULT
    while True:
        print('\nDBP DU05-B/C3C2 — release candidate examination | publication locked\nRepository: '+root+'\n1. Existing CI evidence and lifecycle management\n2. Select repository (session)\n3. Discover current CI and build receipts\n4. Examine release candidates and existing draft assets\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1': ci.menu(); continue
            if n=='2':
                candidate=input('Absolute repository folder: ').strip().strip('"'); life.source(candidate); root=candidate; continue
            if n=='3': result=discover(root)
            elif n=='4':
                found=discover(root); e=choose(found['ci'],'CI'); b=choose(found['build'],'Build'); result=review(root,e,b,input('Type EXAMINE RELEASE CANDIDATES: ').strip())
            else: continue
            print(json.dumps(result,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile) as e: print('Blocked:',e)
