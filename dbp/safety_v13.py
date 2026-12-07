"""Integrated preparation console. No publication authorization is issued here."""
import json, os, tempfile, shutil, subprocess
from pathlib import Path
from . import safety_v12 as ef, safety_v11 as review, safety_v10 as ci, safety_v9 as life, safety_v3 as v, safety_v5 as p
from .distribution_safety import SafetyError, digest, linked

def profile_path():
    folder=v.state();
    if any(linked(x) for x in (folder,*folder.parents) if x.exists()): raise SafetyError('Linked state directory')
    folder.mkdir(parents=True,exist_ok=True); v.root_path(folder)
    return folder/'integrated-profile.json'

def load_profile():
    f=profile_path()
    if not f.exists(): return ci.DEFAULT
    row=p.readjson(f)
    if row.get('repository')!=ef.REPO or not Path(row['root']).is_absolute(): raise SafetyError('Invalid saved profile')
    return row['root']

def save_profile(root,approval):
    if approval!='SAVE REVIEWED PROFILE': raise SafetyError('Explicit profile approval required')
    if not Path(root).is_absolute(): raise SafetyError('Absolute repository folder required')
    root,sha,_=life.source(root); f=profile_path()
    if f.exists(): p.regular(f)
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf8',dir=f.parent,delete=False) as t:
        json.dump({'repository':ef.REPO,'root':str(root),'last_reviewed_sha':sha},t); name=t.name
    os.replace(name,f)
    return {'profile':str(f),'source_sha':sha}

def history(root):
    _,sha,_=life.source(root); rows=[]
    for f in sorted(v.state().glob('du05ef-plan-*.json')):
        try:
            r=review.receipt(f,'du05ef-plan')
            if r.get('source_sha')==sha and r.get('remote_mutations') is False and r.get('release_ready') is False:
                rows.append({'path':str(f),'selected':r['selected'],'results':{k:x['status'] for k,x in r['results'].items()}})
        except (SafetyError,OSError,ValueError,KeyError,TypeError): continue
    return rows

def replay(root,path,approval):
    if approval!='REVALIDATE SAVED PLAN': raise SafetyError('Explicit revalidation approval required')
    _,sha,_=life.source(root); r=review.receipt(path,'du05ef-plan')
    if r.get('source_sha')!=sha or r.get('remote_mutations') is not False or r.get('release_ready') is not False: raise SafetyError('Stale or invalid plan')
    # Re-run read-only evidence; never trust a saved success or skip a safety gate.
    return ef.run_plan(root,r['selected'],'RUN SELECTED PREPARATION')

def stage_release(root,a,b,parent,approval):
    if approval!='STAGE LOCAL RELEASE CANDIDATES': raise SafetyError('Explicit local staging approval required')
    if not Path(parent).is_absolute(): raise SafetyError('Absolute output parent required')
    sha,rows=review.candidates(root,a,b); parent=v.root_path(parent).resolve(); source=v.root_path(root).resolve()
    if parent.is_relative_to(source) or source.is_relative_to(parent): raise SafetyError('Choose parent outside repository')
    for name in (ci.ZIP,ci.EXE):
        f=p.regular(rows[name]['path']); h=rows[name]['sha256']
        if f.name!=name or digest(f)!=h: raise SafetyError('Candidate mismatch')
    out=Path(tempfile.mkdtemp(prefix='DBP-Release-REVIEW-',dir=parent)); hashes={}
    for name in (ci.ZIP,ci.EXE):
        f=p.regular(rows[name]['path']); h=rows[name]['sha256']; shutil.copyfile(f,out/name)
        if digest(out/name)!=h or digest(f)!=h: raise SafetyError('Candidate changed; incomplete local staging')
        hashes[name]=h
    (out/'SHA256SUMS.txt').write_bytes(''.join(h+'  '+n+'\n' for n,h in sorted(hashes.items())).encode('ascii'))
    hashes['SHA256SUMS.txt']=digest(out/'SHA256SUMS.txt')
    if life.source(root)[1]!=sha: raise SafetyError('Source drift; staging not accepted')
    result={'repository':ef.REPO,'source_sha':sha,'folder':str(out),'hashes':hashes,'msix_excluded':True,'release_ready':False,'remote_mutations':False}
    result['record']=v.save('du05integrated-stage',result); return result

def store(root):
    _,sha,_=life.source(root)
    return {'source_sha':sha,'tools':{n:shutil.which(n) for n in ('msstore','winget','wingetcreate')},'blockers':['Partner Center identity and account not verified','MSIX signing and certification not accepted'],'release_ready':False}

def pair(root):
    found=review.discover(root); return review.choose(found['ci'],'CI'),review.choose(found['build'],'Build')

def menu():
    root=ci.DEFAULT
    try: root=load_profile()
    except (SafetyError,OSError,ValueError,KeyError,TypeError) as e: print('Profile unavailable:',e)
    while True:
        print('\nDBP DU05 Integrated preparation | publication locked\nRepository: '+root+'\n1. Select and save reviewed project\n2. Existing lifecycle management\n3. Review candidates\n4. Stage local release ZIP/EXE/checksums\n5. GitHub Release and GHCR plan\n6. Microsoft Store readiness\n7. WinGet readiness\n8. Generate local WinGet draft\n9. Validate local WinGet manifest\n10. Automated preparation\n11. Checkpoint history and revalidation\n12. Dependencies / Catalogue review\n13. Future distribution support\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0': return
            if n=='1':
                candidate=input('Absolute reviewed repository folder: ').strip().strip('"'); r=save_profile(candidate,input('Type SAVE REVIEWED PROFILE: ').strip()); root=candidate
            elif n=='2': ef.menu(); continue
            elif n=='3':
                a,b=pair(root); r=review.review(root,a,b,input('Type EXAMINE RELEASE CANDIDATES: ').strip())
            elif n=='4':
                a,b=pair(root); r=stage_release(root,a,b,input('Existing output parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Type STAGE LOCAL RELEASE CANDIDATES: ').strip())
            elif n=='5': r=ci.release_plan(root)
            elif n=='6': r=store(root)
            elif n=='7': r=ef.readiness(root)
            elif n=='8':
                a,b=pair(root); r=ef.draft(root,a,b,input('Existing draft parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Proposed package identifier: ').strip(),input('Reviewed silent switch: ').strip(),input('Reviewed silent-with-progress switch: ').strip(),input('Type PREPARE LOCAL WINGET DRAFT: ').strip())
            elif n=='9': r=ef.validate(input('Manifest path: ').strip().strip('"'),input('Type VALIDATE LOCAL MANIFEST: ').strip())
            elif n=='10':
                for i,s in ef.STEPS.items(): print(f'{i}. {s}')
                steps=ef.selection(input('Select all or ranges: ')); print('Selected:',steps); r=ef.run_plan(root,steps,input('Type RUN SELECTED PREPARATION: ').strip())
            elif n=='11':
                rows=history(root); print(json.dumps(rows,indent=2)); choice=input('Revalidate checkpoint number (Enter to return): ').strip()
                if not choice: continue
                if not choice.isdecimal() or not 1<=int(choice)<=len(rows): raise SafetyError('Invalid checkpoint selection')
                r=replay(root,rows[int(choice)-1]['path'],input('Type REVALIDATE SAVED PLAN: ').strip())
            elif n=='12': r={'tools':v.deps(),'catalogue_review':v.request_dependencies(),'winget':shutil.which('winget'),'wingetcreate':shutil.which('wingetcreate'),'preview_only':True}
            elif n=='13': print('\n'.join(p.FUTURE)); continue
            else: continue
            print(json.dumps(r,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
