"""E/F local preparation, ordered review and fail-closed checkpoints."""
import json, re, shutil, subprocess, tempfile
from pathlib import Path
from . import safety_v11 as old, safety_v9 as life, safety_v10 as ci, safety_v3 as v, safety_v5 as p
from .distribution_safety import SafetyError, digest, linked
from . import winget_manifest as manifest

STEPS={1:'Source and CI',2:'Candidate receipt discovery',3:'Release and GHCR plan',4:'Store readiness',5:'WinGet readiness',6:'Final publication gate'}
REPO='NathanVarner27/ProjectShell'
URL='https://github.com/'+REPO+'/releases/download/v1.2.0/'+ci.EXE

def selection(s):
    if s.strip().lower()=='all': return list(STEPS)
    out=set()
    for part in s.split(','):
        part=part.strip()
        if not re.fullmatch('[1-6](?:-[1-6])?',part): raise SafetyError('Choose all or ranges 1-6')
        a,*b=map(int,part.split('-')); end=b[0] if b else a
        if end<a: raise SafetyError('Reversed range')
        out.update(range(a,end+1))
    return sorted(out)

def readiness(root):
    _,sha,_=life.source(root)
    found=old.discover(root)
    release=ci.release_plan(root)
    return {'source_sha':sha,'receipts':found,'installer_url_candidate':URL,'winget':shutil.which('winget'),'wingetcreate':shutil.which('wingetcreate'),'release_published':False,'release_plan':release,'blockers':['Production release and stable installer URL not verified','Silent and silent-with-progress switches not tested','Isolated install/uninstall acceptance outstanding','Package identifier uniqueness not verified','Final safety and submission approval outstanding'],'release_ready':False}

def draft(root,ci_record,build_record,parent,identifier,silent,progress,approval,*,privacy=None,schema=None):
    if approval!='PREPARE LOCAL WINGET DRAFT': raise SafetyError('Explicit draft approval required')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9][A-Za-z0-9-]*)+',identifier): raise SafetyError('Invalid package identifier')
    for s in (silent,progress):
        if not s or len(s)>200 or any(ord(c)<32 for c in s): raise SafetyError('Enter reviewed installer switches; do not guess')
        p.clean_text(s)
    sha,rows=old.candidates(root,ci_record,build_record)
    parent=v.root_path(parent); source=v.root_path(root).resolve()
    if parent.resolve().is_relative_to(source) or source.is_relative_to(parent.resolve()): raise SafetyError('Draft parent must be outside source')
    h=rows[ci.EXE]['sha256']; f=p.regular(rows[ci.EXE]['path'])
    if digest(f)!=h: raise SafetyError('Installer changed')
    check=manifest.projectshell_draft(parent,identifier,h,silent,progress,URL,privacy=privacy,schema=schema,publisher='NathanVarner27')
    result={**check,'source_sha':sha,'installer_sha256':h,'classification':'local draft only; switches owner supplied, not tested; URL proposed','release_ready':False,'submission_ready':False}
    result['record']=v.save('du05ef-winget-draft',result);return result

def validate(path,approval,*,privacy=None,schema=None):
    return manifest.validate_legacy(path,approval,privacy=privacy,schema=schema)

def prompt_privacy():
    return manifest.prompt_privacy(projectshell=True,ask=input)

def prompt_validate():
    path=input('WinGet three-manifest folder or installer manifest path: ').strip().strip('"')
    if not path:return {'schema_validation_passed':False,'diagnostic':'Cancelled.'}
    privacy=prompt_privacy()
    return validate(path,input('Type VALIDATE LOCAL MANIFEST: ').strip(),privacy=privacy)

def run_plan(root,steps,approval):
    if approval!='RUN SELECTED PREPARATION': raise SafetyError('Explicit preparation approval required')
    if not steps or sorted(set(steps))!=steps or any(i not in STEPS for i in steps): raise SafetyError('Invalid plan')
    _,sha,checks=life.source(root)
    result={'source_sha':sha,'selected':steps,'results':{},'remote_mutations':False,'release_ready':False}
    for i in steps:
        try:
            if life.source(root)[1]!=sha: raise SafetyError('Source drift')
            if i==1: data={'status':'verified','ci':checks}
            elif i==2: data={'status':'discovered','receipts':old.discover(root)}
            elif i==3: data={'status':'plan only','plan':ci.release_plan(root)}
            elif i==4: data={'status':'blocked','reason':'Store identity, signing and certification not accepted'}
            elif i==5: data={'status':'blocked','readiness':readiness(root)}
            else: data={'status':'blocked','reason':'Publication safety acceptance outstanding'}
        except (SafetyError,OSError,ValueError,KeyError,subprocess.SubprocessError) as e: data={'status':'blocked','reason':str(e)}
        result['results'][str(i)]=data
        result['checkpoint']=v.save('du05ef-plan',result)
        if data['status']=='blocked': break
    return result

def menu():
    root=ci.DEFAULT
    while True:
        print('\nDBP DU05-E/F — local WinGet and automation preparation | publication locked\nRepository: '+root+'\n1. Existing lifecycle management\n2. WinGet readiness\n3. Generate local WinGet draft\n4. Validate local manifest\n5. Run selected preparation stages\n6. Future distribution destinations\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='1':old.menu();continue
            if n=='2':r=readiness(root)
            elif n=='3':
                found=old.discover(root); a=old.choose(found['ci'],'CI'); b=old.choose(found['build'],'Build')
                r=draft(root,a,b,input('Existing draft parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Proposed package identifier: ').strip(),input('Reviewed silent switch: ').strip(),input('Reviewed silent-with-progress switch: ').strip(),input('Type PREPARE LOCAL WINGET DRAFT: ').strip(),privacy=prompt_privacy())
            elif n=='4':r=prompt_validate()
            elif n=='5':
                for i,s in STEPS.items():print(f'{i}. {s}')
                steps=selection(input('Select all or ranges: '));print('Selected:',steps,'; stops at first blocker; no remote writes')
                r=run_plan(root,steps,input('Type RUN SELECTED PREPARATION: ').strip())
            elif n=='6': print('\n'.join(p.FUTURE));continue
            else:continue
            print(json.dumps(r,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e)
