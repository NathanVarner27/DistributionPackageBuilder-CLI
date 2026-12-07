"""Independent destination preparation; publication remains fail-closed."""
import json, subprocess
from pathlib import Path
from . import safety_v14 as old, safety_v13 as profile, safety_v12 as ef, safety_v9 as life, safety_v10 as ci, safety_v11 as review, safety_v3 as v
from .distribution_safety import SafetyError
from . import installer_proposal as proposal

DEST={1:'GitHub Release',2:'GHCR',3:'Microsoft Store',4:'WinGet'}

def prepare(root, selected, approval):
    if approval!='REVIEW SELECTED DESTINATIONS': raise SafetyError('Explicit approval required')
    if not selected or any(type(n) is not int or n not in DEST for n in selected) or sorted(set(selected))!=selected: raise SafetyError('Invalid destination selection')
    _,sha,checks=life.source(root)
    if checks.get('passed') is not True: raise SafetyError('Shared CI gate failed')
    result={'source_sha':sha,'selected':selected,'results':{},'remote_mutations':False,'release_ready':False}
    for n in selected:
        if life.source(root)[1]!=sha: raise SafetyError('Shared source drift; stop all destinations')
        try:
            if n in (1,2):
                data=ci.release_plan(root)
            elif n==3: data=profile.store(root)
            else: data=ef.readiness(root)
            if data.get('source_sha')!=sha: raise SafetyError('Destination source drift')
            row={'status':'blocked for publication','review':data}
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            row={'status':'review failed','reason':str(e)}
        result['results'][str(n)]=row
        if life.source(root)[1]!=sha: raise SafetyError('Shared source drift; stop all destinations')
        result['checkpoint']=v.save('du05int3-destinations',result)
    return result

def menu():
    while True:
        print('\nDBP DU05INT3 | independent destination review | publication locked\n1. Existing lifecycle and evidence review\n2. Review selected destinations independently\n3. Generate ProjectShell unattended installer source proposal\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='1':old.menu();continue
            if n=='3':
                print(json.dumps(proposal.propose(profile.load_profile(),input('Existing proposal parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Type GENERATE REVIEWED INSTALLER PROPOSAL: ').strip()),indent=2));continue
            if n=='2':
                for k,s in DEST.items():print(f'{k}. {s}')
                raw=input('Select all or comma-separated numbers: ').strip().lower()
                selected=list(DEST) if raw=='all' else sorted(set(int(x.strip()) for x in raw.split(',')))
                print(json.dumps(prepare(profile.load_profile(),selected,input('Type REVIEW SELECTED DESTINATIONS: ').strip()),indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e)
