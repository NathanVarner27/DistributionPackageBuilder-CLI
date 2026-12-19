"""Unified session and bounded preparation automation; never grants publication authority."""
import json,subprocess
from pathlib import Path
from . import safety_v43 as handoff,safety_v42 as github,safety_v41 as ghcr,safety_v40 as profiles
from .distribution_safety import SafetyError
from .core import GPBError
from .github_signing import GITHUB_SIGNING_NOTE
m=profiles.m;v=m.v

def batch(profile,folder,selected,approval,draft_id=None):
    if approval!='PREPARE SELECTED DESTINATIONS':raise SafetyError('Explicit batch preparation approval required')
    if not selected or len(set(selected))!=len(selected) or not set(selected)<=set(m.DESTINATIONS):raise SafetyError('Invalid destination selection')
    result={'profile':profile,'folder':folder,'selected':list(selected),'completed':[], 'execution_authorized':False,'public_mutations':False}
    for d in selected:
        try:
            if d=='ghcr':
                p=ghcr.prepare(profile,folder,'REVIEW INDEPENDENT GHCR PLAN'); row={'plan_record':v.save('du05ude3-ghcr-plan',p),'template':v.save('du05ude3-ghcr-review-template',ghcr.template(p))}
            elif d=='github-release':
                if not isinstance(draft_id,int) or draft_id<=0:raise SafetyError('Exact existing draft ID required')
                p=github.prepare(profile,folder,draft_id,'REVIEW GENERAL GITHUB RELEASE');row={'plan_record':v.save('du05ude4-github-plan',p),'template':v.save('du05ude4-github-review-template',github.template(p))}
            else:
                p=profiles.prepare_saved(profile,folder,[d],'REVIEW SAVED DISTRIBUTION');row={'plan_record':p['record'],'scope':'General preparation only; destination-specific inputs and review outstanding'}
            result['completed'].append({'destination':d,**row,'execution_authorized':False})
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            result['blocked']={'destination':d,'reason':str(e) if isinstance(e,SafetyError) else type(e).__name__};break
        v.save('du05ude6-batch-progress',result)
    result['all_prepared']=len(result['completed'])==len(selected)
    result['record']=v.save('du05ude6-batch',result);return result

def execute(profile,folder,destination,draft_id=None):
    if destination=='ghcr':adapter=ghcr;plan=adapter.prepare(profile,folder,'REVIEW INDEPENDENT GHCR PLAN')
    elif destination=='github-release':
        print(GITHUB_SIGNING_NOTE,flush=True)
        adapter=github;plan=adapter.prepare(profile,folder,draft_id,'REVIEW GENERAL GITHUB RELEASE')
    else:raise SafetyError('No remote executor for selected destination')
    print(json.dumps(plan,indent=2),flush=True)
    paths=tuple(input(x).strip().strip('"') for x in ('Signed review JSON: ','Detached signature: ','Reviewer public key: '));pinned=input('Independently obtained reviewer fingerprint: ').strip()
    review=adapter.authorize(plan,paths,pinned);print(json.dumps(review,indent=2),flush=True)
    return adapter.publish(profile,folder,paths,pinned,input('Type PUBLISH '+plan['target']+': ').strip(),plan,review)

def menu():
    from . import safety_v47 as current
    active=None
    try:active=current.restore()
    except (SafetyError,OSError,ValueError,KeyError,TypeError):print('Saved selection unavailable; select again.',flush=True)
    while True:
        print('\nDBP UDE13 | unified distribution session\nActive profile: '+(active[0] if active else '[not selected]')+'\n1. Select or change saved profile and artifact folder\n2. Prepare individual destinations or ranges (no publication)\n3. Export verified local development distribution\n4. Execute independently reviewed GitHub Release\n5. Execute independently reviewed GHCR\n6. Prepare WinGet handoff\n7. Prepare Microsoft Store handoff\n8. Profile management\n9. Historical lifecycle and diagnostics\n10. Checkpoint recovery and restart\n11. Saved-profile security evidence\n12. Expanded archive security examination\n13. Clear remembered selection\n14. General GitHub draft management\n15. Unified destination readiness review (read-only remote)\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='1':active=current.remember(ghcr.choose());continue
            if n=='15':
                from . import safety_v53
                safety_v53.menu(active);continue
            if n=='14':
                from . import safety_v48
                safety_v48.menu(active);continue
            if n=='13':current.clear();active=None;continue
            if n=='12':
                if active is None:raise SafetyError('Select an active profile first')
                out=current.expanded_scan(*active,input('Type RUN EXPANDED SECURITY EXAMINATION: ').strip());print(json.dumps(out,indent=2),flush=True);continue
            if n=='8':profiles.menu();continue
            if n=='9':handoff.menu();continue
            if n=='11':
                from . import safety_v46
                safety_v46.menu(active);continue
            if n=='10':
                from . import safety_v45
                safety_v45.menu(active);continue
            if n=='7':out=handoff.store_packet(input('MSIX path: ').strip().strip('"'),input('Entered reserved Name: ').strip(),input('Entered reserved Publisher: ').strip(),input('Type PREPARE STORE HANDOFF: ').strip())
            elif n in ('2','3','4','5','6'):
                if active is None:raise SafetyError('Select an active profile first (option 1)')
                profile,folder=active
                if n=='2':
                    print('1 Local; 2 GitHub Release; 3 GHCR; 4 WinGet; 5 Microsoft Store');selected=m.select(input('Destinations: '));draft=int(input('Exact existing draft ID: ')) if 'github-release' in selected else None
                    out=batch(profile,folder,selected,input('Type PREPARE SELECTED DESTINATIONS: ').strip(),draft)
                elif n=='3':
                    r,p=profiles.load_profile(profile)
                    if not profiles.exact_folder(folder,p):raise SafetyError('Artifact inventory changed')
                    # Export adapter independently validates source; ensure profile source SHA remains fixed first.
                    out=m.development_export(r['source_folder'],p['repository'],p['version'],p['workflow'],folder,p['git_tag'],input('New absolute export folder: ').strip(),input('Type EXPORT ATTESTED DEVELOPMENT FILES: ').strip(),expected_source=p['source_sha'],expected_inventory=(p['artifacts'],p['checksum_file']))
                elif n=='4':out=execute(profile,folder,'github-release',int(input('Exact existing draft ID: ')))
                elif n=='5':out=execute(profile,folder,'ghcr')
                else:out=handoff.winget_handoff(profile,folder,*[input(x).strip() for x in ('Exact installer filename: ','Package identifier: ','Publisher: ','Package name: ','License: ','Short description: ','Architecture: ','Silent switch: ','Silent with progress switch: ','Existing output parent: ','Type PREPARE WINGET HANDOFF: ')])
            else:print('Invalid selection');continue
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__+'; inspect local inputs and checkpoints'),flush=True)
