"""Unified destination readiness, explicit scope and non-mutating handoff review."""
import json, subprocess
from . import safety_v44 as session, safety_v48 as drafts, safety_v49 as assets
from .distribution_safety import SafetyError
from .core import GPBError
profiles=session.profiles; handoff=session.handoff; v=session.v


def review(profile, folder, selected, approval, draft_id=None, identifier=None, installer=None):
    if approval!='REVIEW DESTINATION READINESS':raise SafetyError('Exact readiness approval required')
    if not selected or len(set(selected))!=len(selected) or not set(selected)<=set(session.m.DESTINATIONS):raise SafetyError('Invalid destination selection')
    _,p=profiles.load_profile(profile)
    if not profiles.exact_folder(folder,p):raise SafetyError('Artifact inventory changed')
    result={'schema':'dbp-destination-readiness-v1','profile':profile,'repository':p['repository'],'source_sha':p['source_sha'],'version':p['version'],'selected':list(selected),'destinations':[], 'execution_authorized':False,'public_mutations':False,'remote_mutations':False}
    for destination in selected:
        row={'destination':destination,'submission_authorized':False}
        try:
            if destination=='github-release':
                if type(draft_id) is not int or draft_id<=0:raise SafetyError('Exact draft ID required')
                r=assets.review(profile,folder,draft_id)
                row.update(status='draft-bytes-verified' if r['complete'] else 'draft-incomplete',evidence=r['record'],bytes_verified=r['bytes_verified'],blockers=['Independent signed review and publication approval required'])
            elif destination=='ghcr':
                plan=session.ghcr.prepare(profile,folder,'REVIEW INDEPENDENT GHCR PLAN')
                row.update(status='plan-prepared',target=plan['target'],evidence=v.save('du05ude3-ghcr-plan',plan),blockers=['Independent signed review and explicit publication approval required','Remote upload and readback not performed'])
            elif destination=='winget':
                plan=profiles.prepare_saved(profile,folder,['winget'],'REVIEW SAVED DISTRIBUTION')['plan']
                matches=[x for x in plan['artifacts'] if x['name']==installer and x['name'].lower().endswith('.exe')]
                if len(matches)!=1 or not identifier:raise SafetyError('Exact EXE and package identifier required')
                row.update(identifier_lookup=handoff.lookup.winget_lookup(identifier),public_installer=handoff.public_readback(handoff.installer_url(plan,installer),matches[0]))
                row.update(status='handoff-review-only',blockers=['Identifier ownership, pending submissions and case-insensitive uniqueness require review','Installer behavior, architecture, scope and independent submission review required']+([] if row['public_installer']['verified'] else ['Exact installer not publicly available']))
            elif destination=='microsoft-store':
                row.update(status='external-evidence-required',blockers=['Production MSIX and authenticated reserved identity required','Signing, certification, listing and independent submission review required','Public privacy policy URL required for Win32/Desktop Bridge; verify exact build and listing link'],next_action='Use unified menu 7 to inspect production package and prepare Partner Center handoff')
            elif destination=='local':
                r=profiles.prepare_saved(profile,folder,['local'],'REVIEW SAVED DISTRIBUTION')
                row.update(status='verified-export-candidate',evidence=r['record'],next_action='Use unified menu 3 for explicit local export',blockers=[])
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            row.update(status='blocked',blockers=[str(e) if isinstance(e,SafetyError) else type(e).__name__])
        result['destinations'].append(row)
    if not profiles.exact_folder(folder,p) or profiles.load_profile(profile)[1]!=p:raise SafetyError('Profile changed during readiness review')
    result['all_reviewed']=len(result['destinations'])==len(selected)
    result['record']=v.save('du05ude13b5-readiness',result);return result


def menu(active):
    if not active:raise SafetyError('Select an active profile first')
    print('1 Local; 2 GitHub Release; 3 GHCR; 4 WinGet; 5 Microsoft Store',flush=True)
    selected=session.m.select(input('Destinations (number, range or all): '))
    rid=int(input('Exact existing draft ID: ')) if 'github-release' in selected else None
    identifier=input('WinGet package identifier: ').strip() if 'winget' in selected else None
    installer=input('Exact installer filename: ').strip() if 'winget' in selected else None
    out=review(*active,selected,input('Type REVIEW DESTINATION READINESS: ').strip(),rid,identifier,installer)
    print(json.dumps(out,indent=2),flush=True)
