"""Saved preparation profiles. Local preferences, never publication authority."""
import json,re,os
from pathlib import Path
from . import safety_v39 as m,safety_v37 as auth
from .distribution_safety import SafetyError,linked,digest

PREFIX='du05ude2-profile-'

def private_record(name,prefix):
    if not re.fullmatch(re.escape(prefix)+r'[A-Za-z0-9_-]+\.json',name):raise SafetyError('Enter a local receipt filename, not a path')
    folder=m.v.root_path(m.v.state()); f=folder/name
    data=auth.bounded(f,2*1024*1024)
    return json.loads(data.decode('utf-8-sig'),object_pairs_hook=auth.unique),f

def plan_record(name):
    r,f=private_record(name,'du05completion-general-plan-'); p=r['plan']
    if m.previous.pub.fingerprint(p)!=r['plan_sha256'] or r.get('public_mutations') is not False or r.get('release_ready') is not False:raise SafetyError('Invalid preparation receipt')
    if 'git_tag' not in p or 'checksum_file' not in p:raise SafetyError('UDE1 or later plan required')
    m.identity(p['repository'],p['version'],p['workflow'])
    if not re.fullmatch('[0-9a-f]{40}',p['source_sha']):raise SafetyError('Invalid source identity')
    return p,r['plan_sha256'],digest(f)

def exact_folder(folder,plan):
    f=m.v.root_path(folder);rows=m.inventory(f)
    return rows==plan['artifacts'] and m.checksum_file(f,rows)==plan['checksum_file']

def discover(search,plan):
    """One level, explicit root, bounded candidates; do not follow links."""
    root=m.v.root_path(search); candidates=[root];count=0
    for entry in root.iterdir():
        count+=1
        if count>2000:raise SafetyError('Search root too broad; select a narrower folder')
        if not linked(entry) and entry.is_dir():candidates.append(entry)
    names={x['name'] for x in plan['artifacts']}
    if plan['checksum_file']:names.add('SHA256SUMS.txt')
    matches=[]; examined=0
    for folder in candidates:
        try:
            # Cheap name check before hashing. Bound each directory listing.
            entries=set()
            for f in folder.iterdir():
                entries.add(f.name)
                if len(entries)>21:break
            if entries!=names:continue
            examined+=1
            if examined>20:raise SafetyError('Too many matching candidate folders; narrow the search')
            if exact_folder(folder,plan):matches.append(str(folder))
        except OSError:continue
        except SafetyError as e:
            if examined>20:raise
            continue
    return {'matches':sorted(matches),'candidate_folders':len(candidates),'hash_examined':examined,'scope':'Exact local inventory match only; fresh attestation required before preparation','public_mutations':False}

def save_profile(name,receipt,source,search,approval):
    if approval!='SAVE DEVELOPMENT PROFILE':raise SafetyError('Explicit profile approval required')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}',name):raise SafetyError('Invalid profile name')
    p,h,rh=plan_record(receipt);source=m.v.root_path(source);search=m.v.root_path(search)
    if source.is_relative_to(search) or search.is_relative_to(source):raise SafetyError('Search root must be independent of source')
    matches=discover(search,p)
    if not matches['matches']:raise SafetyError('No exact artifact match in selected search root')
    out={'schema':'dbp-development-profile-v1','name':name,'plan_receipt':receipt,'plan_sha256':h,'receipt_sha256':rh,'source_folder':str(source),'search_folder':str(search),'public_mutations':False,'execution_authorized':False}
    out['record']=m.v.save('du05ude2-profile',out);return out|{'discovery':matches}

def load_profile(name):
    r,_=private_record(name,PREFIX);p,h,rh=plan_record(r['plan_receipt'])
    if r.get('schema')!='dbp-development-profile-v1' or r.get('plan_sha256')!=h or r.get('receipt_sha256')!=rh or r.get('execution_authorized') is not False:raise SafetyError('Profile or referenced receipt changed')
    return r,p

def prepare_saved(name,folder,selected,approval):
    if approval!='REVIEW SAVED DISTRIBUTION':raise SafetyError('Explicit preparation approval required')
    r,p=load_profile(name);matches=discover(r['search_folder'],p)['matches']
    if folder not in matches:raise SafetyError('Select an exact discovered artifact folder')
    # Fresh independent attestation and source check, not receipt-based authorization.
    # Prevent saving a newly prepared plan if a different source is detected.
    out=m.prepare(r['source_folder'],p['repository'],p['version'],p['workflow'],folder,selected,'REVIEW GENERAL DISTRIBUTION',tag=p['git_tag'],expected_source=p['source_sha'],expected_inventory=(p['artifacts'],p['checksum_file']))
    return out

def profiles():
    root=m.v.root_path(m.v.state());out=[]
    for i,f in enumerate(root.glob(PREFIX+'*.json')):
        if i>=200:raise SafetyError('Too many profiles; select by exact receipt filename')
        try:r,p=load_profile(f.name);out.append({'receipt':f.name,'name':r['name'],'repository':p['repository'],'version':p['version'],'tag':p['git_tag']})
        except (SafetyError,OSError,ValueError,KeyError,TypeError):continue
    return sorted(out,key=lambda r:(r['name'],r['receipt']))

def menu():
    while True:
        print('\nDBP UDE2 | saved preparation profiles | publication remains gated\n1. Save profile from verified UDE1 plan receipt\n2. List saved profiles\n3. Discover matching artifacts for saved profile\n4. Prepare selected destinations from saved profile\n5. Previous UDE1 lifecycle\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='5':m.menu();continue
            if n=='1':out=save_profile(input('Profile name: ').strip(),input('General plan receipt filename: ').strip(),m.prompt_folder('Source repository folder: '),m.prompt_folder('Artifact search root (one level): '),input('Type SAVE DEVELOPMENT PROFILE: ').strip())
            elif n=='2':out=profiles()
            elif n in ('3','4'):
                name=input('Profile receipt filename: ').strip();r,p=load_profile(name);out=discover(r['search_folder'],p)
                if n=='4':
                    for i,f in enumerate(out['matches'],1):print(f'{i}. {f}',flush=True)
                    if not out['matches']:raise SafetyError('No matching artifacts')
                    choice=input('Select matching folder number: ').strip()
                    if not choice.isdigit() or not 1<=int(choice)<=len(out['matches']):raise SafetyError('Invalid folder number')
                    print('1 Local; 2 GitHub Release; 3 GHCR; 4 WinGet; 5 Microsoft Store')
                    out=prepare_saved(name,out['matches'][int(choice)-1],m.select(input('Destinations: ')),input('Type REVIEW SAVED DISTRIBUTION: ').strip())
            else:print('Invalid selection');continue
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):return
        except (SafetyError,OSError,ValueError,KeyError,TypeError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__+'; inspect local inputs'),flush=True)
