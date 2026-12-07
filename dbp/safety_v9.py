"""Reviewed ProjectShell merge, synchronization and development rebuild.
No public release, tag, registry or Store writes. Scope: exact examined PR 14.
"""
import json, os, re, subprocess, tempfile
from pathlib import Path
from . import safety_v8 as c, safety_v7 as s, safety_v6 as m, safety_v4_bc3b as b, safety_v3 as v, safety_v2 as v2
from .distribution_safety import SafetyError, digest, linked
from . import safety_v5 as export_tools
BRANCH='dbp-docs-725731c48d-791c4f82'
HEAD='c91c32232659b6da791331546dcac1ee8904aeef'
BASE=c.BASE
PR=14
EXPECTED={'Windows PowerShell 5.1','PowerShell 7','build-native-launcher','verify-windows-release-zip','build-manager-from-source','validate-structural-msix'}

def api(path): return json.loads(m.gh(['api','repos/'+m.REPO+'/'+path,'--method','GET']))

def checks(rows):
    if not isinstance(rows,list) or not rows: return False
    names=[]
    for x in rows:
        if x.get('__typename')!='CheckRun' or x.get('status')!='COMPLETED' or x.get('conclusion')!='SUCCESS': return False
        names.append(x.get('name'))
    return EXPECTED<=set(names)

def preview(root):
    p=c.reviewed(root,BRANCH)
    if p['base']!=BASE or p['commit']!=HEAD or p['files']!=['README.md']: raise SafetyError('Exact examined README revision required')
    ci=c.ci(p)
    if not ci['passed']: raise SafetyError('Branch CI not successful')
    info=c.inspect(root,BRANCH); pr=info['pull_request']; row=info['github_status']
    if pr['number']!=PR or pr['state']!='open' or row['headRefOid']!=HEAD or row['baseRefOid']!=BASE: raise SafetyError('PR identity or state changed')
    if not checks(row.get('statusCheckRollup')): raise SafetyError('Expected PR checks must all complete successfully; inspect option 1 > 4')
    if row.get('mergeable')!='MERGEABLE' or row.get('reviewDecision') in ('CHANGES_REQUESTED','REVIEW_REQUIRED'): raise SafetyError('PR not mergeable or review required')
    return {'source':p,'ci':ci,'pull_request':pr,'github_status':row,'release_ready':False}

def ready(root,plan,approval):
    if approval!='MARK PR 14 READY': raise SafetyError('Explicit ready approval required')
    if preview(root)!=plan or not plan['pull_request']['draft']: raise SafetyError('Plan changed or not draft')
    v.save('du05bc3b-ready',{'status':'attempting','pr':PR,'head':HEAD})
    m.gh(['pr','ready',str(PR),'--repo',m.REPO])
    p=c.pull_requests(c.reviewed(root,BRANCH))
    if p['draft'] or p['state']!='open': raise SafetyError('Ready verification failed; inspect before retry')
    r={'status':'verified','pr':p,'release_ready':False}; r['record']=v.save('du05bc3b-ready',r); return r

def merge(root,plan,approval):
    if approval!='MERGE REVIEWED PR 14': raise SafetyError('Explicit merge approval required')
    if preview(root)!=plan or plan['pull_request']['draft'] or plan['github_status'].get('mergeStateStatus')!='CLEAN': raise SafetyError('PR must be ready, clean and unchanged')
    # GitHub's merge API atomically checks head SHA, not base SHA. Verify base just before write and exact tree after.
    if s.txt(root,'ls-remote','origin','refs/heads/main').split()!=[BASE,'refs/heads/main']: raise SafetyError('Remote main drift')
    v.save('du05bc3b-merge',{'status':'attempting','pr':PR,'base':BASE,'head':HEAD})
    r=json.loads(m.gh(['api','repos/'+m.REPO+'/pulls/14/merge','--method','PUT','-f','sha='+HEAD,'-f','merge_method=merge']))
    sha=r.get('sha','')
    if r.get('merged') is not True or not re.fullmatch('[0-9a-f]{40}',sha): raise SafetyError('Merge not confirmed; inspect before retry')
    rec={'status':'remote_merge_reported','sha':sha,'head':HEAD,'base':BASE,'release_ready':False}; rec['record']=v.save('du05bc3b-merge',rec); return rec

def merged_identity(root):
    c.check_env(); root=v.root_path(root); a=v2.audit(root,True)
    if Path(s.txt(root,'rev-parse','--show-toplevel')).resolve()!=root.resolve() or a['repository'].lower()!=m.REPO.lower() or a['remote_default']!='refs/heads/main' or a['dirty'] or s.txt(root,'symbolic-ref','--short','HEAD')!='main': raise SafetyError('Clean exact ProjectShell main required')
    row=api('pulls/14'); sha=row.get('merge_commit_sha','')
    if row.get('merged') is not True or row['head']['sha']!=HEAD or row['head']['ref']!=BRANCH or row['head']['repo']['full_name'].lower()!=m.REPO.lower() or row['base']['ref']!='main' or row['base']['repo']['full_name'].lower()!=m.REPO.lower() or not re.fullmatch('[0-9a-f]{40}',sha) or a['remote_head']!=sha: raise SafetyError('Exact merged PR must be current remote main')
    return root,a,sha

def verify_tree(root,sha):
    parents=s.txt(root,'rev-list','--parents','-n','1',sha).split()
    if parents!=[sha,BASE,HEAD]: raise SafetyError('Unexpected merge parents; no build allowed')
    if s.txt(root,'rev-parse',sha+'^{tree}')!=s.txt(root,'rev-parse',HEAD+'^{tree}'): raise SafetyError('Merged tree differs from approved review tree')
    if s.txt(root,'diff','--name-only',BASE,sha).splitlines()!=['README.md']: raise SafetyError('Unexpected source changes')

def sync(root,approval):
    if approval!='SYNC REVIEWED MAIN': raise SafetyError('Explicit synchronization approval required')
    root,a,sha=merged_identity(root)
    if a['head'] not in (BASE,sha): raise SafetyError('Local main differs from expected base')
    # Fetch only approved main; no reset or force.
    s.git(root,'fetch','--no-tags','origin','refs/heads/main')
    verify_tree(root,sha)
    _,fresh,remote=merged_identity(root)
    if fresh['head']!=a['head'] or remote!=sha: raise SafetyError('Source changed during fetch')
    if a['head']!=sha: s.git(root,'-c','core.hooksPath='+os.devnull,'merge','--ff-only',sha)
    _,final,_=merged_identity(root)
    if final['head']!=sha: raise SafetyError('Local synchronization mismatch')
    r={'status':'verified','source_sha':sha,'release_ready':False}; r['record']=v.save('du05bc3b-sync',r); return r

def source(root):
    root,a,sha=merged_identity(root)
    if a['head']!=sha: raise SafetyError('Synchronize main first')
    verify_tree(root,sha)
    ci=c.ci({'branch':'main','commit':sha})
    if not ci['passed']: raise SafetyError('Exact main push CI must pass')
    return root,sha,ci

def rebuild(root,stage,out,approval):
    if approval!='REBUILD REVIEWED MAIN': raise SafetyError('Explicit rebuild approval required')
    root,sha,ci=source(root)
    record=b.stage(root,stage,m.REPO)
    # Only this entry point selects a new revision, after exact merge and CI checks.
    result=b.project_build(record['record'],out,'RUN REVIEWED BUILD',revision=sha)
    _,after,_=source(root)
    if after!=sha: raise SafetyError('Main drift after build; candidates retained only')
    result['main_ci']=ci; result['release_ready']=False
    result['lifecycle_record']=v.save('du05bc3b-build',result); return result

def export_current(root,record,destination,approval):
    if approval!='EXPORT REVIEWED CANDIDATES': raise SafetyError('Explicit export approval required')
    _,sha,_=source(root)
    p=export_tools.regular(record)
    if p.parent.resolve()!=v.state().resolve() or not p.name.startswith('du05bc3b-build-'): raise SafetyError('Select BC3B lifecycle build receipt')
    r=export_tools.readjson(p)
    if r.get('repository')!=m.REPO or r.get('source_sha_claim')!=sha or r.get('release_ready') is not False: raise SafetyError('Stale or unexpected receipt')
    expected={'ProjectShell-v1.2.0-Windows-x64.zip','ProjectShell-v1.2.0-Windows-x64-Setup.exe','ProjectShell-v1.2.0-Windows-x64-DU04-UNSIGNED.msix'}
    if set(r['artifacts'])!=expected: raise SafetyError('Unexpected artifact inventory')
    folder=v.root_path(r['output_folder']); rows=[]
    for name,h in sorted(r['artifacts'].items()):
        a=export_tools.regular(folder/name); manifest=export_tools.regular(folder/(name+'.manifest.json')); d=export_tools.readjson(manifest)
        if not re.fullmatch('[0-9a-f]{64}',h) or digest(a)!=h or d.get('sha256')!=h or d.get('artifact')!=name or d.get('size')!=a.stat().st_size or d.get('source_sha_claim')!=sha or d.get('release_ready') is not False: raise SafetyError('Artifact or manifest mismatch')
        rows.append((a,manifest,h,digest(manifest)))
    result=export_tools.export(rows,destination)
    _,after,_=source(root)
    if after!=sha: raise SafetyError('Source drift after export; candidates retained only')
    receipt={'source_sha':sha,'export':result,'release_ready':False}; receipt['record']=v.save('du05bc3b-export',receipt); return receipt

def attest(root,path):
    root,sha,_=source(root)
    p=export_tools.regular(path)
    if p.name not in ('ProjectShell-v1.2.0-Windows-x64.zip','ProjectShell-v1.2.0-Windows-x64-Setup.exe'): raise SafetyError('Only CI ZIP or EXE attestation supported; MSIX is structural preview')
    r=v.verify_attestation(p,root,m.REPO,'installer-build.yml')
    if r['source_sha']!=sha or not r['attestation_verified']: raise SafetyError('Exact main CI attestation not verified')
    return r

def menu():
    while True:
        print('\nDBP DU05-B/C3B — reviewed main and rebuild | publication locked\n1. Existing CI and PR management\n2. Examine merge readiness\n3. Mark reviewed PR ready\n4. Merge reviewed PR\n5. Synchronize local main\n6. Verify exact main CI\n7. Stage and rebuild reviewed main (development candidates)\n8. Export current development candidates\n9. Verify exact main CI ZIP/EXE attestation\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1': c.menu(); continue
            if n not in ('2','3','4','5','6','7','8','9'): continue
            root=input('Repository folder: ').strip().strip('"')
            if n in ('2','3','4'):
                plan=preview(root); print(json.dumps(plan,indent=2,ensure_ascii=False))
                if n=='2': continue
                if n=='3': result=ready(root,plan,input('Type MARK PR 14 READY: ').strip())
                else:
                    print('GitHub checks the approved head atomically, not the base; unexpected post-merge tree blocks further work.')
                    result=merge(root,plan,input('Type MERGE REVIEWED PR 14: ').strip())
            elif n=='5':
                _,a,sha=merged_identity(root); print(json.dumps({'local':a['head'],'remote':sha},indent=2)); result=sync(root,input('Type SYNC REVIEWED MAIN: ').strip())
            elif n=='6': _,sha,result=source(root)
            elif n=='8':
                rec=input('BC3B lifecycle receipt path: ').strip().strip('\"'); dest=input('New absolute export folder: ').strip().strip('\"'); result=export_current(root,rec,dest,input('Type EXPORT REVIEWED CANDIDATES: ').strip())
            elif n=='9': result=attest(root,input('Absolute CI artifact file: ').strip().strip('\"'))
            else:
                _,sha,ci=source(root); print(json.dumps(ci,indent=2)); stage=input('New absolute staging folder: ').strip().strip('"'); out=input('New absolute output folder: ').strip().strip('"')
                if not Path(stage).is_absolute() or not Path(out).is_absolute(): raise SafetyError('Absolute paths required')
                result=rebuild(root,stage,out,input('Type REBUILD REVIEWED MAIN: ').strip())
            print(json.dumps(result,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
