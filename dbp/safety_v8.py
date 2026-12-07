"""DU05BC3A: exact reviewed branch CI, guided PR creation, read-only PR status.
Pilot scope deliberately pinned to the examined ProjectShell base. No merge,
release, registry, or tag writes. No workflow dispatch or rerun.
"""
import json, os, re, subprocess
from urllib.parse import urlencode
from . import safety_v7 as s, safety_v6 as m, safety_v3 as v
from .distribution_safety import SafetyError
BASE='725731c48d1265e7623ad64310a07135de999916'
WORKFLOWS={
 'installer-build.yml':'Windows installer launcher build',
 'manager-msix-preview.yml':'ProjectShell Manager MSIX structural preview (NONPUBLISHING)',
 'powershell-validation.yml':'PowerShell source validation',
}
INVENTORY=set(WORKFLOWS)|{'ghcr-distribution-pilot.yml','ghcr-existing-readback.yml'}

def check_env():
    # Do not silently ignore redirection/auth/config overrides. Pager only is benign.
    bad=sorted(k for k in os.environ if k.upper().startswith('GIT_') and k.upper()!='GIT_PAGER')
    if bad: raise SafetyError('Clear inherited Git overrides: '+', '.join(bad))
    os.environ.pop('GIT_PAGER',None)


def reviewed(root,branch):
    check_env()
    plan=s.push_preview(root,branch)
    if plan['base']!=BASE: raise SafetyError('Workflow review pinned to ProjectShell base '+BASE)
    if set(plan['workflow_paths'])!={'.github/workflows/'+x for x in INVENTORY}: raise SafetyError('Workflow inventory changed')
    ref='refs/heads/'+branch
    if s.txt(root,'ls-remote','origin',ref).split()!=[plan['commit'],ref]: raise SafetyError('Remote review branch mismatch')
    return plan


def ci(plan):
    results=[]
    for path,name in WORKFLOWS.items():
        rows=json.loads(m.gh(['run','list','--repo',m.REPO,'--workflow',path,'--branch',plan['branch'],'--commit',plan['commit'],'--event','push','--limit','20','--json','databaseId,workflowName,status,conclusion,headSha,event,createdAt,url']))
        if not isinstance(rows,list): raise SafetyError('Unexpected CI response')
        if any(r.get('headSha')!=plan['commit'] or r.get('event')!='push' or r.get('workflowName')!=name for r in rows): raise SafetyError('CI identity mismatch: '+path)
        row=max(rows,key=lambda r:(r['createdAt'],int(r['databaseId']))) if rows else None
        results.append({'workflow':path,'run':row,'passed':bool(row and row['status']=='completed' and row['conclusion']=='success')})
    return {'commit':plan['commit'],'branch':plan['branch'],'workflows':results,'passed':all(r['passed'] for r in results),'release_ready':False}


def pull_requests(plan):
    # Include closed PRs: never create a replacement automatically.
    query=urlencode({'state':'all','head':m.REPO.split('/')[0]+':'+plan['branch'],'base':'main','per_page':100})
    rows=json.loads(m.gh(['api','repos/'+m.REPO+'/pulls?'+query,'--method','GET']))
    if not isinstance(rows,list) or len(rows)>1: raise SafetyError('Ambiguous pull request history; inspect GitHub manually')
    if not rows: return None
    return pr_identity(rows[0],plan)


def pr_identity(row,plan):
    if (row['head']['ref']!=plan['branch'] or row['head']['sha']!=plan['commit'] or row['head']['repo']['full_name'].lower()!=m.REPO.lower() or row['base']['ref']!='main' or row['base']['repo']['full_name'].lower()!=m.REPO.lower()): raise SafetyError('Pull request identity mismatch')
    if row['base']['sha']!=plan['base']: raise SafetyError('Pull request base drift; new review required')
    return {'number':row['number'],'state':row['state'],'draft':row['draft'],'url':row['html_url'],'head':row['head']['sha'],'base':row['base']['sha']}


def preview(root,branch):
    plan=reviewed(root,branch)
    result=ci(plan)
    return {'source':plan,'ci':result,'existing_pr':pull_requests(plan),'title':'Update README for ProjectShell v1.2.0','body':'Reviewed documentation-only update through Distribution Package Builder.\n\nBranch push CI checked for exact source revision. Distribution artifacts must be rebuilt after main synchronization. No release or package publication authorized.','release_ready':False}


def create(root,plan,approval):
    if approval!='CREATE REVIEWED DRAFT PR': raise SafetyError('Explicit pull request approval required')
    if preview(root,plan['source']['branch'])!=plan: raise SafetyError('Review or CI state changed; inspect again')
    if not plan['ci']['passed'] or plan['existing_pr'] is not None: raise SafetyError('Successful exact CI and no existing PR required')
    source=plan['source']
    # Reconfirm source immediately before write. PR creation does not merge.
    if reviewed(root,source['branch'])!=source or pull_requests(source) is not None: raise SafetyError('Source or PR state changed')
    record={'repository':m.REPO,'branch':source['branch'],'commit':source['commit'],'base':source['base'],'status':'attempting','release_ready':False}
    v.save('du05bc3a-pr',record)
    row=json.loads(m.gh(['api','repos/'+m.REPO+'/pulls','--method','POST','-f','head='+source['branch'],'-f','base=main','-f','title='+plan['title'],'-f','body='+plan['body'],'-F','draft=true']))
    verified=pr_identity(row,source)
    if verified['state']!='open' or verified['draft'] is not True or pull_requests(source)!=verified: raise SafetyError('PR verification mismatch; inspect before retrying')
    record.update(status='verified',pull_request=verified); record['record']=v.save('du05bc3a-pr',record); return record


def inspect(root,branch):
    plan=reviewed(root,branch); pr=pull_requests(plan)
    if pr is None: raise SafetyError('No existing pull request')
    # Raw check rollup is informational. No merge decision based on incomplete check data.
    fields='number,state,isDraft,headRefOid,baseRefOid,mergeable,mergeStateStatus,reviewDecision,statusCheckRollup,url'
    row=json.loads(m.gh(['pr','view',str(pr['number']),'--repo',m.REPO,'--json',fields]))
    if row['headRefOid']!=plan['commit'] or row['baseRefOid']!=plan['base']: raise SafetyError('PR ref drift')
    return {'pull_request':pr,'github_status':row,'merge_enabled':False,'release_ready':False}


def menu():
    while True:
        print('\nDBP DU05-B/C3A — CI and pull request review | publication locked\n1. Existing reviewed source management\n2. Verify exact remote branch CI (read-only)\n3. Review and create draft pull request\n4. Inspect pull request and checks (read-only)\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1': check_env(); s.menu(); continue
            if n not in ('2','3','4'): continue
            root=input('Repository folder: ').strip().strip('"'); branch=input('Local DBP review branch: ').strip()
            if n=='2': result=ci(reviewed(root,branch))
            elif n=='4': result=inspect(root,branch)
            else:
                plan=preview(root,branch); print(json.dumps(plan,indent=2,ensure_ascii=False))
                if not plan['ci']['passed'] or plan['existing_pr'] is not None: print('No new PR authorized; inspect existing state.'); continue
                result=create(root,plan,input('Type CREATE REVIEWED DRAFT PR: ').strip())
            print(json.dumps(result,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
