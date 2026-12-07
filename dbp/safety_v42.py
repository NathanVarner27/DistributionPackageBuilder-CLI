"""General existing-draft release executor. No creation, replacement or deletion."""
import hashlib,json,os,re,subprocess,urllib.request
from pathlib import Path
from . import safety_v41 as prior
from .distribution_safety import SafetyError
from .core import GPBError
profiles=prior.profiles; auth=prior.auth; v=prior.v; fp=prior.fp

def api(repo,path,extra=(),raw=False):
    env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat');env.pop('GH_REPO',None)
    r=v.run('gh',['api','repos/'+repo+'/'+path,*extra],timeout=180,env=env)
    if r.returncode:raise SafetyError('GitHub request failed; inspect remote state before retrying')
    return r.stdout if raw else json.loads(r.stdout.decode('utf8'))

def tag_target(root,tag):
    ref='refs/tags/'+tag
    r=v.run('git',['-C',str(root),'ls-remote','--tags','origin',ref,ref+'^{}'],timeout=60)
    if r.returncode:raise SafetyError('Remote tag lookup failed')
    refs={}
    for line in r.stdout.decode('ascii').splitlines():
        sha,key=line.split('\t')
        if key not in (ref,ref+'^{}') or key in refs or not re.fullmatch('[a-f0-9]{40}',sha):raise SafetyError('Unexpected tag response')
        refs[key]=sha
    return refs.get(ref+'^{}',refs.get(ref))

def identity(p,release,draft_id,draft=True):
    if type(draft_id) is not int or draft_id<=0 or release.get('id')!=draft_id or release.get('draft') is not draft or release.get('tag_name')!=p['git_tag'] or release.get('target_commitish')!=p['source_sha'] or release.get('prerelease') is not False:raise SafetyError('Exact stable release identity mismatch')
    title=release.get('name') or '';body=release.get('body') or ''
    prior.m.paths.clean_text(title);prior.m.paths.clean_text(body)
    return {'title':title,'notes_sha256':hashlib.sha256(body.encode('utf8')).hexdigest()}

def inventory(p,rows):
    expected={x['name']:x for x in [*p['artifacts'],p['checksum_file']]}; actual={}
    for x in rows:
        n=x.get('name');e=expected.get(n)
        if not e or n in actual or type(x.get('id')) is not int or x['id']<=0 or x.get('state')!='uploaded' or x.get('size')!=e['size'] or x.get('digest')!='sha256:'+e['sha256']:raise SafetyError('Draft asset mismatch; no replacement authorized')
        actual[n]={'id':x['id'],'size':e['size'],'sha256':e['sha256']}
    if set(actual)!=set(expected) or len({x['id'] for x in actual.values()})!=len(actual):raise SafetyError('Incomplete or ambiguous asset inventory')
    return actual

def readback(repo,assets):
    for n,e in assets.items():
        data=api(repo,'releases/assets/'+str(e['id']),('--method','GET','-H','Accept: application/octet-stream'),True)
        if len(data)!=e['size'] or hashlib.sha256(data).hexdigest()!=e['sha256']:raise SafetyError('Asset byte readback mismatch: '+n)

def prepare(profile,folder,draft_id,approval):
    if approval!='REVIEW GENERAL GITHUB RELEASE':raise SafetyError('Explicit review approval required')
    r,p=profiles.load_profile(profile)
    if not p['checksum_file'] or not all(x['name'].lower().endswith(('.zip','.exe')) for x in p['artifacts']) or not any(x['name'].lower().endswith('.exe') for x in p['artifacts']):raise SafetyError('Verified ZIP/EXE distribution with checksum required')
    p=profiles.prepare_saved(profile,folder,['github-release'],'REVIEW SAVED DISTRIBUTION')['plan'];repo=p['repository'];root=r['source_folder']
    if type(draft_id) is not int or draft_id<=0:raise SafetyError('Positive draft ID required')
    path='releases/'+str(draft_id); release=api(repo,path); ident=identity(p,release,draft_id)
    assets=inventory(p,api(repo,path+'/assets?per_page=100'));readback(repo,assets)
    if identity(p,api(repo,path),draft_id)!=ident or inventory(p,api(repo,path+'/assets?per_page=100'))!=assets:raise SafetyError('Draft changed during review')
    target=tag_target(root,p['git_tag'])
    if target not in (None,p['source_sha']):raise SafetyError('Existing tag points to another commit')
    sig={}
    for x in p['artifacts']:
        if x['name'].lower().endswith('.exe'):
            s=v.signature(Path(folder)/x['name'])
            if s['sha256']!=x['sha256']:raise SafetyError('Installer changed')
            sig[x['name']]=s['signature_verified'] is True
    if not profiles.exact_folder(folder,p):raise SafetyError('Local inventory changed')
    return {'distribution':p,'target':repo+'@'+p['git_tag'],'draft_id':draft_id,'tag_target':target,'assets':assets,**ident,'signatures':sig,'runtime_sha256':auth.runtime_identity()}

def template(plan):
    r=prior.template(plan);r.update(schema='dbp-general-github-review-v1',notes_reviewed=False,concurrent_mutation_risk_reviewed=False);r.pop('non_atomic_tag_creation_reviewed');return r

def authorize(plan,paths,pinned):
    r,h,key=auth.verified_report(*paths,pinned)
    if r.get('schema')!='dbp-general-github-review-v1' or r.get('plan_sha256')!=fp(plan) or r.get('target')!=plan['target'] or r.get('runtime_sha256')!=plan['runtime_sha256']:raise SafetyError('Wrong review scope')
    if r.get('notes_reviewed') is not True or r.get('concurrent_mutation_risk_reviewed') is not True:raise SafetyError('Notes and concurrent mutation risk review required')
    if not all(plan['signatures'].values()) and r.get('unsigned_policy')!='allow-unsigned-github-release':raise SafetyError('Unsigned GitHub distribution policy required')
    # Reuse common GHCR validator for shared controls, time and attachments, after checking destination-specific policy and schema.
    checked=dict(r,schema='dbp-independent-ghcr-review-v2',non_atomic_tag_creation_reviewed=True,unsigned_policy='allow-unsigned-ghcr' if r.get('unsigned_policy')=='allow-unsigned-github-release' else r.get('unsigned_policy'))
    prior.validate(plan,checked)
    return {'plan_sha256':fp(plan),'report_sha256':h,'reviewer_key_fingerprint':key,'evidence_hashes':auth.attachment_hashes(paths[0],r),'target':plan['target']}

def verify_public(root,plan):
    p=plan['distribution'];repo=p['repository'];path='releases/'+str(plan['draft_id'])
    if tag_target(root,p['git_tag'])!=p['source_sha'] or identity(p,api(repo,path),plan['draft_id'],False)!={k:plan[k] for k in ('title','notes_sha256')} or inventory(p,api(repo,path+'/assets?per_page=100'))!=plan['assets']:raise SafetyError('Published identity mismatch; inspect remote, do not retry')
    for n,e in plan['assets'].items():
        url='https://github.com/'+repo+'/releases/download/'+p['git_tag']+'/'+n
        with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'DBP-readback'}),timeout=60) as response:
            if not response.geturl().startswith('https://'):raise SafetyError('Non-HTTPS response')
            data=response.read(e['size']+1)
        if len(data)!=e['size'] or hashlib.sha256(data).hexdigest()!=e['sha256']:raise SafetyError('Anonymous asset readback mismatch')
    return {'target':plan['target'],'public_readback_verified':len(plan['assets']),'source_sha':p['source_sha'],'draft_id':plan['draft_id']}

def publish(profile,folder,paths,pinned,approval,plan,review):
    if approval!='PUBLISH '+plan['target']:raise SafetyError('Exact publication approval required')
    if prepare(profile,folder,plan['draft_id'],'REVIEW GENERAL GITHUB RELEASE')!=plan or authorize(plan,paths,pinned)!=review:raise SafetyError('Plan or review changed')
    r,_=profiles.load_profile(profile);p=plan['distribution'];repo=p['repository']
    from .safety_v47 import publication_gate
    security=publication_gate(profile,folder,plan)
    if prepare(profile,folder,plan['draft_id'],'REVIEW GENERAL GITHUB RELEASE')!=plan or authorize(plan,paths,pinned)!=review:raise SafetyError('Plan or review changed after security scan')
    checkpoint=v.save('du05ude4-github-approved',{'plan':plan,'authorization':review,'status':'approved-before-publication','security_receipt':Path(security['record']).name})
    if authorize(plan,paths,pinned)!=review:raise SafetyError('Review changed')
    api(repo,'releases/'+str(plan['draft_id']),('--method','PATCH','-F','draft=false','-f','tag_name='+p['git_tag'],'-f','target_commitish='+p['source_sha']))
    out=verify_public(r['source_folder'],plan);out['checkpoint']=Path(checkpoint).name;out['record']=v.save('du05ude4-github-published',out);return out

def menu():
    while True:
        print('\nDBP UDE4 | existing draft GitHub execution candidate\n1. Prepare existing GitHub draft and independent review template\n2. Publish independently reviewed existing draft\n3. Previous UDE3 lifecycle\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='3':prior.menu();continue
            if n not in ('1','2'):continue
            profile,folder=prior.choose();draft=int(input('Exact existing draft ID: '));plan=prepare(profile,folder,draft,input('Type REVIEW GENERAL GITHUB RELEASE: ').strip());print(json.dumps(plan,indent=2))
            if n=='1':out={'plan_record':v.save('du05ude4-github-plan',plan),'template':v.save('du05ude4-github-review-template',template(plan)),'plan_sha256':fp(plan),'execution_authorized':False,'public_mutations':False}
            else:
                paths=tuple(input(x).strip().strip('"') for x in ('Signed review JSON: ','Detached signature: ','Reviewer public key: '));pinned=input('Independently obtained reviewer fingerprint: ').strip();review=authorize(plan,paths,pinned);print(json.dumps(review,indent=2));out=publish(profile,folder,paths,pinned,input('Type PUBLISH '+plan['target']+': ').strip(),plan,review)
            print(json.dumps(out,indent=2),flush=True)
        except (KeyboardInterrupt,EOFError):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__+'; inspect checkpoint before retry'),flush=True)
