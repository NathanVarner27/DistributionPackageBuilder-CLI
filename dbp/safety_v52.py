"""One-asset draft replacement with retained originals and explicit rollback.
Remote rename/upload is not atomic. Never deletes assets or publishes a release.
"""
import os,re,tempfile,shutil
from pathlib import Path
from urllib.parse import quote
from . import safety_v51 as planning
from .distribution_safety import SafetyError,digest
old=planning.old; gh=old.gh; v=old.v; recovery=planning.prior

def state(profile,folder,rid):
    s=recovery.backup(profile,folder,rid,'BACK UP DRAFT '+str(rid))
    return {k:s[k] for k in ('distribution','draft_id','identity','assets')}

def rename(repo,aid,name):
    gh.api(repo,'releases/assets/'+str(aid),('--method','PATCH','-f','name='+name))

def upload(repo,rid,name,path):
    url='https://uploads.github.com/repos/'+repo+'/releases/'+str(rid)+'/assets?name='+quote(name,safe='')
    env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat');env.pop('GH_REPO',None)
    r=v.run('gh',['api',url,'--method','POST','-H','Content-Type: application/octet-stream','--input',str(path)],timeout=180,env=env)
    if r.returncode:raise SafetyError('Upload outcome uncertain; inspect checkpoint before retry')

def same(a,b):
    if a!=b:raise SafetyError('Remote state changed; stop and inspect checkpoint')

def moved(s,src,dst):
    if dst in s['assets'] or src not in s['assets']:raise SafetyError('Rename collision or missing asset')
    a=dict(s['assets']);a[dst]=a.pop(src);return dict(s,assets=a)

def checked_plan(profile,folder,rid,receipt):
    p,f=old.profiles.private_record(receipt,'du05ude13b3-replacement-plan-'); h=digest(f)
    if p.get('schema')!='dbp-replacement-plan-v1' or p.get('draft_id')!=rid or p.get('replacement_authorized') is not False:raise SafetyError('Wrong replacement plan')
    fresh=planning.plan(profile,folder,rid,p['backup_receipt'])
    keys=('distribution','draft_id','identity','backup_receipt','backup_sha256','changes','missing','unexpected','status')
    if digest(f)!=h or any(p[k]!=fresh[k] for k in keys):raise SafetyError('Replacement plan changed')
    return p,h

def execute(profile,folder,rid,receipt,name,approval):
    p,h=checked_plan(profile,folder,rid,receipt)
    if approval!='REPLACE DRAFT ASSET '+str(rid)+' '+name+' '+h:raise SafetyError('Exact plan-bound replacement approval required')
    if p['status']=='already-complete':return {'status':'already-complete','remote_mutations':False,'public_mutations':False}
    if p['unexpected'] or p['missing'] or p['status']!='replacement-plan-only':raise SafetyError('Resolve unexpected or missing assets separately')
    changes=[c for c in p['changes'] if c['name']==name]
    if len(changes)!=1 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',name) or name.endswith('.') or Path(name).name!=name:raise SafetyError('Select one exact safe changed asset')
    change=changes[0]; original=change['old']; target=change['new']; repo=p['distribution']['repository']
    before=state(profile,folder,rid)
    if before['distribution']!=p['distribution'] or before['identity']!=p['identity'] or before['assets'].get(name)!=original:raise SafetyError('Draft identity changed')
    # Rebind entire remote inventory to original verified backup, not just selected asset.
    backup,_=old.profiles.private_record(p['backup_receipt'],'du05ude13b2-backup-')
    if before['assets']!=backup['assets']:raise SafetyError('Backup inventory changed')
    retained='dbp-retained-'+h[:16]+'-'+str(original['id'])+'.asset'
    if any(n.casefold()==retained.casefold() for n in before['assets']):raise SafetyError('Retained name collision')
    sec=old.prior.security.publication_gate(profile,folder,{'distribution':p['distribution']})
    if checked_plan(profile,folder,rid,receipt)!=(p,h):raise SafetyError('Plan changed after scan')
    same(state(profile,folder,rid),before)
    with tempfile.TemporaryDirectory(prefix='dbp-replace-') as td:
        stage=Path(td)/name;shutil.copyfile(Path(folder)/name,stage)
        if stage.stat().st_size!=target['size'] or digest(stage)!=target['sha256'] or not old.profiles.exact_folder(folder,p['distribution']):raise SafetyError('Staged artifact mismatch')
        c={'schema':'dbp-replace-checkpoint-v1','before':before,'name':name,'retained':retained,'target':target,'plan_receipt':receipt,'plan_sha256':h,'security_receipt':Path(sec['record']).name,'publication_authorized':False}
        checkpoint=Path(v.save('du05ude13b4-approved',c)).name
        print('Replacement checkpoint: '+checkpoint,flush=True)
        same(state(profile,folder,rid),before)
        rename(repo,original['id'],retained)
        intermediate=moved(before,name,retained);same(state(profile,folder,rid),intermediate)
        if digest(stage)!=target['sha256']:raise SafetyError('Staged bytes changed; inspect checkpoint')
        upload(repo,rid,name,stage)
        after=state(profile,folder,rid); new=after['assets'].get(name,{})
        if type(new.get('id')) is not int or new['id']<=0 or new['id'] in {a['id'] for a in before['assets'].values()} or any(new.get(k)!=target[k] for k in ('size','sha256')):raise SafetyError('Replacement readback mismatch; inspect checkpoint')
        same(after,dict(intermediate,assets=dict(intermediate['assets'],**{name:new})))
    out={'status':'replaced-original-retained','checkpoint':checkpoint,'retained_asset':retained,'remote_mutations':True,'public_mutations':False,'publication_authorized':False};out['record']=v.save('du05ude13b4-complete',out);return out

def classify(c,s):
    b=c['before'];n=c['name'];r=c['retained'];t=c['target']; q='dbp-rollback-'+c['plan_sha256'][:16]+'-'+str(b['assets'][n]['id'])+'.asset'
    if s==b:return 'original-intact',q
    mid=moved(b,n,r)
    if s==mid:return 'original-retained-only',q
    new=s['assets'].get(q) or s['assets'].get(n)
    if not new or type(new.get('id')) is not int or new['id']<=0 or new['id'] in {a['id'] for a in b['assets'].values()} or any(new.get(k)!=t[k] for k in ('size','sha256')):raise SafetyError('Unrecognized remote state; manual recovery required')
    if s==dict(mid,assets=dict(mid['assets'],**{n:new})):return 'replacement-retained',q
    if s==dict(mid,assets=dict(mid['assets'],**{q:new})):return 'rollback-intermediate',q
    if s==dict(b,assets=dict(b['assets'],**{q:new})):return 'rolled-back-new-retained',q
    raise SafetyError('Unrecognized remote state; manual recovery required')

def recover(profile,folder,rid,receipt,approval=None):
    c,f=old.profiles.private_record(receipt,'du05ude13b4-approved-');h=digest(f)
    if c.get('schema')!='dbp-replace-checkpoint-v1' or c['before']['draft_id']!=rid or c.get('publication_authorized') is not False:raise SafetyError('Wrong checkpoint')
    s=state(profile,folder,rid);status,q=classify(c,s)
    if digest(f)!=h:raise SafetyError('Checkpoint changed')
    if approval is None:return {'status':status,'checkpoint_sha256':h,'execution_authorized':False,'remote_mutations':False,'public_mutations':False}
    if approval!='ROLL BACK DRAFT '+str(rid)+' '+h:raise SafetyError('Exact checkpoint-bound rollback approval required')
    if status in ('original-intact','rolled-back-new-retained'):return {'status':status,'remote_mutations':False,'public_mutations':False}
    # No deletion or upload of unverified old bytes: restore only the retained original ID.
    n=c['name'];r=c['retained'];repo=s['distribution']['repository']
    if digest(f)!=h:raise SafetyError('Checkpoint changed')
    same(state(profile,folder,rid),s)
    if status=='replacement-retained':
        rename(repo,s['assets'][n]['id'],q);s=moved(s,n,q);same(state(profile,folder,rid),s)
    rename(repo,s['assets'][r]['id'],n);s=moved(s,r,n);same(state(profile,folder,rid),s)
    status,_=classify(c,s)
    out={'status':status,'remote_mutations':True,'public_mutations':False,'publication_authorized':False};out['record']=v.save('du05ude13b4-rollback',out);return out
