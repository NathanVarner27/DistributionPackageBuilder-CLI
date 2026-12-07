"""Draft-only canonical promotion. Resumable by immutable asset ID; no deletion or publication."""
import json, subprocess
from . import safety_v23 as prior
from .distribution_safety import SafetyError
v=prior.v

def classify(old, staged, current, name, temporary, previous):
    def named(a,n): return dict(a,name=n)
    if current.get(name)==old and current.get(temporary)==staged and previous not in current: return 'pending'
    if name not in current and current.get(temporary)==staged and current.get(previous)==named(old,previous): return 'archived'
    if current.get(name)==named(staged,name) and temporary not in current and current.get(previous)==named(old,previous): return 'promoted'
    raise SafetyError('Unexpected remote asset state: '+name)

def plan(root,assembly,backup,receipt):
    r,folder,old,now=prior.context(root,assembly,backup)
    rec=prior.prev.receipts.receipt(receipt,'du05int7-draft-stage')
    h,_=prior.candidate_hashes(r); actual=prior.assets(now); original=prior.assets(old)
    if rec['source_sha']!=r['source_sha'] or rec['draft_id']!=now['id'] or set(original)!=set(prior.FILES): raise SafetyError('Stage receipt identity mismatch')
    if len(rec['rows'])!=3 or {x['name'] for x in rec['rows']}!=set(prior.FILES): raise SafetyError('Invalid staged inventory')
    allowed=set(); ids=set(); rows=[]
    for x in rec['rows']:
        n=x['name']; o=original[n]; t='dbp-stage-'+h[n][:16]+'-'+n; a='dbp-previous-'+str(o['id'])+'-'+n; s=x['staged']
        if x['original']!=o or x['sha256']!=h[n] or x['temporary']!=t or x['previous']!=a or not s or s['name']!=t or s['digest']!='sha256:'+h[n] or type(s['id']) is not int or s['id']<=0: raise SafetyError('Stage receipt asset mismatch: '+n)
        if o['id'] in ids or s['id'] in ids or o['id']==s['id']: raise SafetyError('Duplicate asset ID')
        ids.update((o['id'],s['id'])); allowed.update((n,t,a))
        rows.append(dict(name=n,sha256=h[n],original=o,staged=s,temporary=t,previous=a,state=classify(o,s,actual,n,t,a)))
    if set(actual)-allowed or len(actual)!=6: raise SafetyError('Unexpected production draft inventory')
    return dict(source_sha=r['source_sha'],draft_id=now['id'],rows=rows,release_ready=False,public_mutations=False)

def rename(asset_id,name):
    return prior.meta.gh(['api','--method','PATCH','repos/'+prior.meta.REPO+'/releases/assets/'+str(asset_id),'-f','name='+name])

def promote(root,assembly,backup,receipt,approval):
    if approval!='PROMOTE REVIEWED DRAFT ASSETS': raise SafetyError('Explicit promotion approval required')
    def refresh(): return plan(root,assembly,backup,receipt)
    initial=refresh()
    for x in initial['rows']:
        n=x['name']
        def row(): return next(y for y in refresh()['rows'] if y['name']==n)
        y=row()
        if y['state']=='pending':
            rename(y['original']['id'],y['previous']); y=row()
            if y['state']!='archived': raise SafetyError('Archive rename not verified: '+n)
        if y['state']=='archived':
            rename(y['staged']['id'],n); y=row()
        if y['state']!='promoted': raise SafetyError('Promotion not verified: '+n)
    final=refresh()
    if any(x['state']!='promoted' for x in final['rows']): raise SafetyError('Incomplete promotion')
    final['record']=v.save('du05int7r1-promotion',final); return final

def menu():
    while True:
        print('\nDBP INT7R1 | canonical draft promotion | public publication locked\n1. Review promotion plan\n2. Promote verified draft assets (preserve originals)\n3. Previous distribution lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='3':prior.menu();continue
            if n not in ('1','2'):continue
            p=prior.prev; root=p.native.profile.load_profile(); a=p.choose('du05int6-assembly','Current assembly'); b=p.choose('du05int6r1-draft-backup','Verified backup'); s=p.choose('du05int7-draft-stage','Verified staged upload')
            print(json.dumps(plan(root,a,b,s),indent=2))
            if n=='2':print(json.dumps(promote(root,a,b,s,input('Type PROMOTE REVIEWED DRAFT ASSETS: ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e,'; preserve draft and review state before retrying')
