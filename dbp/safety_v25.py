"""Current release cleanup and evidence review; no public mutation."""
import json, os, hashlib, subprocess
from . import safety_v24 as prior
from .distribution_safety import SafetyError
p=prior.prior.prev; v=prior.v; stage=prior.prior

def classify_inventory(rows, actual):
    allowed=set(); remaining=[]
    for row in rows:
        n=row['name']; old=row['previous']; s=dict(row['staged'],name=n); o=dict(row['original'],name=old)
        if actual.get(n)!=s: raise SafetyError('Canonical asset mismatch: '+n)
        allowed.update((n,old))
        if old in actual:
            if actual[old]!=o: raise SafetyError('Archive identity mismatch: '+old)
            remaining.append(o)
    if set(actual)-allowed: raise SafetyError('Unexpected draft assets')
    return remaining

def plan(root,a,b,s,promotion,*,recovery=None):
    r,folder,old,now=stage.context(root,a,b,recovery=recovery) if recovery is not None else stage.context(root,a,b)
    rec=p.receipts.receipt(promotion,'du05int7r1-promotion')
    sr=p.receipts.receipt(s,'du05int7-draft-stage')
    h,_=stage.candidate_hashes(r); original=stage.assets(old)
    if any(x['source_sha']!=r['source_sha'] or x['draft_id']!=now['id'] for x in (rec,sr)): raise SafetyError('Receipt identity mismatch')
    rows=rec['rows']; staged={x['name']:x for x in sr['rows']}
    if len(rows)!=3 or set(staged)!=set(stage.FILES) or {x['name'] for x in rows}!=set(stage.FILES): raise SafetyError('Receipt inventory mismatch')
    for x in rows:
        n=x['name']; o=original[n]; y=staged[n]; t='dbp-stage-'+h[n][:16]+'-'+n; prev='dbp-previous-'+str(o['id'])+'-'+n
        if x['state']!='promoted' or x['original']!=o or y['original']!=o or x['sha256']!=h[n] or x['staged']!=y['staged'] or x['staged']['digest']!='sha256:'+h[n] or x['staged']['name']!=t or x['previous']!=prev or x['temporary']!=t: raise SafetyError('Promotion evidence mismatch')
    remaining=classify_inventory(rows,stage.assets(now))
    return dict(source_sha=r['source_sha'],draft_id=now['id'],canonical=rows,archives_remaining=remaining,release_ready=False,public_mutations=False)

def readback(asset):
    env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat');env.pop('GH_REPO',None)
    r=v.run('gh',['api','repos/'+stage.meta.REPO+'/releases/assets/'+str(asset['id']),'--method','GET','-H','Accept: application/octet-stream'],timeout=180,env=env)
    if r.returncode or len(r.stdout)!=asset['size'] or 'sha256:'+hashlib.sha256(r.stdout).hexdigest()!=asset['digest']: raise SafetyError('Remote byte verification failed: '+asset['name'])

def cleanup(root,a,b,s,pr,approval):
    if approval!='REMOVE VERIFIED ARCHIVED DRAFT ASSETS': raise SafetyError('Explicit archive cleanup approval required')
    def refresh(): return plan(root,a,b,s,pr)
    initial=refresh()
    for row in initial['canonical']: readback(row['staged'])
    for old in initial['archives_remaining']:
        current=refresh()
        if old not in current['archives_remaining']: raise SafetyError('Archive changed; review again')
        stage.meta.gh(['api','--method','DELETE','repos/'+stage.meta.REPO+'/releases/assets/'+str(old['id'])])
        if old in refresh()['archives_remaining']: raise SafetyError('Archive deletion not verified')
    result=refresh()
    if result['archives_remaining']: raise SafetyError('Incomplete cleanup')
    for row in result['canonical']: readback(row['staged'])
    result['record']=v.save('du05int7final-cleanup',result); return result

def preflight(root,a,b,s,pr):
    result=plan(root,a,b,s,pr)
    for row in result['canonical']: readback(row['staged'])
    result['canonical_readback_verified']=3
    result['blockers']=['Formal S01-S13 acceptance outstanding','Unsigned binary policy and binary review outstanding','GHCR controlled publication acceptance outstanding','WinGet public URL and identifier unverified','Store production identity outstanding']
    if result['archives_remaining']: result['blockers'].insert(0,'Archived assets still attached to production draft')
    result['record']=v.save('du05int7final-preflight',result);return result

def menu():
    while True:
        print('\nDBP INT7 FINAL | release cleanup and evidence | publication locked\n1. Review release assets and independent byte retrieval\n2. Remove verified archived draft assets (local backups retained)\n3. Previous distribution lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='3':prior.menu();continue
            if n not in ('1','2'):continue
            root=p.native.profile.load_profile(); a=p.choose('du05int6-assembly','Current assembly'); b=p.choose('du05int6r1-draft-backup','Verified backup'); s=p.choose('du05int7-draft-stage','Verified staged upload'); pr=p.choose('du05int7r1-promotion','Verified promotion')
            print(json.dumps(preflight(root,a,b,s,pr),indent=2))
            if n=='2':print(json.dumps(cleanup(root,a,b,s,pr,input('Type REMOVE VERIFIED ARCHIVED DRAFT ASSETS: ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e,'; inspect remote state before retrying')
