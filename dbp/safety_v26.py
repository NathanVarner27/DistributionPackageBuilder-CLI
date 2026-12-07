"""Publication gate and exact-source GitHub Release executor (ProjectShell pilot)."""
import hashlib, json, re, subprocess, urllib.request
from pathlib import Path
from . import safety_v25 as old
from .distribution_safety import SafetyError, digest
from .core import GPBError
p=old.p; v=old.v; stage=old.stage; repo=stage.meta.REPO; tag=stage.TAG
CONTROLS=tuple(f'S{i:02}' for i in range(1,14))

def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def tag_target(root):
    r=v.run('git',['-C',str(root),'ls-remote','--tags','origin','refs/tags/'+tag,'refs/tags/'+tag+'^{}'],timeout=60)
    if r.returncode: raise SafetyError('Remote version tag query failed')
    refs={}
    for line in r.stdout.decode('ascii').splitlines():
        sha,ref=line.split('\t')
        if ref not in ('refs/tags/'+tag,'refs/tags/'+tag+'^{}') or ref in refs or not re.fullmatch('[0-9a-f]{40}',sha): raise SafetyError('Unexpected tag response')
        refs[ref]=sha
    return refs.get('refs/tags/'+tag+'^{}',refs.get('refs/tags/'+tag))

def preview(root,a,b,s,pr,cleanup,*,recovery=None):
    plan=old.plan(root,a,b,s,pr,recovery=recovery) if recovery is not None else old.plan(root,a,b,s,pr)
    rec=p.receipts.receipt(cleanup,'du05int7final-cleanup')
    if any(rec.get(k)!=plan[k] for k in ('source_sha','draft_id','canonical','archives_remaining')) or plan['archives_remaining']: raise SafetyError('Current cleanup evidence mismatch')
    for row in plan['canonical']: old.readback(row['staged'])
    r,folder,_,now=stage.context(root,a,b,recovery=recovery) if recovery is not None else stage.context(root,a,b)
    if not p.scan_ok(r['scans']): raise SafetyError('Scanner evidence incomplete')
    target=tag_target(root)
    if target and target!=plan['source_sha']: raise SafetyError('Version tag points to another commit')
    sig=v.signature(folder/p.ci.EXE)
    if sig['sha256']!=r['hashes'][p.ci.EXE]: raise SafetyError('Installer changed during signature check')
    # Never print or persist unreviewed release-note content in receipts.
    title=now['title']; body=now['body'] or ''
    p.paths.clean_text(title); p.paths.clean_text(body)
    result={'repository':repo,'source_sha':plan['source_sha'],'draft_id':plan['draft_id'],'tag':tag,'tag_target':target,'assets':{x['name']:{'id':x['staged']['id'],'sha256':x['sha256'],'size':x['staged']['size']} for x in plan['canonical']},'title':title,'notes_sha256':hashlib.sha256(body.encode('utf8')).hexdigest(),'signature_verified':sig['signature_verified'],'canonical_readback_verified':3,'scanner_exit_evidence':True}
    return result

def acceptance_template(plan):
    return {'plan_sha256':fingerprint(plan),'repository':repo,'source_sha':plan['source_sha'],'controls':{k:{'accepted':False,'evidence':''} for k in CONTROLS},'binary_review_completed':False,'scanner_freshness_and_coverage_reviewed':False,'unsigned_policy':'require-signed','notes_reviewed':False,'reviewer':''}

def validate_acceptance(plan,review):
    if review.get('plan_sha256')!=fingerprint(plan) or review.get('repository')!=repo or review.get('source_sha')!=plan['source_sha']: raise SafetyError('Acceptance is not bound to current release plan')
    controls=review.get('controls',{})
    if set(controls)!=set(CONTROLS): raise SafetyError('Exact S01-S13 review required')
    for k in CONTROLS:
        row=controls[k]
        if row.get('accepted') is not True or not isinstance(row.get('evidence'),str) or len(row['evidence'].strip())<20: raise SafetyError('Unaccepted or undocumented control: '+k)
        p.paths.clean_text(row['evidence'])
    for k in ('binary_review_completed','scanner_freshness_and_coverage_reviewed','notes_reviewed'):
        if review.get(k) is not True: raise SafetyError('Outstanding review: '+k)
    if not isinstance(review.get('reviewer'),str) or not review['reviewer'].strip(): raise SafetyError('Reviewer required')
    if not plan['signature_verified'] and review.get('unsigned_policy')!='allow-unsigned-github-release': raise SafetyError('Unsigned installer not accepted for GitHub Release')
    return True

def verify_public(plan):
    live=stage.meta.gh(['api','repos/'+repo+'/releases/'+str(plan['draft_id']),'--method','GET'])
    release=json.loads(live)
    if release.get('draft') is not False or release.get('tag_name')!=tag or release.get('id')!=plan['draft_id']: raise SafetyError('Published release identity mismatch')
    items=old.p.native.life.api('releases/'+str(plan['draft_id'])+'/assets?per_page=100')
    actual={x['name']:x for x in items}
    if len(items)!=len(actual) or set(actual)!=set(plan['assets']): raise SafetyError('Published inventory mismatch')
    for n,expected in plan['assets'].items():
        x=actual[n]
        if x['id']!=expected['id'] or x['digest']!='sha256:'+expected['sha256'] or x['size']!=expected['size']: raise SafetyError('Published asset metadata mismatch')
        url='https://github.com/'+repo+'/releases/download/'+tag+'/'+n
        # Anonymous readback, without GitHub token; bounded exact bytes.
        with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'DBP-readback'}),timeout=60) as response:
            if not response.geturl().startswith('https://'): raise SafetyError('Non-HTTPS response')
            data=response.read(expected['size']+1)
        if len(data)!=expected['size'] or hashlib.sha256(data).hexdigest()!=expected['sha256']: raise SafetyError('Public asset bytes mismatch: '+n)
    return {'public_readback_verified':len(actual),'installer_url':'https://github.com/'+repo+'/releases/download/'+tag+'/'+p.ci.EXE,'installer_sha256':plan['assets'][p.ci.EXE]['sha256']}

def publish(root,args,review_path,approval):
    if approval!='PUBLISH REVIEWED PROJECTSHELL V1.2.0': raise SafetyError('Explicit publication approval required')
    plan=preview(root,*args)
    f=p.paths.regular(review_path); review=p.paths.readjson(f); validate_acceptance(plan,review)
    # INT9: declarations alone cannot authorize public execution while the shared gate is incomplete.
    from .distribution_safety import require_release_gate
    require_release_gate()
    receipt={'plan':plan,'review_sha256':digest(f),'status':'approved-before-publication','manual_review_not_automated_proof':True}
    receipt['record']=v.save('du05pub-approved',receipt)
    if preview(root,*args)!=plan or digest(f)!=receipt['review_sha256']: raise SafetyError('Publication plan or review changed')
    # Exact commit target, exact draft ID, no force-update of an existing tag.
    stage.meta.gh(['api','repos/'+repo+'/releases/'+str(plan['draft_id']),'--method','PATCH','-F','draft=false','-f','tag_name='+tag,'-f','target_commitish='+plan['source_sha']])
    if tag_target(root)!=plan['source_sha']: raise SafetyError('Post-publication tag mismatch; inspect remote immediately')
    result=verify_public(plan); result.update(source_sha=plan['source_sha'],draft_id=plan['draft_id'],published=True)
    result['record']=v.save('du05pub-published',result);return result

def menu():
    while True:
        print('\nDBP PUB1 | GitHub release execution | explicit evidence gate\n1. Reverify cleaned draft and publication plan\n2. Export formal acceptance template (local only)\n3. Publish reviewed release (requires completed independent review)\n4. Verify public release from approved checkpoint / installer URL\n5. Previous lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='5':old.menu();continue
            if n not in ('1','2','3','4'):continue
            root=p.native.profile.load_profile()
            if n=='4':
                rec=p.receipts.receipt(p.choose('du05pub-approved','Approved publication checkpoint'),'du05pub-approved'); plan=rec['plan']
                if plan['repository']!=repo or plan['tag']!=tag or tag_target(root)!=plan['source_sha']: raise SafetyError('Tag or repository mismatch')
                print(json.dumps(verify_public(plan),indent=2));continue
            args=[p.choose(prefix,label) for prefix,label in [('du05int6-assembly','Assembly'),('du05int6r1-draft-backup','Backup'),('du05int7-draft-stage','Staged upload'),('du05int7r1-promotion','Promotion'),('du05int7final-cleanup','Cleanup')]]
            plan=preview(root,*args);print(json.dumps(plan,indent=2))
            if n=='2':
                path=v.save('du05pub-review-template',acceptance_template(plan));print('Blank review template:',path,'; do not mark unresolved controls accepted.')
            elif n=='3':
                review=input('Completed independent acceptance JSON path: ').strip().strip('"');validate_acceptance(plan,p.paths.readjson(p.paths.regular(review)))
                print(json.dumps(publish(root,args,review,input('Type PUBLISH REVIEWED PROJECTSHELL V1.2.0: ').strip()),indent=2))
        except (GPBError,SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e,'; inspect remote before retrying')
