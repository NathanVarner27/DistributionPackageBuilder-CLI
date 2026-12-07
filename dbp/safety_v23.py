"""INT7: verified, non-destructive draft asset staging and controlled replacement."""
import json, re, tempfile, subprocess
from pathlib import Path
from . import safety_v22 as prev
from .distribution_safety import SafetyError, digest
v=prev.v
meta=prev.native.meta
TAG='v1.2.0'
FILES=(prev.ci.ZIP,prev.ci.EXE,'SHA256SUMS.txt')

def assets(row):
    return {a['name']:a for a in row['assets']}

def candidate_hashes(r):
    h={n:r['hashes'][n] for n in FILES[:2]}
    body=''.join(h[n]+'  '+n+'\n' for n in sorted(h)).encode('ascii')
    import hashlib
    h[FILES[2]]=hashlib.sha256(body).hexdigest()
    return h,body

def context(root,assembly,backup,*,recovery=None):
    r=prev.receipts.receipt(assembly,'du05int6-assembly')
    live=prev.native.verified_assets(root,r['repair'],r['ci_evidence'])
    if r['source_sha']!=live['source_sha'] or any(r['hashes'][n]!=h for n,h in live['hashes'].items()): raise SafetyError('Stale source')
    folder=prev.verify_folder(r['folder'],r['hashes'])
    b=prev.receipts.receipt(backup,'du05int6r1-draft-backup')
    if b['source_sha']!=r['source_sha']: raise SafetyError('Stale backup')
    bp=v.root_path(b['folder']); snapshot=prev.paths.readjson(prev.paths.regular(bp/'draft-inventory.json'))
    if snapshot['source_sha']!=r['source_sha'] or set(snapshot['drafts'])!={TAG,'dbp-v1.2.0-acceptance-01'}: raise SafetyError('Backup identity mismatch')
    for tag,row in snapshot['drafts'].items():
        for a in row['assets']:
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',a['name']): raise SafetyError('Unsafe backup asset')
            f=prev.paths.regular(bp/tag/a['name'])
            if 'sha256:'+digest(f)!=a['digest'] or f.stat().st_size!=a['size']: raise SafetyError('Backup hash mismatch')
    if recovery is not None and snapshot['drafts'][TAG]['id']!=recovery[0]: raise SafetyError('Recovery ID differs from original backup')
    inv=prev.draft_inventory(root,r['repair'],r['ci_evidence'],recovery=recovery) if recovery is not None else prev.draft_inventory(root,r['repair'],r['ci_evidence'])
    if inv['drafts']['dbp-v1.2.0-acceptance-01']!=snapshot['drafts']['dbp-v1.2.0-acceptance-01']: raise SafetyError('Acceptance draft changed')
    original=snapshot['drafts'][TAG]; current=inv['drafts'][TAG]
    if any(original[k]!=current[k] for k in ('id','title')): raise SafetyError('Production draft identity changed')
    if original['body']!=current['body']:
        from .safety_v28 import authorized_metadata
        if not authorized_metadata(r,original,current,assembly,backup): raise SafetyError('Production draft metadata changed without matching approved transition')
    return r,folder,original,current

def plan(root,assembly,backup):
    r,folder,old,now=context(root,assembly,backup); h,_=candidate_hashes(r)
    before=assets(old); actual=assets(now); rows=[]
    for n in FILES:
        temp='dbp-stage-'+h[n][:16]+'-'+n
        archived='dbp-previous-'+str(before[n]['id'])+'-'+n if n in before else None
        rows.append({'name':n,'sha256':h[n],'temporary':temp,'previous':archived,'original':before.get(n),'current':actual.get(n),'staged':actual.get(temp)})
    return {'source_sha':r['source_sha'],'draft_id':now['id'],'rows':rows,'release_ready':False,'public_mutations':False}

def stage(root,assembly,backup,approval):
    if approval!='UPLOAD REVIEWED DRAFT CANDIDATES': raise SafetyError('Approval required')
    r,folder,old,now=context(root,assembly,backup); h,body=candidate_hashes(r); p=plan(root,assembly,backup)
    # Never overwrite or delete remote assets. Repeated calls recognize exact staged bytes.
    expected=assets(old)
    for row in p['rows']:
        if row['current']!=row['original']: raise SafetyError('Canonical asset changed; stop')
        if row['staged'] and row['staged']['digest']!='sha256:'+row['sha256']: raise SafetyError('Temporary asset collision')
    with tempfile.TemporaryDirectory(prefix='dbp-draft-') as t:
        for row in p['rows']:
            current=plan(root,assembly,backup)
            rr=next(x for x in current['rows'] if x['name']==row['name'])
            if rr['current']!=rr['original']: raise SafetyError('Canonical asset changed')
            if rr['staged']:
                if rr['staged']['digest']!='sha256:'+row['sha256']: raise SafetyError('Temporary asset collision')
                continue
            f=Path(t)/row['temporary']; f.write_bytes(body if row['name']==FILES[2] else (folder/row['name']).read_bytes())
            if digest(f)!=row['sha256']: raise SafetyError('Local hash changed')
            meta.gh(['release','upload',TAG,str(f),'--repo',meta.REPO])
            after=plan(root,assembly,backup); found=next(x for x in after['rows'] if x['name']==row['name'])['staged']
            if not found or found['digest']!='sha256:'+row['sha256']: raise SafetyError('Upload verification failed; inspect draft before retry')
    final=plan(root,assembly,backup)
    if any(not x['staged'] or x['staged']['digest']!='sha256:'+x['sha256'] for x in final['rows']): raise SafetyError('Incomplete stage')
    final['record']=v.save('du05int7-draft-stage',final);return final

def menu():
    while True:
        print('\nDBP INT7 | reviewed draft staging | public publication locked\n1. Review current draft staging plan\n2. Upload verified candidates under temporary names (draft only)\n3. Previous distribution lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='3':prev.menu();continue
            if n not in ('1','2'):continue
            root=prev.native.profile.load_profile(); a=prev.choose('du05int6-assembly','Current assembly'); b=prev.choose('du05int6r1-draft-backup','Verified backup')
            p=plan(root,a,b);print(json.dumps(p,indent=2))
            if n=='2':print(json.dumps(stage(root,a,b,input('Type UPLOAD REVIEWED DRAFT CANDIDATES: ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e)
